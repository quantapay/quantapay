package staking

import (
	"testing"

	"pqpay/pkg/consensus"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

func TestDelegatedStakingRewardsCommissionSlashingAndPersistence(t *testing.T) {
	valIDObj, _ := pqcrypto.GenerateIdentity()
	val2Obj, _ := pqcrypto.GenerateIdentity()
	alice, _ := pqcrypto.GenerateIdentity()
	bob, _ := pqcrypto.GenerateIdentity()
	aliceAddr := zkpool.NewZKWallet(alice).Address().Encode()
	bobAddr := zkpool.NewZKWallet(bob).Address().Encode()

	v1ID := consensus.ValidatorID(valIDObj)
	v2ID := consensus.ValidatorID(val2Obj)

	pol := DefaultTestnetPolicy()
	reg := NewRegistry(pol, []pqcrypto.Hash{v1ID, v2ID})

	// Genesis validators start with 10 * MinStake (1000 QTP each) and 5% (500 bps) commission.
	origWeight := reg.ActiveWeights()[v1ID]
	if origWeight != 1000*monetary.AtomicUnitsPerCoin {
		t.Fatalf("unexpected genesis weight: %d", origWeight)
	}

	// 1. Alice delegates 1,000 QTP under validator 1 -> validator 1 effective BFT weight doubles to 2,000 QTP!
	delAmtA := 1000 * monetary.AtomicUnitsPerCoin
	reqA, err := SignDelegate(alice, v1ID, aliceAddr, delAmtA, 1)
	if err != nil {
		t.Fatalf("SignDelegate Alice: %v", err)
	}
	recA, err := reg.Delegate(reqA, 10)
	if err != nil {
		t.Fatalf("Delegate Alice: %v", err)
	}
	if recA.Status != StatusActive || recA.AmountAtomic != delAmtA {
		t.Fatalf("unexpected Alice delegation: %+v", recA)
	}
	if got := reg.ActiveWeights()[v1ID]; got != 2000*monetary.AtomicUnitsPerCoin {
		t.Fatalf("validator 1 effective weight should include Alice's delegation: got %d", got)
	}

	// Below minimum (<10 QTP) MUST be rejected.
	tinyReq, _ := SignDelegate(bob, v1ID, bobAddr, 5*monetary.AtomicUnitsPerCoin, 1)
	if _, err := reg.Delegate(tinyReq, 10); err == nil {
		t.Fatalf("expected <10 QTP delegation to be rejected")
	}

	// 2. Accrue 100 QTP block reward exclusively to validator 1 (effective stake = 1000 self + 1000 Alice = 2000).
	// Commission = 5% of 100 QTP = 5 QTP. Net = 95 QTP -> Alice owns 50% = 47.5 QTP!
	reg.AccrueBlockReward([]pqcrypto.Hash{v1ID}, 100*monetary.AtomicUnitsPerCoin)

	dels := reg.ListDelegations(alice.SpendPKHash)
	if len(dels) != 1 {
		t.Fatalf("expected 1 delegation for Alice, got %d", len(dels))
	}
	wantReward := uint64(47_5000_0000) // 47.5 QTP
	if dels[0].PendingRewardsAtomic != wantReward {
		t.Fatalf("Alice pending reward mismatch: got %d, want %d", dels[0].PendingRewardsAtomic, wantReward)
	}

	// 3. Bob delegates 2,000 QTP AFTER the first reward -> Bob must NOT receive retroactive rewards!
	delAmtB := 2000 * monetary.AtomicUnitsPerCoin
	reqB, _ := SignDelegate(bob, v1ID, bobAddr, delAmtB, 1)
	if _, err := reg.Delegate(reqB, 11); err != nil {
		t.Fatalf("Delegate Bob: %v", err)
	}
	if bobDels := reg.ListDelegations(bob.SpendPKHash); bobDels[0].PendingRewardsAtomic != 0 {
		t.Fatalf("Bob received retroactive rewards: %d", bobDels[0].PendingRewardsAtomic)
	}

	// Accrue another 100 QTP to validator 1 (now 1000 self + 1000 Alice + 2000 Bob = 4000 QTP).
	// Net = 95 QTP -> Alice gets 25% = 23.75 QTP (total 71.25 QTP), Bob gets 50% = 47.5 QTP!
	reg.AccrueBlockReward([]pqcrypto.Hash{v1ID}, 100*monetary.AtomicUnitsPerCoin)
	alicePending := reg.ListDelegations(alice.SpendPKHash)[0].PendingRewardsAtomic
	bobPending := reg.ListDelegations(bob.SpendPKHash)[0].PendingRewardsAtomic
	if alicePending != 71_2500_0000 {
		t.Fatalf("Alice cumulative reward mismatch: got %d, want 7125000000", alicePending)
	}
	if bobPending != 47_5000_0000 {
		t.Fatalf("Bob reward mismatch: got %d, want 4750000000", bobPending)
	}

	// 4. Alice claims her 71.25 QTP rewards cleanly.
	claimReq, _ := SignClaimRewards(alice, v1ID, 1)
	claimed, afterClaim, err := reg.ClaimRewards(claimReq, 12)
	if err != nil {
		t.Fatalf("ClaimRewards Alice: %v", err)
	}
	if claimed != 71_2500_0000 || afterClaim.PendingRewardsAtomic != 0 || afterClaim.TotalClaimedAtomic != 71_2500_0000 {
		t.Fatalf("unexpected claim state: claimed=%d rec=%+v", claimed, afterClaim)
	}

	// 5. Snapshot & Restore preserves all delegations, pending rewards, and effective BFT weights!
	snap := reg.Snapshot()
	restored := Restore(pol, []pqcrypto.Hash{v1ID, v2ID}, snap)
	if restored.ActiveWeights()[v1ID] != 4000*monetary.AtomicUnitsPerCoin {
		t.Fatalf("restored validator weight mismatch: %d", restored.ActiveWeights()[v1ID])
	}
	if got := restored.ListDelegations(bob.SpendPKHash)[0].PendingRewardsAtomic; got != 47_5000_0000 {
		t.Fatalf("restored Bob pending reward mismatch: %d", got)
	}

	// 6. Byzantine 50% slashing on validator 1 slashes BOTH validator self-stake AND active delegators 50%!
	slashed, _, ok := restored.SlashEquivocation(v1ID, 15)
	if !ok {
		t.Fatalf("SlashEquivocation failed")
	}
	// Self 1000/2=500 + Alice 1000/2=500 + Bob 2000/2=1000 => 2000 QTP total slashed!
	if slashed != 2000*monetary.AtomicUnitsPerCoin {
		t.Fatalf("expected 2000 QTP total slashed across validator+delegators, got %s", monetary.FormatQTP(slashed))
	}

	// 7. Bob undelegates from validator 1 -> immediately enters UNBONDING with cooldown.
	unReq, _ := SignUndelegate(bob, v1ID, 16)
	unRec, err := restored.Undelegate(unReq, 16)
	if err != nil {
		t.Fatalf("Undelegate Bob: %v", err)
	}
	if unRec.Status != StatusUnbonding || unRec.UnbondCompleteHeight != 16+pol.UnbondDelayBlocks {
		t.Fatalf("unexpected undelegate state: %+v", unRec)
	}
}

func TestDelegationOnChainZKSTARKBondAndAntiReplay(t *testing.T) {
	valObj, _ := pqcrypto.GenerateIdentity()
	vID := consensus.ValidatorID(valObj)
	userID, _ := pqcrypto.GenerateIdentity()
	userWallet := zkpool.NewZKWallet(userID)

	pool := zkpool.NewZKPool(monetary.DevnetPolicy(), nil)
	if _, _, err := pool.ApplyZKBlock(userWallet.Address(), nil); err != nil {
		t.Fatalf("ApplyZKBlock: %v", err)
	}
	if _, err := userWallet.Scan(pool); err != nil {
		t.Fatalf("userWallet.Scan: %v", err)
	}

	pol := DefaultMainnetPolicy()
	reg := NewRegistry(pol, []pqcrypto.Hash{vID})

	// Under 0%-premine auto-bonding, genesis validator starts at 0 QTP self-bond and stages
	// 75% of earned rewards in PendingAutoBondAtomic until the epoch boundary before delegators
	// can delegate (20x self-bond cap).
	bonded, liquid := reg.AccrueGenesisAutoBond(vID, 4*monetary.AtomicUnitsPerCoin)
	if bonded != 3*monetary.AtomicUnitsPerCoin || liquid != 1*monetary.AtomicUnitsPerCoin {
		t.Fatalf("expected 75%%/25%% auto-bond split (3 QTP / 1 QTP), got %d / %d", bonded, liquid)
	}
	if changed, _ := reg.AdvanceEpochWeights(pol.EpochBlocks); !changed {
		t.Fatalf("expected epoch boundary %d to flush staged auto-bond into StakeAtomic", pol.EpochBlocks)
	}

	// Without on-chain zk-STARK bond_tx, mainnet policy MUST reject delegation!
	delAmt := 20 * monetary.AtomicUnitsPerCoin
	reqNoBond, _ := SignDelegate(userID, vID, userWallet.Address().Encode(), delAmt, 1)
	if _, err := reg.DelegateWithPool(reqNoBond, 5, pool); err == nil {
		t.Fatalf("expected mainnet policy to reject delegation without zk-STARK bond_tx")
	}

	// Build genuine Goldilocks zk-STARK delegation bond tx locking 20 QTP into protocol staking escrow!
	bondTx, err := zkpool.CreateDelegationBondTx(userWallet, pool, vID, userID.SpendPKHash, delAmt, 10_000)
	if err != nil {
		t.Fatalf("CreateDelegationBondTx: %v", err)
	}
	reqWithBond := *reqNoBond
	reqWithBond.BondTx = bondTx
	rec, err := reg.DelegateWithPool(&reqWithBond, 5, pool)
	if err != nil {
		t.Fatalf("DelegateWithPool with genuine zk-STARK bond failed: %v", err)
	}
	if !rec.BondVerified || rec.AmountAtomic != delAmt {
		t.Fatalf("unexpected bonded delegation record: %+v", rec)
	}

	// Replaying the same bond_tx MUST be rejected!
	if _, err := reg.DelegateWithPool(&reqWithBond, 6, pool); err == nil {
		t.Fatalf("SECURITY FAILURE: replayed delegation bond_tx was accepted!")
	}
}

package staking

import (
	"testing"

	"pqpay/pkg/consensus"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

func TestMaxDelegationMultiplierEnforcement(t *testing.T) {
	valObj, _ := pqcrypto.GenerateIdentity()
	valID := consensus.ValidatorID(valObj)
	alice, _ := pqcrypto.GenerateIdentity()
	bob, _ := pqcrypto.GenerateIdentity()
	aliceAddr := zkpool.NewZKWallet(alice).Address().Encode()
	bobAddr := zkpool.NewZKWallet(bob).Address().Encode()

	pol := DefaultTestnetPolicy()
	if pol.MaxDelegationMultiplier != DefaultMaxDelegationMultiplier {
		t.Fatalf("expected default multiplier %d, got %d", DefaultMaxDelegationMultiplier, pol.MaxDelegationMultiplier)
	}
	reg := NewRegistry(pol, []pqcrypto.Hash{valID})
	// Genesis validator has 1,000 QTP self-bond -> 20x ceiling = 20,000 QTP delegated max.

	req1, _ := SignDelegate(alice, valID, aliceAddr, 15_000*monetary.AtomicUnitsPerCoin, 1)
	if _, err := reg.Delegate(req1, 5); err != nil {
		t.Fatalf("15,000 QTP within 20x cap failed: %v", err)
	}

	vals := reg.List()
	if len(vals) != 1 || vals[0].MaxDelegationAtomic != 20_000*monetary.AtomicUnitsPerCoin ||
		vals[0].DelegationRemainingAtomic != 5_000*monetary.AtomicUnitsPerCoin {
		t.Fatalf("unexpected cap metrics: %+v", vals[0])
	}

	// Attempting 6,000 QTP (total 21,000 > 20,000 ceiling) must fail clearly.
	overReq, _ := SignDelegate(bob, valID, bobAddr, 6_000*monetary.AtomicUnitsPerCoin, 1)
	if _, err := reg.Delegate(overReq, 6); err == nil {
		t.Fatalf("expected delegation exceeding 20x self-bond cap to be rejected")
	}

	// Exactly the remaining 5,000 QTP succeeds cleanly.
	exactReq, _ := SignDelegate(bob, valID, bobAddr, 5_000*monetary.AtomicUnitsPerCoin, 2)
	if _, err := reg.Delegate(exactReq, 6); err != nil {
		t.Fatalf("5,000 QTP exact ceiling delegation failed: %v", err)
	}
	if vals = reg.List(); vals[0].DelegationRemainingAtomic != 0 {
		t.Fatalf("expected 0 remaining delegation capacity, got %d", vals[0].DelegationRemainingAtomic)
	}

	// Undelegating Bob frees 5,000 QTP of capacity.
	unReq, _ := SignUndelegate(bob, valID, 7)
	if _, err := reg.Undelegate(unReq, 7); err != nil {
		t.Fatalf("Undelegate failed: %v", err)
	}
	if vals = reg.List(); vals[0].DelegationRemainingAtomic != 5_000*monetary.AtomicUnitsPerCoin {
		t.Fatalf("expected 5,000 QTP freed after undelegate, got %d", vals[0].DelegationRemainingAtomic)
	}

	// Topping up validator self-bond to 2,000 QTP expands 20x ceiling to 40,000 QTP.
	regTopUp, _ := SignRegister(valObj, "genesis-validator-1", "", "", 2_000*monetary.AtomicUnitsPerCoin)
	if _, err := reg.Register(regTopUp, 8); err != nil {
		t.Fatalf("validator self-bond top-up failed: %v", err)
	}
	if vals = reg.List(); vals[0].MaxDelegationAtomic != 40_000*monetary.AtomicUnitsPerCoin {
		t.Fatalf("expected 40,000 QTP max delegation after top-up, got %d", vals[0].MaxDelegationAtomic)
	}
	carol, _ := pqcrypto.GenerateIdentity()
	carolAddr := zkpool.NewZKWallet(carol).Address().Encode()
	moreReq, _ := SignDelegate(carol, valID, carolAddr, 10_000*monetary.AtomicUnitsPerCoin, 1)
	if _, err := reg.Delegate(moreReq, 9); err != nil {
		t.Fatalf("delegation after self-bond top-up failed: %v", err)
	}
}

func TestSaturationCapWaterFillingBFTAndRewardDilution(t *testing.T) {
	// 1. Dormant below 8 validators even if 1 validator has 80% of raw stake.
	rawSmallSet := make(map[pqcrypto.Hash]uint64, 7)
	valIDs := make([]pqcrypto.Hash, 10)
	var ids []*pqcrypto.Identity
	for i := 0; i < 10; i++ {
		id, _ := pqcrypto.GenerateIdentity()
		ids = append(ids, id)
		valIDs[i] = consensus.ValidatorID(id)
	}
	rawSmallSet[valIDs[0]] = 8000
	for i := 1; i < 7; i++ {
		rawSmallSet[valIDs[i]] = 300
	}
	cappedSmall, _, satSmall := computeCappedWeights(rawSmallSet, DefaultSaturationCapBps, DefaultMinValidatorsForSaturation)
	if satSmall || cappedSmall[valIDs[0]] != 8000 {
		t.Fatalf("saturation must stay dormant below 8 validators: active=%v weight=%d", satSmall, cappedSmall[valIDs[0]])
	}

	// 2. Multi-whale 10-validator water-filling test: 3 whales + 7 normal validators.
	rawMulti := map[pqcrypto.Hash]uint64{
		valIDs[0]: 50_000 * monetary.AtomicUnitsPerCoin,
		valIDs[1]: 30_000 * monetary.AtomicUnitsPerCoin,
		valIDs[2]: 20_000 * monetary.AtomicUnitsPerCoin,
		valIDs[3]: 5_000 * monetary.AtomicUnitsPerCoin,
		valIDs[4]: 4_000 * monetary.AtomicUnitsPerCoin,
		valIDs[5]: 3_000 * monetary.AtomicUnitsPerCoin,
		valIDs[6]: 2_000 * monetary.AtomicUnitsPerCoin,
		valIDs[7]: 1_000 * monetary.AtomicUnitsPerCoin,
		valIDs[8]: 1_000 * monetary.AtomicUnitsPerCoin,
		valIDs[9]: 1_000 * monetary.AtomicUnitsPerCoin,
	}
	capped, satThresh, satActive := computeCappedWeights(rawMulti, DefaultSaturationCapBps, DefaultMinValidatorsForSaturation)
	if !satActive || satThresh == 0 {
		t.Fatalf("expected saturation cap active for 10 validators")
	}
	var totalCapped uint64
	for _, w := range capped {
		totalCapped += w
	}
	for id, w := range capped {
		if cmpMulU64(w, 10_000, totalCapped, uint64(DefaultSaturationCapBps)) > 0 {
			t.Fatalf("validator %s exceeded 15%% voting weight cap: weight=%d total=%d", id.Short(), w, totalCapped)
		}
	}

	// 3. End-to-end Registry test: 8 active validators, delegating heavily to whale[0]
	// triggers reward dilution so delegators earn higher APY on unsaturated validators.
	pol := DefaultTestnetPolicy()
	reg := NewRegistry(pol, valIDs[:8])
	for i := 0; i < 8; i++ {
		if i == 0 {
			regUp, _ := SignRegister(ids[0], "whale-val", "", "", 5_000*monetary.AtomicUnitsPerCoin)
			if _, err := reg.Register(regUp, 1); err != nil {
				t.Fatalf("raise whale self-bond: %v", err)
			}
		} else if i >= 2 {
			regUp, _ := SignRegister(ids[i], "peer-val", "", "", 2_000*monetary.AtomicUnitsPerCoin)
			if _, err := reg.Register(regUp, 1); err != nil {
				t.Fatalf("raise peer self-bond: %v", err)
			}
		}
	}

	alice, _ := pqcrypto.GenerateIdentity()
	bob, _ := pqcrypto.GenerateIdentity()
	aliceAddr := zkpool.NewZKWallet(alice).Address().Encode()
	bobAddr := zkpool.NewZKWallet(bob).Address().Encode()

	// Alice delegates 1,000 QTP to whale-val (6,000 QTP effective) while peers hold 2,000 QTP each:
	// U = 7 * 2,000 = 14,000 => c = 14,000 * 1500 / 8500 ~= 2,470.58 QTP.
	// Thus whale (6,000) is SATURATED while valIDs[1] (1,000 + 1,000 Bob = 2,000) is UNSATURATED.
	delAlice, _ := SignDelegate(alice, valIDs[0], aliceAddr, 1_000*monetary.AtomicUnitsPerCoin, 1)
	if _, err := reg.Delegate(delAlice, 2); err != nil {
		t.Fatalf("Delegate Alice to whale: %v", err)
	}
	delBob, _ := SignDelegate(bob, valIDs[1], bobAddr, 1_000*monetary.AtomicUnitsPerCoin, 1)
	if _, err := reg.Delegate(delBob, 2); err != nil {
		t.Fatalf("Delegate Bob to unsaturated val: %v", err)
	}

	active, thresh, bps, _ := reg.SaturationInfo()
	if !active || bps != DefaultSaturationCapBps || thresh == 0 {
		t.Fatalf("unexpected SaturationInfo: active=%v thresh=%d bps=%d", active, thresh, bps)
	}

	// Whale voting weight must be capped <= 15% of total voting weight.
	weights := reg.ActiveWeights()
	totalVoting := reg.TotalVotingWeight()
	if cmpMulU64(weights[valIDs[0]], 10_000, totalVoting, uint64(DefaultSaturationCapBps)) > 0 {
		t.Fatalf("whale BFT voting weight not capped <= 15%%: whale=%d total=%d", weights[valIDs[0]], totalVoting)
	}
	var whaleListRec, smallListRec *ValidatorRecord
	for _, vr := range reg.List() {
		if vr.ValidatorID == valIDs[0] {
			whaleListRec = vr
		} else if vr.ValidatorID == valIDs[1] {
			smallListRec = vr
		}
	}
	if !whaleListRec.Saturated || smallListRec.Saturated {
		t.Fatalf("saturation flags wrong: whale=%v small=%v", whaleListRec.Saturated, smallListRec.Saturated)
	}

	// Accrue 1,000 QTP block reward across all 8 active signers.
	reward := 1_000 * monetary.AtomicUnitsPerCoin
	reg.AccrueBlockReward(valIDs[:8], reward)

	alicePend := reg.ListDelegations(alice.SpendPKHash)[0].PendingRewardsAtomic
	bobPend := reg.ListDelegations(bob.SpendPKHash)[0].PendingRewardsAtomic
	// Both delegated equal 1,000 QTP with equal 5% commission, yet Bob on the unsaturated
	// validator MUST earn strictly more QTP than Alice on the oversaturated whale!
	if bobPend <= alicePend {
		t.Fatalf("expected unsaturated validator APY dilution incentive (bob=%d > alice=%d)", bobPend, alicePend)
	}
}

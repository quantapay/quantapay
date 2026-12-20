package staking

import (
	"testing"

	"pqpay/pkg/consensus"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

func TestSybilAttackDefeatedByStakeWeightedQuorum(t *testing.T) {
	// 3 honest validators with 1,000 QTP each (3,000 QTP total = 75% of stake).
	honestIDs := make([]*pqcrypto.Identity, 3)
	weights := make(map[pqcrypto.Hash]uint64)
	for i := range honestIDs {
		id, err := pqcrypto.GenerateIdentity()
		if err != nil {
			t.Fatalf("gen honest id %d: %v", i, err)
		}
		honestIDs[i] = id
		weights[consensus.ValidatorID(id)] = 1000 * monetary.AtomicUnitsPerCoin
	}

	// 10 Sybil attacker validators with 100 QTP each (1,000 QTP total = 25% of stake,
	// yet 10/13 = 76.9% of validator count — which would take over any 1-node-1-vote BFT!).
	sybilIDs := make([]*pqcrypto.Identity, 10)
	for i := range sybilIDs {
		id, err := pqcrypto.GenerateIdentity()
		if err != nil {
			t.Fatalf("gen sybil id %d: %v", i, err)
		}
		sybilIDs[i] = id
		weights[consensus.ValidatorID(id)] = 100 * monetary.AtomicUnitsPerCoin
	}

	pool := zkpool.NewZKPool(monetary.DevnetPolicy(), nil)
	w := zkpool.NewZKWallet(honestIDs[0])
	blk, err := pool.BuildCandidateBlock(honestIDs[0], w.Address(), nil, 0)
	if err != nil {
		t.Fatalf("build candidate: %v", err)
	}
	hd := blk.HeaderDigest()

	// Attack attempt: all 10 Sybils sign Commit votes. Must FAIL stake-weighted QC!
	sybilBlk := *blk
	for _, sid := range sybilIDs {
		v, err := zkpool.SignZKPhaseVote(sid, blk.Height, blk.Round, zkpool.VotePhaseCommit, hd)
		if err != nil {
			t.Fatalf("sign sybil vote: %v", err)
		}
		sybilBlk.QuorumCert = append(sybilBlk.QuorumCert, v)
	}
	if err := zkpool.VerifyWeightedQuorumCert(&sybilBlk, weights); err == nil {
		t.Fatalf("SECURITY FAILURE: 10 low-stake Sybil validators bypassed 2/3 stake-weighted quorum!")
	}

	// Honest majority: the 3 honest validators (75% of stake) sign Commit votes. Must PASS!
	honestBlk := *blk
	for _, hid := range honestIDs {
		v, err := zkpool.SignZKPhaseVote(hid, blk.Height, blk.Round, zkpool.VotePhaseCommit, hd)
		if err != nil {
			t.Fatalf("sign honest vote: %v", err)
		}
		honestBlk.QuorumCert = append(honestBlk.QuorumCert, v)
	}
	if err := zkpool.VerifyWeightedQuorumCert(&honestBlk, weights); err != nil {
		t.Fatalf("honest 75%% stake majority failed VerifyWeightedQuorumCert: %v", err)
	}
}

func TestOnChainBondVerificationAndAntiReplay(t *testing.T) {
	id, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("gen id: %v", err)
	}
	valID := consensus.ValidatorID(id)
	w := zkpool.NewZKWallet(id)
	pool := zkpool.NewZKPool(monetary.DevnetPolicy(), nil)

	// Mint 8 blocks (400 QTP) so wallet can fund both the forged test tx and real BondTx.
	for i := 0; i < 8; i++ {
		if _, err := pool.ProduceBlock(id, w.Address(), nil); err != nil {
			t.Fatalf("produce block %d: %v", i, err)
		}
	}

	pol := DefaultTestnetPolicy()
	pol.RequireOnChainBond = true
	pol.MinStakeAtomic = 100 * monetary.AtomicUnitsPerCoin
	reg := NewRegistry(pol, nil)

	// 1. Self-declared registration WITHOUT BondTx must be rejected!
	noBondReq, err := SignRegister(id, "fake-zero-cost", "", w.Address().Encode(), 120*monetary.AtomicUnitsPerCoin)
	if err != nil {
		t.Fatalf("sign register: %v", err)
	}
	if _, err := reg.RegisterWithPool(noBondReq, pool.Height(), pool); err == nil {
		t.Fatalf("expected registration without BondTx to be rejected under RequireOnChainBond=true")
	}

	// 2. Forged BondTx paid to attacker's OWN address instead of protocol StakingEscrowAddress must fail!
	forgedTx, err := w.CreateZKPayment(pool, w.Address(), 120*monetary.AtomicUnitsPerCoin, 10_000, zkpool.FormatBondMemo(valID))
	if err != nil {
		t.Fatalf("create forged tx: %v", err)
	}
	forgedReq := *noBondReq
	forgedReq.BondTx = forgedTx
	if _, err := reg.RegisterWithPool(&forgedReq, pool.Height(), pool); err == nil {
		t.Fatalf("expected forged self-transfer BondTx to be rejected!")
	}

	// 3. Real Goldilocks zk-STARK BondTx locked into protocol StakingEscrowAddress must SUCCEED!
	bondTx, err := zkpool.CreateStakingBondTx(w, pool, valID, 120*monetary.AtomicUnitsPerCoin, 10_000)
	if err != nil {
		t.Fatalf("create real bond tx: %v", err)
	}
	validReq := *noBondReq
	validReq.BondTx = bondTx
	rec, err := reg.RegisterWithPool(&validReq, pool.Height(), pool)
	if err != nil {
		t.Fatalf("valid on-chain BondTx registration failed: %v", err)
	}
	if !rec.BondVerified || rec.StakeAtomic != 120*monetary.AtomicUnitsPerCoin {
		t.Fatalf("unexpected validator bond record: %+v", rec)
	}

	// 4. Replaying the exact same BondTx (same or another validator) must be REJECTED!
	if _, err := reg.RegisterWithPool(&validReq, pool.Height(), pool); err == nil {
		t.Fatalf("expected BondTx replay to be rejected!")
	}
	id2, _ := pqcrypto.GenerateIdentity()
	req2, _ := SignRegister(id2, "replay-attacker", "", "", 120*monetary.AtomicUnitsPerCoin)
	req2.BondTx = bondTx
	if _, err := reg.RegisterWithPool(req2, pool.Height(), pool); err == nil {
		t.Fatalf("expected cross-validator BondTx replay to be rejected!")
	}
}

func TestEpochChurnLimitAndBootstrapGuard(t *testing.T) {
	genID, _ := pqcrypto.GenerateIdentity()
	pol := DefaultTestnetPolicy()
	pol.EpochBlocks = 20
	pol.MaxActivationsPerEpoch = 1
	pol.BootstrapGuardBlocks = 100
	reg := NewRegistry(pol, []pqcrypto.Hash{consensus.ValidatorID(genID)})

	stakes := []uint64{100, 500, 300}
	ids := make([]pqcrypto.Hash, 3)
	for i, s := range stakes {
		id, _ := pqcrypto.GenerateIdentity()
		ids[i] = consensus.ValidatorID(id)
		req, err := SignRegister(id, "cand", "", "", s*monetary.AtomicUnitsPerCoin)
		if err != nil {
			t.Fatalf("sign %d: %v", i, err)
		}
		if _, err := reg.Register(req, 10); err != nil {
			t.Fatalf("register %d: %v", i, err)
		}
	}

	// Before BootstrapGuardBlocks (100): zero new activations allowed.
	if changed, w := reg.AdvanceEpochWeights(40); changed || len(w) != 1 {
		t.Fatalf("expected bootstrap guard to block activations at h=40, got changed=%v active=%d", changed, len(w))
	}

	// At h=100: churn limit = 1 -> ONLY the 500 QTP validator activates!
	changed, w := reg.AdvanceEpochWeights(100)
	if !changed || len(w) != 2 {
		t.Fatalf("expected 1 activation at h=100, got changed=%v active=%d", changed, len(w))
	}
	if _, ok := w[ids[1]]; !ok {
		t.Fatalf("expected highest-stake (500 QTP) validator to activate first")
	}

	// At h=120: next epoch -> ONLY the 300 QTP validator activates!
	changed, w = reg.AdvanceEpochWeights(120)
	if !changed || len(w) != 3 {
		t.Fatalf("expected 1 activation at h=120, got changed=%v active=%d", changed, len(w))
	}
	if _, ok := w[ids[2]]; !ok {
		t.Fatalf("expected second-highest-stake (300 QTP) validator to activate at h=120")
	}
}

func TestMainnetProgressiveMinStakeRampAndGenesisWeight(t *testing.T) {
	pol := DefaultMainnetPolicy()
	if got := pol.EffectiveMinStakeAtomic(0); got != 250*monetary.AtomicUnitsPerCoin {
		t.Fatalf("Day-0 EffectiveMinStakeAtomic = %d, want 250 QTP", got)
	}
	if got := pol.EffectiveMinStakeAtomic(864_000); got != 106_250_000_000 {
		t.Fatalf("Day-30 EffectiveMinStakeAtomic = %d, want 1062.5 QTP (106250000000)", got)
	}
	if got := pol.EffectiveMinStakeAtomic(2_592_000); got != 268_750_000_000 {
		t.Fatalf("Day-90 EffectiveMinStakeAtomic = %d, want 2687.5 QTP (268750000000)", got)
	}
	if got := pol.EffectiveMinStakeAtomic(MainnetMinStakeRampBlocks); got != 10_000*monetary.AtomicUnitsPerCoin {
		t.Fatalf("Day-360 EffectiveMinStakeAtomic = %d, want 10000 QTP", got)
	}
	// Overflow-safety check at huge height.
	if got := pol.EffectiveMinStakeAtomic(^uint64(0)); got != 10_000*monetary.AtomicUnitsPerCoin {
		t.Fatalf("MaxUint64 EffectiveMinStakeAtomic = %d, want 10000 QTP", got)
	}

	// Zero-premine Genesis Catch-22 fix: Mainnet genesis validators start at 0 QTP self-bond
	// (unit BFT bootstrap weight 1 until auto-bonded) and convert 75% of block rewards into bonded
	// stake up to 250 QTP (25% remains immediately liquid for the Day-0 shielded pool), after which
	// 100% of block rewards are liquid.
	genID, _ := pqcrypto.GenerateIdentity()
	genVID := consensus.ValidatorID(genID)
	reg := NewRegistry(pol, []pqcrypto.Hash{genVID})
	if got := reg.TotalActiveStake(); got != 0 {
		t.Fatalf("Mainnet 0%%-premine Genesis validator initial self-bond = %d, want 0", got)
	}
	if wMap := reg.ActiveWeights(); wMap[genVID] != 1 {
		t.Fatalf("expected unit bootstrap BFT weight 1 for 0-stake genesis validator, got %d", wMap[genVID])
	}
	if pol.BootstrapGuardBlocks != 57_600 {
		t.Fatalf("expected MainnetBootstrapGuardBlks == 57600 (48h) for 15-30 Genesis validators, got %d", pol.BootstrapGuardBlocks)
	}
	auto1, liq1 := reg.AccrueGenesisAutoBond(genVID, 100*monetary.AtomicUnitsPerCoin)
	if auto1 != 75*monetary.AtomicUnitsPerCoin || liq1 != 25*monetary.AtomicUnitsPerCoin {
		t.Fatalf("expected 75/25 split, got auto=%d liq=%d", auto1, liq1)
	}
	// Mid-epoch (before epoch boundary): active voting weight must stay 1 (zero mid-view weight drift).
	if wMap := reg.ActiveWeights(); wMap[genVID] != 1 || reg.TotalActiveStake() != 0 {
		t.Fatalf("expected mid-epoch staged auto-bond not to shift active stake/weight yet, got weight=%d total=%d", wMap[genVID], reg.TotalActiveStake())
	}
	// Reach and cross the 250 QTP auto-bond target (needs 175 QTP more auto-bond from a 300 QTP reward -> clamps at 175 auto, 125 liquid).
	auto2, liq2 := reg.AccrueGenesisAutoBond(genVID, 300*monetary.AtomicUnitsPerCoin)
	if auto2 != 175*monetary.AtomicUnitsPerCoin || liq2 != 125*monetary.AtomicUnitsPerCoin {
		t.Fatalf("expected clamped auto-bond 175/125, got auto=%d liq=%d", auto2, liq2)
	}
	// Non-epoch height does not flush pending auto-bond.
	if ch, _ := reg.AdvanceEpochWeights(pol.EpochBlocks - 1); ch {
		t.Fatal("did not expect non-epoch height to flush staged auto-bond")
	}
	// Epoch boundary flushes PendingAutoBondAtomic -> StakeAtomic even during BootstrapGuardBlocks!
	if ch, wMap := reg.AdvanceEpochWeights(pol.EpochBlocks); !ch || wMap[genVID] != 250*monetary.AtomicUnitsPerCoin {
		t.Fatalf("expected epoch boundary to flush 250 QTP auto-bond, got changed=%v weight=%d", ch, wMap[genVID])
	}
	if got := reg.TotalActiveStake(); got != 250*monetary.AtomicUnitsPerCoin {
		t.Fatalf("Mainnet Genesis validator auto-bonded stake = %d, want 250 QTP", got)
	}
	// Once 250 QTP target is reached, BondVerified == true and subsequent rewards are 100% liquid.
	auto3, liq3 := reg.AccrueGenesisAutoBond(genVID, 40*monetary.AtomicUnitsPerCoin)
	if auto3 != 0 || liq3 != 40*monetary.AtomicUnitsPerCoin {
		t.Fatalf("expected 0/40 QTP after reaching target, got auto=%d liq=%d", auto3, liq3)
	}
	var vRec *ValidatorRecord
	for _, vr := range reg.List() {
		if vr.ValidatorID == genVID {
			vRec = vr
			break
		}
	}
	if vRec == nil || !vRec.BondVerified || vRec.AutoBondedAtomic != 250*monetary.AtomicUnitsPerCoin || vRec.PendingAutoBondAtomic != 0 {
		t.Fatalf("expected BondVerified=true, AutoBondedAtomic=250 QTP, PendingAutoBondAtomic=0, got %+v", vRec)
	}

	// Verify unbonding removes validator from active weights without restoring any virtual stake.
	gen2ID, _ := pqcrypto.GenerateIdentity()
	gen2VID := consensus.ValidatorID(gen2ID)
	reg.SeedGenesis([]pqcrypto.Hash{gen2VID})
	_, _ = reg.AccrueGenesisAutoBond(gen2VID, 40*monetary.AtomicUnitsPerCoin)
	unbReq, err := SignUnbond(gen2ID, 5)
	if err != nil {
		t.Fatalf("SignUnbond: %v", err)
	}
	if uRec, err := reg.Unbond(unbReq, 5); err != nil || uRec.PendingAutoBondAtomic != 0 {
		t.Fatalf("expected Unbond to clear PendingAutoBondAtomic, err=%v rec=%+v", err, uRec)
	}
	if wMap := reg.ActiveWeights(); wMap[gen2VID] != 0 {
		t.Fatalf("expected unbonding validator to have 0 voting weight, got %d", wMap[gen2VID])
	}

	// End-to-end on-chain zk-STARK bond enforcement across the progressive ramp:
	// Mint 2 blocks of 500 QTP each so candidate holds clean notes >= 300 QTP for BondTx proving.
	candID, _ := pqcrypto.GenerateIdentity()
	valID := consensus.ValidatorID(candID)
	w := zkpool.NewZKWallet(candID)
	testPoolPol := monetary.Policy{
		MaxSupply:       monetary.DefaultMaxSupply,
		InitialReward:   500 * monetary.AtomicUnitsPerCoin,
		HalvingInterval: 1_000,
	}
	pool := zkpool.NewZKPool(testPoolPol, nil)
	for i := 0; i < 2; i++ {
		if _, err := pool.ProduceBlock(candID, w.Address(), nil); err != nil {
			t.Fatalf("produce block %d: %v", i, err)
		}
	}
	if _, err := w.Scan(pool); err != nil {
		t.Fatalf("scan: %v", err)
	}

	// 1. 200 QTP bond at Day 0 (h=100) MUST BE REJECTED (below 250 QTP floor).
	lowBond, err := zkpool.CreateStakingBondTx(w, pool, valID, 200*monetary.AtomicUnitsPerCoin, 10_000)
	if err != nil {
		t.Fatalf("create 200 QTP bond: %v", err)
	}
	lowReq, _ := SignRegister(candID, "low-day0", "", "", 200*monetary.AtomicUnitsPerCoin)
	lowReq.BondTx = lowBond
	if _, err := reg.RegisterWithPool(lowReq, 100, pool); err == nil {
		t.Fatal("expected 200 QTP bond to be rejected below Day-0 250 QTP floor")
	}

	// 2. 300 QTP bond at Day 360 (h=10,368,000) MUST BE REJECTED (below 10,000 QTP ceiling).
	okBond, err := zkpool.CreateStakingBondTx(w, pool, valID, 300*monetary.AtomicUnitsPerCoin, 10_000)
	if err != nil {
		t.Fatalf("create 300 QTP bond: %v", err)
	}
	okReq, _ := SignRegister(candID, "day0-val", "", "", 300*monetary.AtomicUnitsPerCoin)
	okReq.BondTx = okBond
	if _, err := reg.RegisterWithPool(okReq, MainnetMinStakeRampBlocks, pool); err == nil {
		t.Fatal("expected 300 QTP bond to be rejected at Day-360 10,000 QTP ceiling")
	}

	// 3. Same 300 QTP bond at Day 0 (h=100) MUST SUCCEED cleanly!
	rec, err := reg.RegisterWithPool(okReq, 100, pool)
	if err != nil {
		t.Fatalf("expected 300 QTP Day-0 mainnet validator bond to succeed, got: %v", err)
	}
	if !rec.BondVerified || rec.StakeAtomic != 300*monetary.AtomicUnitsPerCoin {
		t.Fatalf("unexpected Day-0 validator record: %+v", rec)
	}
}

func TestGenesisAutoBond21Validators360DaySimulation(t *testing.T) {
	pol := DefaultMainnetPolicy()
	mp := monetary.MainnetPolicy()
	valSubPerBlk, _ := mp.BlockSubsidySplit(1, 0, 0)
	if valSubPerBlk == 0 {
		t.Fatal("expected non-zero Epoch-0 validator subsidy")
	}
	target := uint64(MainnetBootstrapMinStakeQTP) * monetary.AtomicUnitsPerCoin

	for _, n := range []int{21, 30} {
		ids := make([]pqcrypto.Hash, n)
		for i := 0; i < n; i++ {
			id, err := pqcrypto.GenerateIdentity()
			if err != nil {
				t.Fatalf("gen val %d: %v", i, err)
			}
			ids[i] = consensus.ValidatorID(id)
		}
		reg := NewRegistry(pol, ids)
		for h := uint64(1); h <= pol.BootstrapGuardBlocks; h++ {
			proposer := ids[int(h-1)%n]
			reg.AccrueGenesisAutoBond(proposer, valSubPerBlk)
			if h%pol.EpochBlocks == 0 {
				reg.AdvanceEpochWeights(h)
			}
		}
		byID := make(map[pqcrypto.Hash]*ValidatorRecord, n)
		for _, rec := range reg.List() {
			byID[rec.ValidatorID] = rec
		}
		for i, id := range ids {
			rec, ok := byID[id]
			if !ok || rec == nil {
				t.Fatalf("N=%d missing validator %d", n, i)
			}
			if rec.StakeAtomic < target {
				t.Fatalf("N=%d validator %d auto-bonded %d < target %d at guard expiry #%d",
					n, i, rec.StakeAtomic, target, pol.BootstrapGuardBlocks)
			}
			if !rec.BondVerified {
				t.Fatalf("N=%d validator %d expected BondVerified=true at #%d", n, i, pol.BootstrapGuardBlocks)
			}
		}
	}

	// Verify 64 * EffectiveMinStakeAtomic(h) stays strictly below cumulative emitted validator supply
	// at both Day 90 (2,592,000) and Day 360 (10,368,000).
	for _, tc := range []struct {
		label  string
		height uint64
	}{
		{"Day-90", 2_592_000},
		{"Day-360", MainnetMinStakeRampBlocks},
	} {
		cumValSupply := valSubPerBlk * tc.height
		needed64 := uint64(MaxValidators) * pol.EffectiveMinStakeAtomic(tc.height)
		if needed64 >= cumValSupply {
			t.Fatalf("%s: 64*EffectiveMinStake (%d) >= cumulative validator supply (%d)",
				tc.label, needed64, cumValSupply)
		}
	}
}

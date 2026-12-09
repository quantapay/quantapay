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
	if got := pol.EffectiveMinStakeAtomic(864_000); got != 3_500*monetary.AtomicUnitsPerCoin {
		t.Fatalf("Day-30 EffectiveMinStakeAtomic = %d, want 3500 QTP", got)
	}
	if got := pol.EffectiveMinStakeAtomic(MainnetMinStakeRampBlocks); got != 10_000*monetary.AtomicUnitsPerCoin {
		t.Fatalf("Day-90 EffectiveMinStakeAtomic = %d, want 10000 QTP", got)
	}
	// Overflow-safety check at huge height.
	if got := pol.EffectiveMinStakeAtomic(^uint64(0)); got != 10_000*monetary.AtomicUnitsPerCoin {
		t.Fatalf("MaxUint64 EffectiveMinStakeAtomic = %d, want 10000 QTP", got)
	}

	// Genesis validator bootstrap weight uses Day-0 floor (250 * 10 = 2,500 QTP), not 100,000 QTP,
	// so real Day-1 community validators can achieve >2/3 supermajority within Week 1-2!
	genID, _ := pqcrypto.GenerateIdentity()
	reg := NewRegistry(pol, []pqcrypto.Hash{consensus.ValidatorID(genID)})
	if got := reg.TotalActiveStake(); got != 2_500*monetary.AtomicUnitsPerCoin {
		t.Fatalf("Mainnet Genesis validator initial weight = %d, want 2500 QTP", got)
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

	// 2. 300 QTP bond at Day 90 (h=2,592,000) MUST BE REJECTED (below 10,000 QTP ceiling).
	okBond, err := zkpool.CreateStakingBondTx(w, pool, valID, 300*monetary.AtomicUnitsPerCoin, 10_000)
	if err != nil {
		t.Fatalf("create 300 QTP bond: %v", err)
	}
	okReq, _ := SignRegister(candID, "day0-val", "", "", 300*monetary.AtomicUnitsPerCoin)
	okReq.BondTx = okBond
	if _, err := reg.RegisterWithPool(okReq, MainnetMinStakeRampBlocks, pool); err == nil {
		t.Fatal("expected 300 QTP bond to be rejected at Day-90 10,000 QTP ceiling")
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

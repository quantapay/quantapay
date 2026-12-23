package node

import (
	"crypto/sha256"
	"encoding/json"
	"testing"
	"time"

	"pqpay/pkg/consensus"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/staking"
	"pqpay/pkg/swap"
	"pqpay/pkg/zkpool"
)

// TestHandleRemoteSnapshotAuthenticatesAuxAndPreventsPartialMutation verifies Pass 1-1.
func TestHandleRemoteSnapshotAuthenticatesAuxAndPreventsPartialMutation(t *testing.T) {
	v1, _ := pqcrypto.GenerateIdentity()
	v2, _ := pqcrypto.GenerateIdentity()
	v3, _ := pqcrypto.GenerateIdentity()
	v4, _ := pqcrypto.GenerateIdentity()
	ids := []*pqcrypto.Identity{v1, v2, v3, v4}
	roster := []string{
		consensus.ValidatorID(v1).Hex(),
		consensus.ValidatorID(v2).Hex(),
		consensus.ValidatorID(v3).Hex(),
		consensus.ValidatorID(v4).Hex(),
	}

	src, err := Start(Config{
		DataDir:       t.TempDir(),
		ChainID:       zkpool.MainnetChainID,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validators:    roster,
		BlockInterval: time.Hour,
		Policy:        monetary.MainnetPolicy(),
	})
	if err != nil {
		t.Fatalf("start src: %v", err)
	}
	defer src.Stop()

	dst, err := Start(Config{
		DataDir:       t.TempDir(),
		ChainID:       zkpool.MainnetChainID,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validators:    roster,
		BlockInterval: time.Hour,
		Policy:        monetary.MainnetPolicy(),
	})
	if err != nil {
		t.Fatalf("start dst: %v", err)
	}
	defer dst.Stop()

	// Build a valid QC-signed block #1 carrying src's pre-block AppStateRoot.
	src.pool.SetAppStateRoot(src.ComputeAppStateRoot())
	blk, err := src.pool.ProduceBlockWithOpsAndReleases(v1, zkpool.NewZKWallet(v1).Address(), nil, nil, nil)
	if err != nil {
		t.Fatalf("ProduceBlock: %v", err)
	}
	hd := blk.HeaderDigest()
	var qc []*zkpool.ZKVote
	for _, id := range ids[:3] {
		vote, verr := zkpool.SignZKVote(id, blk.Height, blk.Round, hd)
		if verr != nil {
			t.Fatalf("SignZKVote: %v", verr)
		}
		qc = append(qc, vote)
	}
	blk.QuorumCert = qc
	src.onBlockCommitted(blk)

	goodSnap := src.buildFullPoolSnapshot()
	if goodSnap == nil || len(goodSnap.AuxStateJSON) == 0 {
		t.Fatal("expected non-empty AuxStateJSON from buildFullPoolSnapshot")
	}

	// 1. Tamper AuxStateJSON -> dst MUST reject BEFORE mutating dst.pool!
	var tampered poolAuxSnapshot
	if err := json.Unmarshal(goodSnap.AuxStateJSON, &tampered); err != nil {
		t.Fatalf("unmarshal aux: %v", err)
	}
	if tampered.Runtime != nil {
		tampered.Runtime.MinTxFee += 99999
	}
	badRaw, _ := json.Marshal(&tampered)
	badSnap := *goodSnap
	badSnap.AuxStateJSON = badRaw
	dst.handleRemoteSnapshot(&badSnap)
	if dst.pool.Height() != 0 {
		t.Fatalf("HIGH (Pass 1-1): tampered AuxStateJSON mutated dst.pool to height %d", dst.pool.Height())
	}

	// 2. Valid authenticated PreTipAux snapshot MUST succeed and match src.ComputeAppStateRoot().
	dst.handleRemoteSnapshot(goodSnap)
	if dst.pool.Height() != 1 {
		t.Fatalf("expected valid snapshot to advance dst.pool to height 1, got %d", dst.pool.Height())
	}
	if dst.ComputeAppStateRoot() != src.ComputeAppStateRoot() {
		t.Fatalf("expected AppStateRoot parity after PreTipAux snapshot sync")
	}
}

// TestPruneStateOpsEvictsStaleAndAdmitsCommittedSwapFundingTx verifies Pass 1-2 & Pass 1-4.
func TestPruneStateOpsEvictsStaleAndAdmitsCommittedSwapFundingTx(t *testing.T) {
	d, err := Start(Config{
		DataDir:       t.TempDir(),
		ChainID:       zkpool.TestnetChainID,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		BlockInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer d.Stop()

	// Inject stale/invalid op directly into d.stateOpPool -> pruneStateOps MUST evict it.
	stale := zkpool.StateOp{Kind: 99, Payload: []byte("{}")}
	d.mu.Lock()
	d.stateOpPool[stale.OpID()] = stale
	d.mu.Unlock()
	d.pruneStateOps(&zkpool.ZKBlock{Height: 1})
	if got := d.stateOpPoolSize(); got != 0 {
		t.Fatalf("expected stale op to be pruned from stateOpPool (Pass 1-2), got %d", got)
	}

	// Pass 1-4: StateOpSwapLock with already-committed FundingTx MUST be admitted by admitStateOp.
	blk1, err := d.ProduceBlockNow()
	if err != nil || blk1 == nil {
		t.Fatalf("ProduceBlockNow 1: %v", err)
	}
	initID, _ := pqcrypto.GenerateIdentity()
	rcptID, _ := pqcrypto.GenerateIdentity()
	initW := zkpool.NewZKWallet(initID)
	rcptW := zkpool.NewZKWallet(rcptID)
	seedTx, err := d.wallet.CreateZKPayment(d.pool, initW.Address(), 2*monetary.AtomicUnitsPerCoin, d.EffectiveMinFee(), []byte("seed"))
	if err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := d.pool.ProduceBlock(d.identity, d.rewardAddr, []*zkpool.ZKTransaction{seedTx}); err != nil {
		t.Fatalf("mine seed: %v", err)
	}
	preimage := make([]byte, 32)
	preimage[0] = 0x33
	req, err := swap.SignCreateSwap(initID, &swap.CreateSwapRequest{
		Direction:        "QTP_TO_EVM",
		RecipientPKHash:  rcptID.SpendPKHash,
		RecipientAddress: rcptW.Address().Encode(),
		RefundAddress:    initW.Address().Encode(),
		QTPAmountAtomic:  500_000,
		HashLock:         sha256.Sum256(preimage),
		EVMChain:         "Base",
		EVMToken:         "USDC",
		EVMAmount:        "5.00",
		RefundBlocks:     10,
		Nonce:            5,
	})
	if err != nil {
		t.Fatalf("SignCreateSwap: %v", err)
	}
	_, _, memo, err := swap.ComputeEscrowBinding(initID.SpendPKHash, req)
	if err != nil {
		t.Fatalf("ComputeEscrowBinding: %v", err)
	}
	ftx, err := zkpool.CreateSwapFundingTx(initW, d.pool, memo, 500_000, d.EffectiveMinFee())
	if err != nil {
		t.Fatalf("CreateSwapFundingTx: %v", err)
	}
	if _, err := d.pool.ProduceBlock(d.identity, d.rewardAddr, []*zkpool.ZKTransaction{ftx}); err != nil {
		t.Fatalf("mine funding tx: %v", err)
	}
	req.FundingTx = ftx
	lockOp, err := swap.EncodeLockStateOp(req)
	if err != nil {
		t.Fatalf("EncodeLockStateOp: %v", err)
	}
	if !d.admitStateOp(lockOp) {
		t.Fatal("expected admitStateOp to accept valid StateOpSwapLock with already-committed FundingTx (Pass 1-4)")
	}
}

// TestSubmitConsensusStakingOpRejectsWhenPoolFull verifies Pass 6-2.
func TestSubmitConsensusStakingOpRejectsWhenPoolFull(t *testing.T) {
	v1, _ := pqcrypto.GenerateIdentity()
	v2, _ := pqcrypto.GenerateIdentity()
	v3, _ := pqcrypto.GenerateIdentity()
	d, err := Start(Config{
		DataDir:       t.TempDir(),
		ChainID:       zkpool.TestnetChainID,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validators:    []string{consensus.ValidatorID(v1).Hex(), consensus.ValidatorID(v2).Hex(), consensus.ValidatorID(v3).Hex()},
		BlockInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer d.Stop()

	newVal, _ := pqcrypto.GenerateIdentity()
	regReq, err := staking.SignRegister(newVal, "full-test", "127.0.0.1:9000", zkpool.NewZKWallet(newVal).Address().Encode(), 100*monetary.AtomicUnitsPerCoin)
	if err != nil {
		t.Fatalf("SignRegister: %v", err)
	}
	op, err := staking.EncodeRegisterOp(regReq)
	if err != nil {
		t.Fatalf("EncodeRegisterOp: %v", err)
	}
	d.mu.Lock()
	for i := 0; i < maxStateOpMempool; i++ {
		id := pqcrypto.HashDomain("fill.stateop", []byte{byte(i), byte(i >> 8)})
		d.stateOpPool[id] = zkpool.StateOp{Kind: 1, Payload: id[:]}
	}
	d.mu.Unlock()
	if _, err := d.submitConsensusStakingOp(op, nil); err == nil {
		t.Fatal("expected submitConsensusStakingOp to return error when stateOpPool is full (Pass 6-2)")
	}
}

// TestHandleRemoteVoteDiscardsStaleAfterHeightAdvance verifies Pass 1-6.
func TestHandleRemoteVoteDiscardsStaleAfterHeightAdvance(t *testing.T) {
	v1, _ := pqcrypto.GenerateIdentity()
	v2, _ := pqcrypto.GenerateIdentity()
	v3, _ := pqcrypto.GenerateIdentity()
	d, err := Start(Config{
		DataDir:       t.TempDir(),
		ChainID:       zkpool.TestnetChainID,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validators:    []string{consensus.ValidatorID(v1).Hex(), consensus.ValidatorID(v2).Hex(), consensus.ValidatorID(v3).Hex()},
		BlockInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer d.Stop()

	// Advance trackedHeight to 1 while pool.Height stays 0 to simulate concurrent commit race.
	d.bft.mu.Lock()
	d.bft.trackedHeight = 1
	d.bft.mu.Unlock()

	vote, err := zkpool.SignZKPhaseVote(v1, 1, 0, zkpool.VotePhasePrevote, pqcrypto.HashDomain("stale", []byte("1")))
	if err != nil {
		t.Fatalf("SignZKVotePhase: %v", err)
	}
	d.handleRemoteVote(vote)
	d.bft.mu.Lock()
	sightings := len(d.bft.voterSightings)
	d.bft.mu.Unlock()
	if sightings != 0 {
		t.Fatalf("expected stale vote at trackedHeight=1 to be discarded (Pass 1-6), got %d sightings", sightings)
	}
}

// TestStrictHandleRemoteBlockRejectsZeroAppStateRootAndBadStateOps verifies Pass 1-5.
func TestStrictHandleRemoteBlockRejectsZeroAppStateRootAndBadStateOps(t *testing.T) {
	v1, _ := pqcrypto.GenerateIdentity()
	v2, _ := pqcrypto.GenerateIdentity()
	v3, _ := pqcrypto.GenerateIdentity()
	roster := []string{consensus.ValidatorID(v1).Hex(), consensus.ValidatorID(v2).Hex(), consensus.ValidatorID(v3).Hex()}
	d, err := Start(Config{
		DataDir:       t.TempDir(),
		ChainID:       zkpool.MainnetChainID,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validators:    roster,
		BlockInterval: time.Hour,
		Policy:        monetary.MainnetPolicy(),
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer d.Stop()

	// Build a strict block #1 with zero AppStateRoot and a valid QC -> MUST be rejected.
	blk, err := d.pool.BuildCandidateBlockWithOpsAndReleases(v1, zkpool.NewZKWallet(v1).Address(), nil, nil, nil, 0)
	if err != nil {
		t.Fatalf("BuildCandidateBlock: %v", err)
	}
	blk.AppStateRoot = pqcrypto.Hash{}
	hd := blk.HeaderDigest()
	for _, id := range []*pqcrypto.Identity{v1, v2, v3} {
		v, _ := zkpool.SignZKVote(id, blk.Height, blk.Round, hd)
		blk.QuorumCert = append(blk.QuorumCert, v)
	}
	d.handleRemoteBlock(blk)
	if d.pool.Height() != 0 {
		t.Fatalf("expected handleRemoteBlock to reject zero AppStateRoot on strict chain (Pass 1-5)")
	}
	d.handleRemoteSyncBatch([]*zkpool.ZKBlock{blk}, false)
	if d.pool.Height() != 0 {
		t.Fatalf("expected handleRemoteSyncBatch to reject zero AppStateRoot on strict chain (Pass 1-5)")
	}
}

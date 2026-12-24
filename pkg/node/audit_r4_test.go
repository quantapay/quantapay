package node

import (
	"encoding/json"
	"testing"
	"time"

	"pqpay/pkg/consensus"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	pqruntime "pqpay/pkg/runtime"
	"pqpay/pkg/staking"
	"pqpay/pkg/storage"
	"pqpay/pkg/zkpool"
)

// TestBFTRejectsInvalidVotePhaseNoLivenessPoisoning verifies R4-P1-1.
func TestBFTRejectsInvalidVotePhaseNoLivenessPoisoning(t *testing.T) {
	v1, _ := pqcrypto.GenerateIdentity()
	v2, _ := pqcrypto.GenerateIdentity()
	v3, _ := pqcrypto.GenerateIdentity()
	roster := []string{
		consensus.ValidatorID(v1).Hex(),
		consensus.ValidatorID(v2).Hex(),
		consensus.ValidatorID(v3).Hex(),
	}
	d, err := Start(Config{
		DataDir:       t.TempDir(),
		ChainID:       zkpool.TestnetChainID,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validators:    roster,
		BlockInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer d.Stop()

	digest := pqcrypto.HashDomain("r4.phase.test", []byte("blk1"))
	badVote, err := zkpool.SignZKPhaseVote(v1, 1, 0, 99, digest)
	if err != nil {
		t.Fatalf("SignZKPhaseVote(99): %v", err)
	}
	d.handleRemoteVote(badVote)

	d.bft.mu.Lock()
	rk := digestRoundKey{digest: digest, round: 0}
	if len(d.bft.commitsByDigest[rk]) != 0 {
		d.bft.mu.Unlock()
		t.Fatal("HIGH (R4-P1-1): invalid vote Phase=99 poisoned commitsByDigest")
	}
	if len(d.bft.prevotesByDigest[rk]) != 0 {
		d.bft.mu.Unlock()
		t.Fatal("HIGH (R4-P1-1): invalid vote Phase=99 poisoned prevotesByDigest")
	}
	d.bft.mu.Unlock()

	// Also ensure recordVoteLocked itself ignores invalid phase directly.
	d.bft.mu.Lock()
	d.recordVoteLocked(badVote)
	gotCommits := len(d.bft.commitsByDigest[rk])
	gotSightings := len(d.bft.voterSightings)
	d.bft.mu.Unlock()
	if gotCommits != 0 || gotSightings != 0 {
		t.Fatalf("expected recordVoteLocked to ignore invalid phase, got commits=%d sightings=%d", gotCommits, gotSightings)
	}
}

// TestRestartPreservesPreTipAuxForSnapshotSync verifies R4-P1-2.
func TestRestartPreservesPreTipAuxForSnapshotSync(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{
		DataDir:       dir,
		ChainID:       zkpool.MainnetChainID,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		BlockInterval: time.Hour,
	}
	d, err := Start(cfg)
	if err != nil {
		t.Fatalf("Start 1: %v", err)
	}
	blk, err := d.ProduceBlockNow()
	if err != nil {
		t.Fatalf("ProduceBlockNow: %v", err)
	}
	d.saveCheckpointLocked()
	d.Stop()

	d2, err := Start(cfg)
	if err != nil {
		t.Fatalf("Start 2: %v", err)
	}
	defer d2.Stop()

	snap := d2.buildFullPoolSnapshot()
	if snap == nil || len(snap.AuxStateJSON) == 0 {
		t.Fatal("expected snapshot with AuxStateJSON after restart")
	}
	var aux poolAuxSnapshot
	if err := json.Unmarshal(snap.AuxStateJSON, &aux); err != nil {
		t.Fatalf("unmarshal AuxStateJSON: %v", err)
	}
	if !aux.PreTipAux {
		t.Fatal("expected restarted node snapshot to preserve PreTipAux=true (R4-P1-2)")
	}
	if !blk.AppStateRoot.IsZero() {
		if got := computeAppStateRootFromAux(&aux); got != blk.AppStateRoot {
			t.Fatalf("restarted PreTipAux AppStateRoot mismatch: got %s want %s", got.Short(), blk.AppStateRoot.Short())
		}
	}
}

// TestWALStaleMetaSkippedAfterCheckpointCrashWindow verifies R4-P1-3.
func TestWALStaleMetaSkippedAfterCheckpointCrashWindow(t *testing.T) {
	dir := t.TempDir()
	store, err := storage.Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	id, _ := pqcrypto.GenerateIdentity()
	pool := zkpool.NewZKPool(monetary.DevnetStreamingPolicy(), nil)
	rt1 := &pqruntime.RuntimeBundle{
		Version:           1,
		Name:              "old-rt",
		MinTxFee:          10_000,
		MaxBlockGas:       10_000_000,
		ZeroKnowledgeMode: true,
		Policy:            pool.Policy(),
		Crypto:            pqruntime.DefaultCryptoRegistry(),
	}
	rt2 := rt1.Clone()
	rt2.Version = 2
	rt2.Name = "new-rt-checkpoint"
	rt2.MinTxFee = 20_000

	// Save checkpoint v1 -> append stale WALRecordMeta at height 0 (simulating pre-checkpoint crash leftover).
	if err := store.SaveCheckpoint(&storage.DiskState{
		Pool:    pool.Snapshot(),
		Runtime: rt1,
	}); err != nil {
		t.Fatalf("SaveCheckpoint 1: %v", err)
	}
	if err := store.AppendMeta(&storage.MetaState{
		Height:  0,
		Runtime: rt1,
	}); err != nil {
		t.Fatalf("AppendMeta stale: %v", err)
	}
	// Simulate crash window: write newer checkpoint v2 directly WITHOUT truncating blocks.wal.
	// SaveCheckpoint increments checkpointGen to 2; preserve the stale WAL bytes written under gen 1.
	st2 := &storage.DiskState{
		Pool:    pool.Snapshot(),
		Runtime: rt2,
	}
	// Close, save stale WAL record, save newer checkpoint, then re-append gen=1 stale meta at same height.
	// (AppendMeta stamps current gen, so verify gen=1 < gen=2 using a second Store handle mimicking crash.)
	if err := store.SaveCheckpoint(st2); err != nil {
		t.Fatalf("SaveCheckpoint 2: %v", err)
	}
	// Re-open fresh handle still at gen=1 to simulate pre-resetWALLocked stale entry with gen=1 at Height=0.
	_ = store.Close()

	storeOld, err := storage.Open(dir)
	if err != nil {
		t.Fatalf("Open storeOld: %v", err)
	}
	// Without calling LoadStateWithWAL, storeOld.checkpointGen == 0 (strictly < baseCheckpointGen == 2).
	if err := storeOld.AppendMeta(&storage.MetaState{
		Height:  0,
		Runtime: rt1,
	}); err != nil {
		t.Fatalf("AppendMeta gen0: %v", err)
	}
	_ = storeOld.Close()

	d, err := Start(Config{
		DataDir:       dir,
		ChainID:       zkpool.TestnetChainID,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		BlockInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer d.Stop()

	if got := d.host.ActiveRuntime().Version; got != 2 {
		t.Fatalf("MEDIUM (R4-P1-3): stale pre-checkpoint WALRecordMeta reverted Runtime.Version from 2 to %d", got)
	}
	// Stop cleanly (which saves checkpoint gen=3 and truncates WAL), then simulate a
	// legitimate post-checkpoint WALRecordMeta written at Height=0 under the matching gen.
	d.Stop()
	storePost, err := storage.Open(dir)
	if err != nil {
		t.Fatalf("Open storePost: %v", err)
	}
	if _, err := storePost.LoadStateWithWAL(); err != nil {
		t.Fatalf("LoadStateWithWAL storePost: %v", err)
	}
	rt3 := rt2.Clone()
	rt3.Version = 3
	rt3.Name = "post-checkpoint-rt"
	rt3.MinTxFee = 30_000
	if err := storePost.AppendMeta(&storage.MetaState{
		Height:  0,
		Runtime: rt3,
	}); err != nil {
		t.Fatalf("AppendMeta post-checkpoint: %v", err)
	}
	_ = storePost.Close()
	_ = id
	_ = staking.DefaultTestnetPolicy

	d2, err := Start(Config{
		DataDir:       dir,
		ChainID:       zkpool.TestnetChainID,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		BlockInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("Start 2: %v", err)
	}
	defer d2.Stop()
	if got := d2.host.ActiveRuntime().Version; got != 3 {
		t.Fatalf("expected post-checkpoint WALRecordMeta at same height to replay Runtime.Version=3, got %d", got)
	}
}

// TestDuplicateMempoolTxSkipsRedundantVerification verifies R4-P1-4.
func TestDuplicateMempoolTxSkipsRedundantVerification(t *testing.T) {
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

	// Insert a dummy transaction with intentionally invalid proof directly into mempool.
	// If dedup runs BEFORE VerifyZKTransaction, validateAndAdmitZKTx and SubmitRawZKTransaction
	// will return early without running STARK verification or penalizing the peer.
	tx := &zkpool.ZKTransaction{
		Version: 2,
		Fee:     d.EffectiveMinFee() + 1000,
	}
	id := pqcrypto.Hash(tx.SigHash())
	d.mu.Lock()
	d.mempool[id] = tx
	d.mu.Unlock()

	admit, penalty, reason := d.validateAndAdmitZKTx(tx)
	if admit || penalty != 0 || reason != "duplicate transaction" {
		t.Fatalf("expected duplicate mempool tx to short-circuit cleanly, got admit=%v penalty=%d reason=%q (R4-P1-4)", admit, penalty, reason)
	}
	if err := d.SubmitRawZKTransaction(tx); err != nil {
		t.Fatalf("expected SubmitRawZKTransaction to short-circuit duplicate mempool tx with nil error, got %v (R4-P1-4)", err)
	}
}

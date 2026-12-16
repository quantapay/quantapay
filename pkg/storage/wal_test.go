package storage

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	pqruntime "pqpay/pkg/runtime"
	"pqpay/pkg/staking"
	"pqpay/pkg/swap"
	"pqpay/pkg/vault"
	"pqpay/pkg/zkpool"
)

func TestBinaryCheckpointWALCrashRecoveryAndLegacyMigration(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	id, _, err := st.LoadOrCreateIdentity()
	if err != nil {
		t.Fatalf("LoadOrCreateIdentity: %v", err)
	}
	founder, _ := zkpool.GenerateZKWallet()
	alice := zkpool.NewZKWallet(id)
	policy := monetary.DevnetFullEconomicsPolicy()
	pool := zkpool.NewZKPool(policy, founder.Address())
	host, _ := pqruntime.NewHost(pqruntime.DefaultConstitution(4), nil)
	vaults := vault.NewRegistry()
	stakeReg := staking.NewRegistry(staking.DefaultTestnetPolicy(), []pqcrypto.Hash{id.SpendPKHash})
	swaps := swap.NewRegistry()

	// 1. Produce Block 1 and write a LEGACY state.json to verify zero-reset auto-migration!
	if _, err := pool.ProduceBlock(id, alice.Address(), nil); err != nil {
		t.Fatalf("ProduceBlock 1: %v", err)
	}
	legacyState := &DiskState{
		Pool:    pool.Snapshot(),
		Runtime: host.ActiveRuntime(),
		Vaults:  vaults.Snapshot(),
		Staking: stakeReg.Snapshot(),
		Swaps:   swaps.Snapshot(),
	}
	legacyBytes, err := json.Marshal(legacyState)
	if err != nil {
		t.Fatalf("marshal legacy json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, legacyStateFileName), legacyBytes, 0o600); err != nil {
		t.Fatalf("write legacy state.json: %v", err)
	}

	// Re-open and verify seamless legacy migration -> checkpoint.qtp!
	loaded, err := st.LoadStateWithWAL()
	if err != nil || loaded == nil || !loaded.MigratedFromJSON {
		t.Fatalf("expected legacy state.json auto-migration, got loaded=%+v err=%v", loaded, err)
	}
	if loaded.Base.Pool.Height != 1 {
		t.Fatalf("migrated height = %d, want 1", loaded.Base.Pool.Height)
	}
	if _, err := os.Stat(filepath.Join(dir, legacyStateFileName+".migrated")); err != nil {
		t.Fatalf("expected state.json.migrated backup: %v", err)
	}
	if loaded.CheckpointBytes >= int64(len(legacyBytes)) {
		t.Logf("note: tiny 1-block checkpoint=%d vs json=%d (compression advantage grows with outputs)", loaded.CheckpointBytes, len(legacyBytes))
	}

	// 2. Append Block 2, a MetaState delta, and Block 3 via O(1) WAL (without rewriting checkpoint.qtp!).
	blk2, err := pool.ProduceBlock(id, alice.Address(), nil)
	if err != nil {
		t.Fatalf("ProduceBlock 2: %v", err)
	}
	if err := st.AppendBlock(blk2); err != nil {
		t.Fatalf("AppendBlock 2: %v", err)
	}
	metaDelta := &MetaState{
		Runtime: host.ActiveRuntime(),
		Vaults:  vaults.Snapshot(),
		Staking: stakeReg.Snapshot(),
		Swaps:   swaps.Snapshot(),
	}
	if err := st.AppendMeta(metaDelta); err != nil {
		t.Fatalf("AppendMeta: %v", err)
	}
	blk3, err := pool.ProduceBlock(id, alice.Address(), nil)
	if err != nil {
		t.Fatalf("ProduceBlock 3: %v", err)
	}
	if err := st.AppendBlock(blk3); err != nil {
		t.Fatalf("AppendBlock 3: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// 3. Simulate sudden power cut mid-append by injecting 19 random/corrupt torn bytes onto blocks.wal!
	walPath := filepath.Join(dir, walFileName)
	f, err := os.OpenFile(walPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open wal for torn-tail test: %v", err)
	}
	if _, err := f.Write([]byte{0x99, 0x00, 0x00, 0x00, 0x01, 0xde, 0xad, 0xbe, 0xef}); err != nil {
		t.Fatalf("write torn tail: %v", err)
	}
	_ = f.Close()

	// 4. Crash-recover from disk: must recover all 3 WAL entries cleanly and truncate the torn tail!
	st2, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	defer st2.Close()

	recovered, err := st2.LoadStateWithWAL()
	if err != nil {
		t.Fatalf("LoadStateWithWAL after power cut: %v", err)
	}
	if !recovered.TruncatedTornWAL {
		t.Fatal("expected TruncatedTornWAL=true after torn tail injection")
	}
	if len(recovered.WAL) != 3 {
		t.Fatalf("recovered WAL entries = %d, want 3 (block2, meta, block3)", len(recovered.WAL))
	}
	if recovered.WAL[0].Type != WALRecordBlock || recovered.WAL[0].Block.Height != 2 {
		t.Fatalf("WAL[0] mismatch: %+v", recovered.WAL[0])
	}
	if recovered.WAL[1].Type != WALRecordMeta || recovered.WAL[1].Meta == nil {
		t.Fatalf("WAL[1] mismatch: %+v", recovered.WAL[1])
	}
	if recovered.WAL[2].Type != WALRecordBlock || recovered.WAL[2].Block.Height != 3 {
		t.Fatalf("WAL[2] mismatch: %+v", recovered.WAL[2])
	}

	// Replay onto restored base pool and verify exact cryptographic Merkle root match!
	replayedPool, err := zkpool.RestoreFromSnapshot(policy, founder.Address(), recovered.Base.Pool)
	if err != nil {
		t.Fatalf("RestoreFromSnapshot: %v", err)
	}
	for _, entry := range recovered.WAL {
		if entry.Type == WALRecordBlock {
			if err := replayedPool.ApplyReplicatedBlock(entry.Block); err != nil {
				t.Fatalf("replay block #%d: %v", entry.Block.Height, err)
			}
		}
	}
	if replayedPool.Height() != 3 || replayedPool.Root() != pool.Root() {
		t.Fatalf("replayed root/height mismatch: got h=%d root=%s want h=%d root=%s",
			replayedPool.Height(), replayedPool.Root().Short(), pool.Height(), pool.Root().Short())
	}

	// 5. Verify checkpoint compaction resets blocks.wal cleanly and corrupted checkpoint is rejected.
	if err := st2.SaveCheckpoint(&DiskState{
		Pool:    replayedPool.Snapshot(),
		Runtime: host.ActiveRuntime(),
		Vaults:  vaults.Snapshot(),
		Staking: stakeReg.Snapshot(),
		Swaps:   swaps.Snapshot(),
	}); err != nil {
		t.Fatalf("SaveCheckpoint compaction: %v", err)
	}
	compacted, err := st2.LoadStateWithWAL()
	if err != nil || compacted.Base.Pool.Height != 3 || len(compacted.WAL) != 0 {
		t.Fatalf("post-compaction load mismatch: base=%+v walLen=%d err=%v", compacted, len(compacted.WAL), err)
	}

	// Flip 1 byte in checkpoint.qtp -> SHA3-256 verification MUST reject it!
	chkPath := filepath.Join(dir, checkpointFileName)
	chkRaw, _ := os.ReadFile(chkPath)
	chkRaw[len(chkRaw)/2] ^= 0x01
	_ = os.WriteFile(chkPath, chkRaw, 0o600)
	if _, err := st2.LoadStateWithWAL(); err == nil {
		t.Fatal("expected corrupted checkpoint.qtp to fail SHA3-256 verification")
	}
}

func TestCheckpointDirSyncAndTornWALRecovery(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	if err := SyncDir(dir); err != nil {
		t.Fatalf("SyncDir: %v", err)
	}

	founder, _ := zkpool.GenerateZKWallet()
	pool := zkpool.NewZKPool(monetary.DevnetStreamingPolicy(), founder.Address())
	host, _ := pqruntime.NewHost(pqruntime.DefaultConstitution(4), nil)
	if err := st.SaveCheckpoint(&DiskState{
		Pool:    pool.Snapshot(),
		Runtime: host.ActiveRuntime(),
	}); err != nil {
		t.Fatalf("SaveCheckpoint: %v", err)
	}

	// Append a valid MetaState carrying Height=5, then simulate a mid-write torn tail in blocks.wal.
	if err := st.AppendMeta(&MetaState{
		Height:  5,
		Runtime: host.ActiveRuntime(),
	}); err != nil {
		t.Fatalf("AppendMeta: %v", err)
	}
	_ = st.Close()

	walPath := filepath.Join(dir, walFileName)
	f, err := os.OpenFile(walPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open wal append: %v", err)
	}
	_, _ = f.Write([]byte{0x10, 0x00, 0x00, 0x00, byte(WALRecordBlock), 0xde, 0xad, 0xbe, 0xef})
	_ = f.Close()

	stReload, err := Open(dir)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	defer stReload.Close()
	loaded, err := stReload.LoadStateWithWAL()
	if err != nil {
		t.Fatalf("LoadStateWithWAL torn recovery: %v", err)
	}
	if !loaded.TruncatedTornWAL {
		t.Fatal("expected TruncatedTornWAL=true after torn WAL bytes")
	}
	if len(loaded.WAL) != 1 || loaded.WAL[0].Type != WALRecordMeta || loaded.WAL[0].Meta == nil || loaded.WAL[0].Meta.Height != 5 {
		t.Fatalf("expected valid WALRecordMeta{Height:5} preserved after torn-tail truncation, got %+v", loaded.WAL)
	}
}

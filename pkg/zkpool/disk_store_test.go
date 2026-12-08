package zkpool

import (
	"os"
	"path/filepath"
	"testing"

	"pqpay/pkg/monetary"
	"pqpay/pkg/stark"
)

func TestDiskPoolStoreLSMCompactionAndCrashRecovery(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "kv")
	// Use small hotCap=16, memLimit=64, maxSST=3 to aggressively exercise cold disk preads,
	// Bloom filters, multi-SST flushing, and automatic merge-sort compaction!
	ds, err := openDiskStoreWithLimits(dir, 16, 64, 3)
	if err != nil {
		t.Fatalf("openDiskStoreWithLimits: %v", err)
	}

	const totalOutputs = 320
	commitments := make([]stark.Digest, totalOutputs)
	nullifiers := make([]stark.Digest, totalOutputs)
	for i := 0; i < totalOutputs; i++ {
		cm := stark.DigestFromBytes("disk.cm", []byte{byte(i), byte(i >> 8)})
		nf := stark.DigestFromBytes("disk.nf", []byte{byte(i), byte(i >> 8)})
		commitments[i] = cm
		nullifiers[i] = nf
		rec := ZKOutputRecord{
			BlockHeight: uint64(i/2 + 1),
			LeafIndex:   uint64(i),
			Commitment:  cm,
		}
		if err := ds.AppendOutput(rec); err != nil {
			t.Fatalf("AppendOutput %d: %v", i, err)
		}
		if err := ds.PutNullifier(nf); err != nil {
			t.Fatalf("PutNullifier %d: %v", i, err)
		}
	}

	stats := ds.Stats()
	if !stats.Enabled || stats.OutputsOnDisk != totalOutputs {
		t.Fatalf("unexpected disk stats: %+v", stats)
	}
	if stats.HotCacheOutputs != 16 {
		t.Fatalf("hot cache must stay strictly bounded at 16, got %d", stats.HotCacheOutputs)
	}
	if stats.CompactionsTotal == 0 {
		t.Fatalf("expected automatic LSM compaction to trigger, got 0 compactions (ssts=%d)", stats.NullifierSSTFiles)
	}
	t.Logf("DiskPoolStore stats after %d writes: hot=%d, nf_ssts=%d, cm_ssts=%d, compactions=%d, disk=%d B",
		totalOutputs, stats.HotCacheOutputs, stats.NullifierSSTFiles, stats.CommitmentSSTFiles, stats.CompactionsTotal, stats.DiskBytes)

	// Verify BOTH cold (on-disk pread) and hot (RAM cache) lookups!
	for _, idx := range []uint64{0, 1, 77, 199, 303, 319} {
		rec, err := ds.GetOutput(idx)
		if err != nil || rec.LeafIndex != idx || rec.Commitment != commitments[idx] {
			t.Fatalf("GetOutput(%d) failed: rec=%+v err=%v", idx, rec, err)
		}
		found, ok := ds.FindOutputByCommitment(commitments[idx])
		if !ok || found.LeafIndex != idx {
			t.Fatalf("FindOutputByCommitment(%d) failed: ok=%v found=%+v", idx, ok, found)
		}
		if !ds.HasNullifier(nullifiers[idx]) {
			t.Fatalf("HasNullifier(%d) returned false!", idx)
		}
	}
	// Verify Bloom filter fast-reject on unspent nullifiers & unknown commitments!
	for i := 0; i < 50; i++ {
		missingNF := stark.DigestFromBytes("unspent.nf", []byte{byte(i)})
		if ds.HasNullifier(missingNF) {
			t.Fatalf("false positive on unspent nullifier %d!", i)
		}
		if _, ok := ds.FindOutputByCommitment(missingNF); ok {
			t.Fatalf("false positive on unknown commitment %d!", i)
		}
	}

	// Verify paginated OutputsRange across cold disk + hot tail boundary!
	page, hasMore := ds.OutputsRange(10, 50)
	if len(page) != 50 || !hasMore || page[0].LeafIndex != 10 || page[49].LeafIndex != 59 {
		t.Fatalf("OutputsRange(10,50) mismatch: len=%d hasMore=%v", len(page), hasMore)
	}
	tail, hasMoreTail := ds.OutputsRange(300, 50)
	if len(tail) != 20 || hasMoreTail || tail[0].LeafIndex != 300 || tail[19].LeafIndex != 319 {
		t.Fatalf("OutputsRange(300,50) mismatch: len=%d hasMore=%v", len(tail), hasMoreTail)
	}

	if err := ds.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Simulate abrupt power-cut torn tail: append 17 garbage bytes to outputs.dat and 7 bytes to outputs.idx!
	for _, name := range []string{"outputs.dat", "outputs.idx", filepath.Join("nullifiers", "mem.wal")} {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			t.Fatalf("open %s for torn tail injection: %v", name, err)
		}
		_, _ = f.Write([]byte("TORN_TAIL_BYTES"))
		_ = f.Close()
	}

	// Reopen: must cleanly truncate torn tails and recover all 320 outputs & nullifiers!
	reopened, err := openDiskStoreWithLimits(dir, 16, 64, 3)
	if err != nil {
		t.Fatalf("reopen after torn tail: %v", err)
	}
	defer reopened.Close()

	if reopened.OutputCount() != totalOutputs {
		t.Fatalf("reopened OutputCount=%d want %d", reopened.OutputCount(), totalOutputs)
	}
	for _, idx := range []uint64{0, 128, 319} {
		if !reopened.HasNullifier(nullifiers[idx]) {
			t.Fatalf("reopened missing nullifier %d", idx)
		}
		if rec, ok := reopened.FindOutputByCommitment(commitments[idx]); !ok || rec.LeafIndex != idx {
			t.Fatalf("reopened missing commitment %d", idx)
		}
	}
}

func TestZKPoolWithAttachedDiskStoreBoundedRAMAndDoubleSpend(t *testing.T) {
	alice, err := GenerateZKWallet()
	if err != nil {
		t.Fatalf("alice: %v", err)
	}
	bob, err := GenerateZKWallet()
	if err != nil {
		t.Fatalf("bob: %v", err)
	}
	pool := NewZKPool(monetary.DevnetFullEconomicsPolicy(), nil)

	// Mint 3 blocks before attaching disk store (testing seamless migration from in-RAM state).
	for i := 0; i < 3; i++ {
		if _, _, err := pool.ApplyZKBlock(alice.Address(), nil); err != nil {
			t.Fatalf("mine %d: %v", i, err)
		}
	}

	ds, err := OpenDiskStore(filepath.Join(t.TempDir(), "kv"))
	if err != nil {
		t.Fatalf("OpenDiskStore: %v", err)
	}
	defer pool.CloseDiskStore()

	if err := pool.AttachDiskStore(ds); err != nil {
		t.Fatalf("AttachDiskStore: %v", err)
	}
	// Verify unbounded in-RAM slices/maps were completely freed!
	if pool.outputs != nil || pool.nullifiers != nil {
		t.Fatalf("expected pool.outputs & pool.nullifiers to be nil after AttachDiskStore!")
	}

	if _, err := alice.Scan(pool); err != nil {
		t.Fatalf("alice scan from disk store: %v", err)
	}
	note := alice.UnspentNotes()[0]
	tx, receipt, err := alice.CreateLightZKPayment(
		[]LightSpendInput{{Note: note, Path: mustPath(t, pool, note.LeafIndex)}},
		pool.Root(),
		bob.Address(),
		5*monetary.AtomicUnitsPerCoin,
		10_000,
		[]byte("disk-kv-e2e"),
	)
	if err != nil {
		t.Fatalf("CreateLightZKPayment: %v", err)
	}
	if _, _, err := pool.ApplyZKBlock(alice.Address(), []*ZKTransaction{tx}); err != nil {
		t.Fatalf("ApplyZKBlock with disk store: %v", err)
	}

	// Double-spend MUST be rejected via DiskPoolStore LSM!
	if err := pool.VerifyZKTransaction(tx); err == nil {
		t.Fatalf("expected double-spend rejection from disk nullifier LSM!")
	}

	// O(1) commitment lookup MUST verify Bob's receipt from disk store!
	onChain, ok := pool.FindOutputByCommitment(receipt.Commitment)
	if !ok {
		t.Fatalf("FindOutputByCommitment failed on disk-backed pool")
	}
	if err := VerifyPaymentProof(receipt, onChain, bob.Address()); err != nil {
		t.Fatalf("VerifyPaymentProof on disk-backed output failed: %v", err)
	}

	// Snapshot export from disk-backed pool must preserve every output & nullifier!
	snap := pool.Snapshot()
	if uint64(len(snap.Outputs)) != pool.OutputCount() || len(snap.Nullifiers) != 1 {
		t.Fatalf("snapshot mismatch: outputs=%d want=%d nullifiers=%d", len(snap.Outputs), pool.OutputCount(), len(snap.Nullifiers))
	}
	if _, err := bob.Scan(pool); err != nil {
		t.Fatalf("bob scan: %v", err)
	}
	if bob.Balance() != 5*monetary.AtomicUnitsPerCoin {
		t.Fatalf("bob balance mismatch: got %d", bob.Balance())
	}
}

func mustPath(t *testing.T, pool *ZKPool, leafIdx uint64) *stark.PoseidonMerklePath {
	t.Helper()
	p, err := pool.PathForLeaf(leafIdx)
	if err != nil {
		t.Fatalf("PathForLeaf(%d): %v", leafIdx, err)
	}
	return p
}

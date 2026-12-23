package p2p

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

func buildPrunedTestSnapshot(t *testing.T, numBlocks int) (*zkpool.ZKPool, *zkpool.PoolSnapshot, map[pqcrypto.Hash]uint64) {
	t.Helper()
	founderID, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("generate founder: %v", err)
	}
	valID, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("generate validator: %v", err)
	}
	founderAddr := zkpool.NewZKWallet(founderID).Address()
	valAddr := zkpool.NewZKWallet(valID).Address()
	pool := zkpool.NewZKPool(monetary.DevnetFullEconomicsPolicy(), founderAddr)
	for i := 0; i < numBlocks; i++ {
		if _, err := pool.ProduceBlock(valID, valAddr, nil); err != nil {
			t.Fatalf("produce block %d: %v", i+1, err)
		}
	}
	snap := pool.Snapshot()
	// Simulate pruned history where only the tail block is retained (blocks[0].Height > 1).
	if len(snap.RecentBlocks) > 2 {
		snap.RecentBlocks = snap.RecentBlocks[len(snap.RecentBlocks)-2:]
	}
	tip := snap.RecentBlocks[len(snap.RecentBlocks)-1]
	vote, err := zkpool.SignZKVote(valID, tip.Height, tip.Round, tip.HeaderDigest())
	if err != nil {
		t.Fatalf("SignZKVote: %v", err)
	}
	tip.QuorumCert = []*zkpool.ZKVote{vote}
	trusted := map[pqcrypto.Hash]uint64{vote.VoterID: 1}
	return pool, snap, trusted
}

func TestChunkedGzippedSnapshotSyncEndToEnd(t *testing.T) {
	srcPool, snap, trusted := buildPrunedTestSnapshot(t, 12)
	expectedHeight := snap.Height
	expectedRoot := snap.StateRoot
	expectedOutputs := len(snap.Outputs)

	seedID, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("seed identity: %v", err)
	}
	joinerID, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("joiner identity: %v", err)
	}

	// Seed node serves pruned recent blocks + full snapshot (force small 1 KiB chunks to exercise multi-chunk streaming).
	seed, err := NewNode(seedID, "127.0.0.1:0", Handlers{
		OnZKSyncReq: func(afterHeight uint64) []*zkpool.ZKBlock {
			return snap.RecentBlocks
		},
		OnZKSyncSnapshotReq: func() *zkpool.PoolSnapshot {
			return snap
		},
	})
	if err != nil {
		t.Fatalf("new seed node: %v", err)
	}
	defer seed.Close()
	seed.snapSync.mu.Lock()
	seed.snapSync.chunkSize = 1024 // forces multiple MsgZKSyncSnapshotChunk frames
	seed.snapSync.mu.Unlock()

	gotSnapCh := make(chan *zkpool.PoolSnapshot, 1)
	joiner, err := NewNode(joinerID, "127.0.0.1:0", Handlers{
		OnZKSyncSnapshot: func(s *zkpool.PoolSnapshot) {
			select {
			case gotSnapCh <- s:
			default:
			}
		},
	})
	if err != nil {
		t.Fatalf("new joiner node: %v", err)
	}
	defer joiner.Close()

	if err := joiner.Connect(seed.Addr()); err != nil {
		t.Fatalf("joiner connect seed: %v", err)
	}
	if err := joiner.RequestZKSync(0); err != nil {
		t.Fatalf("request sync: %v", err)
	}

	var received *zkpool.PoolSnapshot
	select {
	case received = <-gotSnapCh:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for chunked gzipped snapshot")
	}

	if received.Height != expectedHeight {
		t.Fatalf("snapshot height = %d, want %d", received.Height, expectedHeight)
	}
	if received.StateRoot != expectedRoot {
		t.Fatalf("snapshot state root mismatch: got %s want %s", received.StateRoot.Short(), expectedRoot.Short())
	}
	if len(received.Outputs) != expectedOutputs {
		t.Fatalf("snapshot outputs = %d, want %d", len(received.Outputs), expectedOutputs)
	}

	// Cryptographically verify full Depth-32 Poseidon tree restoration from the streamed snapshot.
	founderAddr := zkpool.NewZKWallet(seedID).Address()
	restored := zkpool.NewZKPool(monetary.DevnetFullEconomicsPolicy(), founderAddr)
	if err := restored.ReplaceFromSnapshot(received, trusted); err != nil {
		t.Fatalf("ReplaceFromSnapshot failed: %v", err)
	}
	if restored.Root() != srcPool.Root() || restored.Height() != srcPool.Height() {
		t.Fatalf("restored pool mismatch: height=%d root=%s vs src height=%d root=%s",
			restored.Height(), restored.Root().Short(), srcPool.Height(), srcPool.Root().Short())
	}

	// Verify compression cache was populated on seed.
	seed.snapSync.mu.Lock()
	hasCache := seed.snapSync.cache != nil && seed.snapSync.cache.height == expectedHeight
	seed.snapSync.mu.Unlock()
	if !hasCache {
		t.Fatal("expected seed snapshot compression cache to be populated")
	}
}

func TestChunkedSnapshotRejectsTamperingAndGzipBomb(t *testing.T) {
	_, snap, _ := buildPrunedTestSnapshot(t, 6)
	snapID, compressed, err := compressSnapshot(snap)
	if err != nil {
		t.Fatalf("compressSnapshot: %v", err)
	}

	// 1. Tampered byte fails SHA3-256 check cleanly.
	tampered := append([]byte(nil), compressed...)
	tampered[len(tampered)/2] ^= 0xFF
	if _, err := decompressSnapshot(tampered, snapID, MaxSnapshotUncompressedBytes); err == nil {
		t.Fatal("expected tampered compressed snapshot to fail SHA3-256 verification")
	}

	// 2. Gzip bomb: 2 MiB of zeros compresses to ~2 KiB, must be rejected when cap is 64 KiB.
	var bombBuf bytes.Buffer
	gz := gzip.NewWriter(&bombBuf)
	zeros := make([]byte, 2<<20)
	if _, err := gz.Write(zeros); err != nil {
		t.Fatalf("gzip bomb write: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("gzip bomb close: %v", err)
	}
	bombBytes := bombBuf.Bytes()
	bombID := pqcrypto.HashDomain("pqpay.p2p.snapshot.v1", bombBytes)
	if _, err := decompressSnapshot(bombBytes, bombID, 64<<10); err == nil {
		t.Fatal("expected gzip bomb exceeding maxUncompressed limit to be rejected")
	}

	// 3. Invalid chunk headers and tampered chunks via handleSnapshotChunk must never deliver and must penalize.
	id, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	var delivered atomic.Int32
	n, err := NewNode(id, "127.0.0.1:0", Handlers{
		OnZKSyncSnapshot: func(s *zkpool.PoolSnapshot) {
			delivered.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("new node: %v", err)
	}
	defer n.Close()

	badPeer := pqcrypto.HashDomain("pqpay.test.peer", []byte("evil-snapshot-peer"))
	// Oversized TotalChunks header.
	badHdr, _ := json.Marshal(&ZKSyncSnapshotChunk{
		SnapshotID:  snapID,
		Height:      snap.Height,
		TotalChunks: MaxSnapshotChunks + 1,
		ChunkIndex:  0,
		TotalBytes:  uint64(len(compressed)),
		Compression: "gzip",
		Data:        []byte{1, 2, 3},
	})
	n.handleSnapshotChunk(badPeer, badHdr)

	// Valid header but tampered payload bytes.
	tamperedPayload, _ := json.Marshal(&ZKSyncSnapshotChunk{
		SnapshotID:  snapID,
		Height:      snap.Height,
		TotalChunks: 1,
		ChunkIndex:  0,
		TotalBytes:  uint64(len(tampered)),
		Compression: "gzip",
		Data:        tampered,
	})
	n.handleSnapshotChunk(badPeer, tamperedPayload)

	// Wait briefly for async decompress rejection goroutine.
	time.Sleep(150 * time.Millisecond)
	if delivered.Load() != 0 {
		t.Fatalf("expected 0 delivered snapshots from evil peer, got %d", delivered.Load())
	}
}

func TestSnapshotChunkPreBitmapMerkleVerification(t *testing.T) {
	_, snap, _ := buildPrunedTestSnapshot(t, 8)
	snapID, compressed, err := compressSnapshot(snap)
	if err != nil {
		t.Fatalf("compressSnapshot: %v", err)
	}
	chunkSize := 1024
	totalChunks := uint32((len(compressed) + chunkSize - 1) / chunkSize)
	if totalChunks < 2 {
		t.Fatalf("expected >= 2 chunks for multi-chunk test, got %d", totalChunks)
	}
	root, proofs := buildSnapshotChunkMerkle(compressed, chunkSize)
	if root.IsZero() || len(proofs) != int(totalChunks) {
		t.Fatalf("invalid snapshot chunk merkle tree")
	}

	id, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	n, err := NewNode(id, "127.0.0.1:0", Handlers{
		OnZKSyncSnapshot: func(s *zkpool.PoolSnapshot) {},
	})
	if err != nil {
		t.Fatalf("new node: %v", err)
	}
	defer n.Close()

	evilPeer := pqcrypto.HashDomain("pqpay.test.evil", []byte("chunk-tamper"))
	chunk0End := chunkSize
	if chunk0End > len(compressed) {
		chunk0End = len(compressed)
	}
	n.snapSync.mu.Lock()
	n.snapSync.syncRequestedUntil = time.Now().Add(time.Minute)
	n.snapSync.mu.Unlock()
	tamperedData := append([]byte(nil), compressed[:chunk0End]...)
	tamperedData[0] ^= 0xFF
	badChunkMsg, _ := json.Marshal(&ZKSyncSnapshotChunk{
		SnapshotID:  snapID,
		Height:      snap.Height,
		TotalChunks: totalChunks,
		ChunkIndex:  0,
		TotalBytes:  uint64(len(compressed)),
		Compression: "gzip",
		ChunkRoot:   root,
		ChunkProof:  proofs[0],
		Data:        tamperedData,
	})
	n.handleSnapshotChunk(evilPeer, badChunkMsg)

	n.snapSync.mu.Lock()
	_, asmCreated := n.snapSync.assemblies[snapID]
	n.snapSync.mu.Unlock()
	if asmCreated {
		t.Fatal("SECURITY FAILURE: forged chunk was inserted into snapshot assembly before Merkle verification")
	}

	// Valid chunk 0 MUST pass Merkle verification and record into HaveChunks assembly.
	goodChunkMsg, _ := json.Marshal(&ZKSyncSnapshotChunk{
		SnapshotID:  snapID,
		Height:      snap.Height,
		TotalChunks: totalChunks,
		ChunkIndex:  0,
		TotalBytes:  uint64(len(compressed)),
		Compression: "gzip",
		ChunkRoot:   root,
		ChunkProof:  proofs[0],
		Data:        compressed[:chunk0End],
	})
	goodPeer := pqcrypto.HashDomain("pqpay.test.good", []byte("honest-peer"))
	n.handleSnapshotChunk(goodPeer, goodChunkMsg)

	n.snapSync.mu.Lock()
	asm := n.snapSync.assemblies[snapID]
	gotRecv := uint32(0)
	var slot0 []byte
	if asm != nil {
		gotRecv = asm.received
		slot0 = asm.chunks[0]
	}
	n.snapSync.mu.Unlock()
	if gotRecv != 1 || len(slot0) != chunk0End {
		t.Fatalf("expected valid chunk 0 in assembly (recv=%d len=%d), want (1, %d)", gotRecv, len(slot0), chunk0End)
	}
}

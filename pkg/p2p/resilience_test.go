package p2p

import (
	"sync/atomic"
	"testing"
	"time"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

func TestP2PKeepaliveAndIdleReadTimeoutDisconnectsStalledPeer(t *testing.T) {
	idA, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("idA: %v", err)
	}
	idB, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("idB: %v", err)
	}

	nodeA, err := NewNode(idA, "127.0.0.1:0", Handlers{})
	if err != nil {
		t.Fatalf("NewNode A: %v", err)
	}
	defer nodeA.Close()

	nodeB, err := NewNode(idB, "127.0.0.1:0", Handlers{})
	if err != nil {
		t.Fatalf("NewNode B: %v", err)
	}
	defer nodeB.Close()

	nodeA.SetKeepaliveConfig(150*time.Millisecond, 900*time.Millisecond)
	nodeB.SetKeepaliveConfig(150*time.Millisecond, 900*time.Millisecond)

	if err := nodeB.Connect(nodeA.Addr()); err != nil {
		t.Fatalf("connect B->A: %v", err)
	}

	// Verify healthy keepalive Ping/Pong keeps the link alive past idle timeout.
	time.Sleep(1300 * time.Millisecond)
	if nodeA.PeerCount() != 1 || nodeB.PeerCount() != 1 {
		t.Fatalf("expected healthy keepalive link to stay connected past 2x idle timeout, got A=%d B=%d",
			nodeA.PeerCount(), nodeB.PeerCount())
	}

	// Simulate silent circuit blackhole: stop sending keepalive pings while keeping tight read deadline.
	nodeA.SetKeepaliveConfig(0, 250*time.Millisecond)
	nodeB.SetKeepaliveConfig(0, 250*time.Millisecond)

	deadline := time.Now().Add(2500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if nodeA.PeerCount() == 0 && nodeB.PeerCount() == 0 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("expected stalled peer connection to be reaped on idle read timeout, got A=%d B=%d",
		nodeA.PeerCount(), nodeB.PeerCount())
}

func TestResumableChunkedSnapshotSyncSkipsAlreadyReceivedChunks(t *testing.T) {
	srcPool, snap, _ := buildPrunedTestSnapshot(t, 12)
	_, compressed, err := compressSnapshot(snap)
	if err != nil {
		t.Fatalf("compressSnapshot: %v", err)
	}
	const chunkSz = 1024
	totalChunks := int32((len(compressed) + chunkSz - 1) / chunkSz)
	if totalChunks < 4 {
		t.Fatalf("expected >= 4 chunks for resumable test, got %d", totalChunks)
	}

	seedID, _ := pqcrypto.GenerateIdentity()
	joinerID, _ := pqcrypto.GenerateIdentity()

	seed, err := NewNode(seedID, "127.0.0.1:0", Handlers{
		OnZKSyncReq: func(afterHeight uint64) []*zkpool.ZKBlock {
			return snap.RecentBlocks
		},
		OnZKSyncSnapshotReq: func() *zkpool.PoolSnapshot {
			return snap
		},
	})
	if err != nil {
		t.Fatalf("new seed: %v", err)
	}
	defer seed.Close()
	seed.snapSync.mu.Lock()
	seed.snapSync.chunkSize = chunkSz
	seed.snapSync.sendCooldown = 10 * time.Millisecond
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
		t.Fatalf("new joiner: %v", err)
	}
	defer joiner.Close()

	// Phase 1: Receive only the first 2 chunks, then drop the rest (simulating interrupted Tor transfer).
	var phase1Chunks atomic.Int32
	joiner.SetChaosDropFilter(func(_ pqcrypto.Hash, mt MsgType) bool {
		if mt == MsgZKSyncSnapshotChunk {
			return phase1Chunks.Add(1) > 2
		}
		return false
	})

	if err := joiner.Connect(seed.Addr()); err != nil {
		t.Fatalf("connect: %v", err)
	}
	if err := joiner.RequestZKSync(0); err != nil {
		t.Fatalf("request phase 1: %v", err)
	}

	var partialID pqcrypto.Hash
	var have []uint32
	dl := time.Now().Add(5 * time.Second)
	for time.Now().Before(dl) {
		partialID, have = joiner.incompleteSnapshotResumeInfo()
		if !partialID.IsZero() && len(have) == 2 {
			// Also wait until seed finishes sending/dropping phase 1.
			seed.snapSync.mu.Lock()
			sending := seed.snapSync.peerSending[joiner.PeerID()]
			seed.snapSync.mu.Unlock()
			if !sending {
				break
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	if partialID.IsZero() || len(have) != 2 {
		t.Fatalf("expected 2 buffered partial chunks before interrupt, got id=%s len=%d", partialID.Short(), len(have))
	}

	// Simulate Tor circuit reset & reconnect.
	joiner.DisconnectPeer(seed.PeerID())
	dl = time.Now().Add(3 * time.Second)
	for time.Now().Before(dl) {
		if joiner.PeerCount() == 0 && seed.PeerCount() == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	var resumedChunks atomic.Int32
	joiner.SetChaosDropFilter(func(_ pqcrypto.Hash, mt MsgType) bool {
		if mt == MsgZKSyncSnapshotChunk {
			resumedChunks.Add(1)
		}
		return false
	})
	if err := joiner.Connect(seed.Addr()); err != nil {
		t.Fatalf("reconnect: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if err := joiner.RequestZKSync(0); err != nil {
		t.Fatalf("request resume: %v", err)
	}

	var received *zkpool.PoolSnapshot
	select {
	case received = <-gotSnapCh:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for resumed snapshot completion")
	}

	if received.StateRoot != srcPool.Root() || received.Height != srcPool.Height() {
		t.Fatalf("resumed snapshot mismatch: height=%d root=%s vs want height=%d root=%s",
			received.Height, received.StateRoot.Short(), srcPool.Height(), srcPool.Root().Short())
	}
	wantResumed := totalChunks - 2
	if got := resumedChunks.Load(); got != wantResumed {
		t.Fatalf("expected resumed transfer to send ONLY missing chunks (%d), got %d (total=%d)",
			wantResumed, got, totalChunks)
	}
	remID, remHave := joiner.incompleteSnapshotResumeInfo()
	if !remID.IsZero() || len(remHave) != 0 {
		t.Fatalf("expected incomplete assembly cleared after completion, got id=%s len=%d", remID.Short(), len(remHave))
	}
}

func TestChunkBitmapRoundTripAndScale(t *testing.T) {
	indices := make([]uint32, 0, 5000)
	for i := uint32(0); i < 10000; i += 2 {
		indices = append(indices, i)
	}
	bm := encodeChunkBitmap(indices)
	if len(bm) >= 1300 {
		t.Fatalf("expected compact bitmap < 1300 bytes for 10,000 chunks, got %d", len(bm))
	}
	decoded := decodeChunkBitmap(bm, 10000)
	if len(decoded) != len(indices) {
		t.Fatalf("decoded len=%d, want %d", len(decoded), len(indices))
	}
	for i := range indices {
		if decoded[i] != indices[i] {
			t.Fatalf("mismatch at %d: got %d want %d", i, decoded[i], indices[i])
		}
	}
}

func TestSnapshotCacheAutoEvictsAfterTTL(t *testing.T) {
	_, snap, _ := buildPrunedTestSnapshot(t, 8)
	seedID, _ := pqcrypto.GenerateIdentity()
	joinerID, _ := pqcrypto.GenerateIdentity()

	seed, err := NewNode(seedID, "127.0.0.1:0", Handlers{
		OnZKSyncReq: func(afterHeight uint64) []*zkpool.ZKBlock {
			return snap.RecentBlocks
		},
		OnZKSyncSnapshotReq: func() *zkpool.PoolSnapshot {
			return snap
		},
	})
	if err != nil {
		t.Fatalf("new seed: %v", err)
	}
	defer seed.Close()
	seed.snapSync.mu.Lock()
	seed.snapSync.cacheTTL = 90 * time.Millisecond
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
		t.Fatalf("new joiner: %v", err)
	}
	defer joiner.Close()

	if err := joiner.Connect(seed.Addr()); err != nil {
		t.Fatalf("connect: %v", err)
	}
	if err := joiner.RequestZKSync(0); err != nil {
		t.Fatalf("request: %v", err)
	}
	select {
	case <-gotSnapCh:
	case <-time.After(8 * time.Second):
		t.Fatal("timed out waiting for snapshot")
	}

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		seed.snapSync.mu.Lock()
		c := seed.snapSync.cache
		seed.snapSync.mu.Unlock()
		if c == nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("expected compressed snapshot cache to auto-evict cleanly after TTL")
}

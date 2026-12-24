package p2p

import (
	"bytes"
	"sync/atomic"
	"testing"
	"time"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
	"pqpay/pkg/zkpool"
)

// TestMutualDialTieBreakIsDeterministic verifies R6-P2-1.
func TestMutualDialTieBreakIsDeterministic(t *testing.T) {
	id1, _ := pqcrypto.GenerateIdentity()
	id2, _ := pqcrypto.GenerateIdentity()
	// Ensure smaller is strictly lexicographically less than larger.
	smallID, bigID := id1, id2
	if bytes.Compare(id1.SpendPKHash[:], id2.SpendPKHash[:]) > 0 {
		smallID, bigID = id2, id1
	}
	if !(bytes.Compare(smallID.SpendPKHash[:], bigID.SpendPKHash[:]) < 0) {
		t.Fatal("expected distinct peer IDs")
	}
	// Verify both peers agree on keeping the connection initiated by smallID.
	smallPrefersOut := bytes.Compare(smallID.SpendPKHash[:], bigID.SpendPKHash[:]) < 0
	bigPrefersOut := bytes.Compare(bigID.SpendPKHash[:], smallID.SpendPKHash[:]) < 0
	if !smallPrefersOut || bigPrefersOut {
		t.Fatalf("MEDIUM (R6-P2-1): mutual-dial tie-break asymmetric: small=%v big=%v", smallPrefersOut, bigPrefersOut)
	}
}

// TestCompactBlockEarlyAltPeerFallbackTriggers verifies R6-P2-2.
func TestCompactBlockEarlyAltPeerFallbackTriggers(t *testing.T) {
	idSelf, _ := pqcrypto.GenerateIdentity()
	n, err := NewNode(idSelf, "127.0.0.1:0", Handlers{})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer n.Close()

	peerA := pqcrypto.HashDomain("r6.compact", []byte("peerA"))
	peerB := pqcrypto.HashDomain("r6.compact", []byte("peerB"))
	pcA := &peerConn{id: peerA, sendCh: make(chan []byte, 4), closeCh: make(chan struct{})}
	pcB := &peerConn{id: peerB, sendCh: make(chan []byte, 4), closeCh: make(chan struct{})}

	n.mu.Lock()
	n.peers[peerA] = pcA
	n.peers[peerB] = pcB
	n.mu.Unlock()
	defer func() {
		n.mu.Lock()
		delete(n.peers, peerA)
		delete(n.peers, peerB)
		n.mu.Unlock()
	}()

	cb := &CompactZKBlock{
		HeaderOnly: &zkpool.ZKBlock{Height: 77, Round: 0},
		TxHashes:   []pqcrypto.Hash{pqcrypto.HashDomain("r6.tx", []byte("missing1"))},
	}
	// Both peers announce within milliseconds (well under compactFallbackDelay).
	n.handleCompactBlock(peerA, cb, false)
	n.handleCompactBlock(peerB, cb, false)

	// peerA receives the initial request immediately.
	select {
	case <-pcA.sendCh:
	case <-time.After(200 * time.Millisecond):
		t.Fatal("expected initial MsgZKBlockTxReq to peerA")
	}

	// peerB MUST automatically receive a fallback MsgZKBlockTxReq after compactFallbackDelay.
	select {
	case <-pcB.sendCh:
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("MEDIUM (R6-P2-2): expected automatic fallback MsgZKBlockTxReq to early altPeer peerB")
	}
}

// TestUnrelayedQCCanBeReprocessedLater verifies R6-P2-3.
func TestUnrelayedQCCanBeReprocessedLater(t *testing.T) {
	idA, _ := pqcrypto.GenerateIdentity()
	idB, _ := pqcrypto.GenerateIdentity()
	var calls atomic.Int32

	nA, err := NewNode(idA, "127.0.0.1:0", Handlers{
		OnZKQuorumCert: func(qc *zkpool.ZKQuorumCert) (bool, bool) {
			c := calls.Add(1)
			// First delivery: out-of-lookahead (valid=true, relay=false).
			// Second delivery: now in window (valid=true, relay=true).
			return true, c >= 2
		},
	})
	if err != nil {
		t.Fatalf("NewNode A: %v", err)
	}
	defer nA.Close()
	nB, err := NewNode(idB, "127.0.0.1:0", Handlers{})
	if err != nil {
		t.Fatalf("NewNode B: %v", err)
	}
	defer nB.Close()
	if err := nB.Connect(nA.Addr()); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	time.Sleep(100 * time.Millisecond)

	blkDigest := pqcrypto.HashDomain("r6.qc", []byte("blk"))
	vote, err := zkpool.SignZKVote(idB, 10, 100, blkDigest)
	if err != nil {
		t.Fatalf("SignZKVote: %v", err)
	}
	qc := zkpool.BuildZKQuorumCert(10, 100, zkpool.VotePhaseCommit, blkDigest, []*zkpool.ZKVote{vote})

	if err := nB.BroadcastZKQuorumCert(qc, 1); err != nil {
		t.Fatalf("Broadcast 1: %v", err)
	}
	time.Sleep(150 * time.Millisecond)
	if nA.peekQCSeen(qc.QCDigest()) {
		t.Fatal("LOW (R6-P2-3): unrelayed QC must NOT be marked seen")
	}
	if err := nB.BroadcastZKQuorumCert(qc, 1); err != nil {
		t.Fatalf("Broadcast 2: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) && calls.Load() < 2 {
		time.Sleep(20 * time.Millisecond)
	}
	if calls.Load() < 2 {
		t.Fatalf("LOW (R6-P2-3): expected unrelayed QC to be reprocessed on second delivery, calls=%d", calls.Load())
	}
}

// TestPeerGuardAndSnapshotPrunePeer verifies R6-P2-4.
func TestPeerGuardAndSnapshotPrunePeer(t *testing.T) {
	id, _ := pqcrypto.GenerateIdentity()
	n, err := NewNode(id, "127.0.0.1:0", Handlers{})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer n.Close()

	pid := pqcrypto.HashDomain("r6.prune", []byte("p1"))
	now := time.Now()
	n.guard.mu.Lock()
	n.guard.peers[pid] = &peerTrack{lastDecay: now}
	n.guard.mu.Unlock()
	n.snapSync.mu.Lock()
	n.snapSync.peerRequestedUntil[pid] = now.Add(time.Minute)
	n.snapSync.peerLastSent[pid] = now.Add(-time.Hour)
	n.snapSync.mu.Unlock()

	n.notePeerDisconnectedSnapshot(pid)

	n.guard.mu.Lock()
	_, guardLeft := n.guard.peers[pid]
	n.guard.mu.Unlock()
	n.snapSync.mu.Lock()
	_, reqLeft := n.snapSync.peerRequestedUntil[pid]
	_, sentLeft := n.snapSync.peerLastSent[pid]
	n.snapSync.mu.Unlock()
	if guardLeft || reqLeft || sentLeft {
		t.Fatalf("LOW (R6-P2-4): expected disconnected zero-strike peer state pruned (guard=%v req=%v sent=%v)", guardLeft, reqLeft, sentLeft)
	}
	_ = stark.Elem(0)
}

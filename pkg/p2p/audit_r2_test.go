package p2p

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

// TestMsgZKQuorumCertDeduplicatedBeforeVerify verifies Pass 2-1.
func TestMsgZKQuorumCertDeduplicatedBeforeVerify(t *testing.T) {
	val, _ := pqcrypto.GenerateIdentity()
	nodeID, _ := pqcrypto.GenerateIdentity()
	var calls atomic.Int32
	n, err := NewNode(nodeID, "127.0.0.1:0", Handlers{
		OnZKQuorumCert: func(qc *zkpool.ZKQuorumCert) (bool, bool) {
			calls.Add(1)
			return true, true
		},
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer n.Close()

	dig := pqcrypto.HashDomain("p2p.qc.dedup", []byte("blk"))
	vote, err := zkpool.SignZKPhaseVote(val, 1, 0, zkpool.VotePhasePrevote, dig)
	if err != nil {
		t.Fatalf("SignZKVotePhase: %v", err)
	}
	qc := zkpool.BuildZKQuorumCert(1, 0, zkpool.VotePhasePrevote, dig, []*zkpool.ZKVote{vote})
	payload, _ := json.Marshal(qc)
	env := &Envelope{Type: MsgZKQuorumCert, TTL: 2, Payload: payload}
	from := pqcrypto.HashDomain("peer", []byte("1"))

	n.handleEnvelope(from, env)
	n.handleEnvelope(from, env)
	if got := calls.Load(); got != 1 {
		t.Fatalf("expected OnZKQuorumCert to be called exactly once for duplicate QC, got %d (Pass 2-1)", got)
	}

	// Forged/invalid QC must NOT poison seenQCs.
	var rejectCalls atomic.Int32
	n2, err := NewNode(nodeID, "127.0.0.1:0", Handlers{
		OnZKQuorumCert: func(qc *zkpool.ZKQuorumCert) (bool, bool) {
			return rejectCalls.Add(1) >= 2, true
		},
	})
	if err != nil {
		t.Fatalf("NewNode 2: %v", err)
	}
	defer n2.Close()
	n2.handleEnvelope(from, env)
	n2.handleEnvelope(from, env)
	if got := rejectCalls.Load(); got != 2 {
		t.Fatalf("expected rejected QC not to be cached in seenQCs, got %d calls", got)
	}
}

// TestSnapshotIDCollisionDoesNotAbortHonestAssembly verifies Pass 2-2.
func TestSnapshotIDCollisionDoesNotAbortHonestAssembly(t *testing.T) {
	id, _ := pqcrypto.GenerateIdentity()
	n, err := NewNode(id, "127.0.0.1:0", Handlers{
		OnZKSyncSnapshot: func(snap *zkpool.PoolSnapshot) {},
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer n.Close()

	honest := pqcrypto.HashDomain("peer", []byte("honest"))
	evil := pqcrypto.HashDomain("peer", []byte("evil"))
	snapID := pqcrypto.HashDomain("snap", []byte("1"))
	data := bytes.Repeat([]byte("A"), 32)
	root, proofs := buildSnapshotChunkMerkle(data, 16)

	n.snapSync.mu.Lock()
	n.snapSync.syncRequestedUntil = time.Now().Add(time.Minute)
	n.snapSync.mu.Unlock()

	goodChunk, _ := json.Marshal(&ZKSyncSnapshotChunk{
		SnapshotID:  snapID,
		Height:      50,
		TotalChunks: 2,
		ChunkIndex:  0,
		TotalBytes:  32,
		Compression: "gzip",
		ChunkRoot:   root,
		ChunkProof:  proofs[0],
		Data:        data[:16],
	})
	n.handleSnapshotChunk(honest, goodChunk)

	evilData := bytes.Repeat([]byte("X"), 32)
	evilRoot, evilProofs := buildSnapshotChunkMerkle(evilData, 16)
	badChunk, _ := json.Marshal(&ZKSyncSnapshotChunk{
		SnapshotID:  snapID,
		Height:      999,
		TotalChunks: 2,
		ChunkIndex:  1,
		TotalBytes:  32,
		Compression: "gzip",
		ChunkRoot:   evilRoot,
		ChunkProof:  evilProofs[1],
		Data:        evilData[16:],
	})
	n.handleSnapshotChunk(evil, badChunk)

	n.snapSync.mu.Lock()
	asm := n.snapSync.assemblies[snapID]
	n.snapSync.mu.Unlock()
	if asm == nil || asm.height != 50 || asm.lastPeerID != honest {
		t.Fatalf("expected honest snapshot assembly to survive colliding peer chunk (Pass 2-2), got %+v", asm)
	}
}

// TestDisconnectPeerRemovesValidatorAndClosesQueue verifies Pass 2-3.
func TestDisconnectPeerRemovesValidatorAndClosesQueue(t *testing.T) {
	id, _ := pqcrypto.GenerateIdentity()
	n, err := NewNode(id, "127.0.0.1:0", Handlers{})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer n.Close()

	c1, c2 := net.Pipe()
	defer c2.Close()
	peerID := pqcrypto.HashDomain("peer", []byte("bad"))
	valID := pqcrypto.HashDomain("val", []byte("bad"))
	pc := &peerConn{
		id:          peerID,
		validatorID: valID,
		conn:        tls.Client(c1, &tls.Config{InsecureSkipVerify: true}),
		sendCh:      make(chan []byte, 4),
		closeCh:     make(chan struct{}),
	}
	n.mu.Lock()
	n.peers[peerID] = pc
	n.peersByValidator[valID] = pc
	n.mu.Unlock()

	n.disconnectPeer(peerID)

	n.mu.RLock()
	_, inPeers := n.peers[peerID]
	_, inVals := n.peersByValidator[valID]
	n.mu.RUnlock()
	if inPeers || inVals {
		t.Fatalf("expected disconnectPeer to remove both peers and peersByValidator (Pass 2-3)")
	}
	select {
	case <-pc.closeCh:
	default:
		t.Fatal("expected disconnectPeer to close send queue closeCh immediately (Pass 2-3)")
	}
}

// TestReadEnvelopeMaxPreAllocRejectsOversizedJSONPing verifies Pass 2-4.
func TestReadEnvelopeMaxPreAllocRejectsOversizedJSONPing(t *testing.T) {
	prefix := []byte(`{"type":21,"payload":"`)
	declaredLen := 10 * 1024 * 1024
	var buf bytes.Buffer
	var lenHdr [4]byte
	binary.BigEndian.PutUint32(lenHdr[:], uint32(declaredLen))
	buf.Write(lenHdr[:])
	buf.Write(prefix)
	buf.Write(bytes.Repeat([]byte("a"), 128-len(prefix)))

	_, err := readEnvelopeMax(&buf, MaxFrameBytes)
	var ovf oversizedFrameError
	if !errors.As(err, &ovf) {
		t.Fatalf("expected oversizedFrameError on oversized JSON PING, got %v (Pass 2-4)", err)
	}
}

package p2p

import (
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
	"pqpay/pkg/zkpool"
)

// TestCompactTxReqPaginatesLargeResponsesUnderLimit verifies R5-P2-1.
func TestCompactTxReqPaginatesLargeResponsesUnderLimit(t *testing.T) {
	idA, _ := pqcrypto.GenerateIdentity()
	idB, _ := pqcrypto.GenerateIdentity()
	var respCount atomic.Int32
	var gotTxs atomic.Int32

	nA, err := NewNode(idA, "127.0.0.1:0", Handlers{})
	if err != nil {
		t.Fatalf("NewNode A: %v", err)
	}
	defer nA.Close()
	nB, err := NewNode(idB, "127.0.0.1:0", Handlers{
		ValidateZKBlock: func(b *zkpool.ZKBlock) (bool, bool) {
			return true, false
		},
	})
	if err != nil {
		t.Fatalf("NewNode B: %v", err)
	}
	defer nB.Close()

	// Build 10 transactions with ~1.1 MiB StarkProof each (~11 MiB total > 8 MiB batch limit).
	txs := make([]*zkpool.ZKTransaction, 10)
	for i := range txs {
		proof := make([]byte, 1100*1024)
		proof[0] = byte(i + 1)
		txs[i] = &zkpool.ZKTransaction{
			Version:        2,
			Fee:            10_000,
			Nullifiers:     []stark.Digest{{stark.Elem(i + 1)}},
			AnchorRoots:    []stark.Digest{{stark.Elem(2)}},
			OutCommitments: []stark.Digest{{stark.Elem(3)}},
			ProofBytes:     proof,
		}
	}
	blk := &zkpool.ZKBlock{Height: 55, Txs: txs}
	digest := blk.HeaderDigest()
	nA.compact.putFull(blk)

	// Measure how many batches handleCompactTxReq sends via a direct peerConn channel.
	peerID := nB.PeerID()
	pc := &peerConn{
		id:      peerID,
		sendCh:  make(chan []byte, 32),
		closeCh: make(chan struct{}),
	}
	nA.mu.Lock()
	nA.peers[peerID] = pc
	nA.mu.Unlock()

	missing := make([]uint32, len(txs))
	for i := range missing {
		missing[i] = uint32(i)
	}
	nA.handleCompactTxReq(peerID, &CompactBlockTxReq{
		BlockDigest:    digest,
		MissingIndices: missing,
		IsProposal:     false,
	})
	nA.mu.Lock()
	delete(nA.peers, peerID)
	nA.mu.Unlock()
	close(pc.sendCh)
	for frame := range pc.sendCh {
		if len(frame) > MaxCompactTxRespPayloadBytes {
			t.Fatalf("HIGH (R5-P2-1): paginated CompactBlockTxResp frame %d exceeded %d bytes", len(frame), MaxCompactTxRespPayloadBytes)
		}
		respCount.Add(1)
		_ = gotTxs.Add(1)
	}
	if respCount.Load() < 2 {
		t.Fatalf("HIGH (R5-P2-1): expected >= 2 paginated CompactBlockTxResp frames for ~11 MiB block, got %d", respCount.Load())
	}
}

// TestSnapshotChunkSpoofHeightCannotEvictOrSuppressSync verifies R5-P2-2.
func TestSnapshotChunkSpoofHeightCannotEvictOrSuppressSync(t *testing.T) {
	id, _ := pqcrypto.GenerateIdentity()
	n, err := NewNode(id, "127.0.0.1:0", Handlers{})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer n.Close()

	now := time.Now()
	honestPeer := pqcrypto.HashDomain("r5.snap", []byte("honest"))
	evilPeer := pqcrypto.HashDomain("r5.snap", []byte("evil"))

	// Seed maxConcurrentSnapshotAssemblies active fresh assemblies.
	n.snapSync.mu.Lock()
	for i := 0; i < maxConcurrentSnapshotAssemblies; i++ {
		sid := pqcrypto.HashDomain("r5.sid", []byte{byte(i)})
		n.snapSync.assemblies[sid] = &snapshotAssembly{
			lastPeerID:  pqcrypto.HashDomain("r5.peer", []byte{byte(i)}),
			snapshotID:  sid,
			height:      100,
			totalChunks: 4,
			received:    3,
			createdAt:   now,
			updatedAt:   now,
		}
	}
	n.snapSync.peerRequestedUntil[evilPeer] = now.Add(time.Minute)
	n.snapSync.mu.Unlock()

	data := []byte("fake")
	root, proofs := buildSnapshotChunkMerkle(data, len(data))
	proof := proofs[0]
	evilPayload, _ := json.Marshal(&ZKSyncSnapshotChunk{
		SnapshotID:  pqcrypto.HashDomain("r5.evil", []byte("sid")),
		Height:      ^uint64(0),
		TotalChunks: 1,
		TotalBytes:  uint64(len(data)),
		ChunkIndex:  0,
		Data:        data,
		ChunkRoot:   root,
		ChunkProof:  proof,
	})
	n.handleSnapshotChunk(evilPeer, evilPayload)

	n.snapSync.mu.Lock()
	_, evilAccepted := n.snapSync.assemblies[pqcrypto.HashDomain("r5.evil", []byte("sid"))]
	n.snapSync.mu.Unlock()
	if evilAccepted {
		t.Fatal("MEDIUM (R5-P2-2): attacker with Height=maxuint64 evicted a fresh honest assembly")
	}

	// Verify incompleteSnapshotResumeInfo prefers higher received count over spoofed Height.
	n.snapSync.mu.Lock()
	n.snapSync.assemblies = map[pqcrypto.Hash]*snapshotAssembly{
		pqcrypto.HashDomain("r5.honest", []byte("1")): {
			lastPeerID:  honestPeer,
			snapshotID:  pqcrypto.HashDomain("r5.honest", []byte("1")),
			height:      100,
			totalChunks: 10,
			received:    6,
			chunks:      [][]byte{{1}, {2}, {3}, {4}, {5}, {6}, nil, nil, nil, nil},
			createdAt:   now,
			updatedAt:   now,
		},
		pqcrypto.HashDomain("r5.evil", []byte("2")): {
			lastPeerID:  evilPeer,
			snapshotID:  pqcrypto.HashDomain("r5.evil", []byte("2")),
			height:      ^uint64(0),
			totalChunks: 10,
			received:    1,
			chunks:      [][]byte{{1}, nil, nil, nil, nil, nil, nil, nil, nil, nil},
			createdAt:   now,
			updatedAt:   now,
		},
	}
	n.snapSync.mu.Unlock()
	bestID, _ := n.incompleteSnapshotResumeInfo()
	if bestID != pqcrypto.HashDomain("r5.honest", []byte("1")) {
		t.Fatalf("MEDIUM (R5-P2-2): expected resume info to pick assembly with most chunks, got %s", bestID.Short())
	}
}

// TestMsgZKVoteDirectDeduplicatesAndRejectsInvalidPhase verifies R5-P2-3.
func TestMsgZKVoteDirectDeduplicatesAndRejectsInvalidPhase(t *testing.T) {
	id, _ := pqcrypto.GenerateIdentity()
	val, _ := pqcrypto.GenerateIdentity()
	var calls atomic.Int32
	n, err := NewNode(id, "127.0.0.1:0", Handlers{
		OnZKVote: func(v *zkpool.ZKVote) {
			calls.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer n.Close()

	peer := pqcrypto.HashDomain("r5.vote", []byte("p1"))
	digest := pqcrypto.HashDomain("r5.blk", []byte("1"))

	// 1. Invalid phase must be rejected before OnZKVote or seenVotes.
	badVote, _ := zkpool.SignZKPhaseVote(val, 1, 0, 99, digest)
	badPayload, _ := json.Marshal(badVote)
	n.handleEnvelope(peer, &Envelope{Type: MsgZKVoteDirect, Payload: badPayload})
	if calls.Load() != 0 {
		t.Fatal("LOW (R5-P2-3): invalid phase MsgZKVoteDirect reached OnZKVote")
	}

	// 2. Duplicate valid MsgZKVoteDirect must be deduplicated after first accept.
	goodVote, _ := zkpool.SignZKPhaseVote(val, 1, 0, zkpool.VotePhasePrevote, digest)
	goodPayload, _ := json.Marshal(goodVote)
	n.handleEnvelope(peer, &Envelope{Type: MsgZKVoteDirect, Payload: goodPayload})
	n.handleEnvelope(peer, &Envelope{Type: MsgZKVoteDirect, Payload: goodPayload})
	if got := calls.Load(); got != 1 {
		t.Fatalf("LOW (R5-P2-3): expected duplicate MsgZKVoteDirect suppressed (calls=1), got %d", got)
	}
}

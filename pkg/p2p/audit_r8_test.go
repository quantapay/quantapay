package p2p

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
	"pqpay/pkg/zkpool"
)

// TestCompactBlockPoisonedHeaderDoesNotStrikeHonestPeer verifies R8-P2-1.
func TestCompactBlockPoisonedHeaderDoesNotStrikeHonestPeer(t *testing.T) {
	idSelf, _ := pqcrypto.GenerateIdentity()
	idEvil, _ := pqcrypto.GenerateIdentity()
	idHonest, _ := pqcrypto.GenerateIdentity()

	var accepted atomic.Bool
	n, err := NewNode(idSelf, "127.0.0.1:0", Handlers{
		ValidateZKBlock: func(b *zkpool.ZKBlock) (bool, bool) {
			if len(b.QuorumCert) == 0 {
				return false, false
			}
			accepted.Store(true)
			return true, true
		},
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer n.Close()

	w := zkpool.NewZKWallet(idHonest)
	_, _, enc, err := zkpool.SealZKNote(w.Address(), 100, []byte("r8"))
	if err != nil {
		t.Fatalf("SealZKNote: %v", err)
	}
	tx := &zkpool.ZKTransaction{
		Version:        2,
		Fee:            10_000,
		Nullifiers:     []stark.Digest{{stark.Elem(1)}},
		AnchorRoots:    []stark.Digest{{stark.Elem(2)}},
		OutCommitments: []stark.Digest{{stark.Elem(3)}},
		EncryptedNotes: []*pqcrypto.EncryptedNote{enc},
		ProofBytes:     []byte{0x01},
	}
	txHash := pqcrypto.Hash(tx.SigHash())

	evilHdr := &zkpool.ZKBlock{Height: 10, Round: 0}
	honestHdr := &zkpool.ZKBlock{Height: 10, Round: 0}
	digest := honestHdr.HeaderDigestWithTxHashes([]pqcrypto.Hash{txHash})
	vote, err := zkpool.SignZKVote(idHonest, 10, 0, digest)
	if err != nil {
		t.Fatalf("SignZKVote: %v", err)
	}
	honestHdr.QuorumCert = []*zkpool.ZKVote{vote}

	// Register dummy peers so handleCompactBlock/TxResp can track them cleanly.
	evilID := idEvil.SpendPKHash
	honestID := idHonest.SpendPKHash
	pcEvil := &peerConn{id: evilID, sendCh: make(chan []byte, 4), closeCh: make(chan struct{})}
	pcHonest := &peerConn{id: honestID, sendCh: make(chan []byte, 4), closeCh: make(chan struct{})}
	n.mu.Lock()
	n.peers[evilID] = pcEvil
	n.peers[honestID] = pcHonest
	n.mu.Unlock()
	defer func() {
		n.mu.Lock()
		delete(n.peers, evilID)
		delete(n.peers, honestID)
		n.mu.Unlock()
	}()

	// Evil peer sends empty-QC compact block first, then honest peer sends QC-bearing header.
	n.handleCompactBlock(evilID, &CompactZKBlock{HeaderOnly: evilHdr, TxHashes: []pqcrypto.Hash{txHash}}, false)
	n.compact.mu.Lock()
	if pc := n.compact.pending[pendingCompactKey{digest: digest, isProposal: false}]; pc != nil {
		pc.lastReqAt = time.Now().Add(-time.Second)
	}
	n.compact.mu.Unlock()
	n.handleCompactBlock(honestID, &CompactZKBlock{HeaderOnly: honestHdr, TxHashes: []pqcrypto.Hash{txHash}}, false)

	// Honest peer replies with the missing tx -> MUST succeed using honestHdr with 0 strikes on honestID.
	n.handleCompactTxResp(honestID, &CompactBlockTxResp{
		BlockDigest: digest,
		Indices:     []uint32{0},
		Txs:         []*zkpool.ZKTransaction{tx},
		IsProposal:  false,
	})
	if !accepted.Load() {
		t.Fatal("HIGH (R8-P2-1): expected honest QC-bearing header to replace empty-QC poisoned header")
	}
	if gs := n.GuardStats(); gs.InvalidSTARKDrops != 0 {
		t.Fatalf("HIGH (R8-P2-1): expected 0 InvalidSTARKDrops against honest peer, got %d", gs.InvalidSTARKDrops)
	}
}

// TestSyncRespDoesNotMarkUnvalidatedBlockSeen verifies R8-P2-2.
func TestSyncRespDoesNotMarkUnvalidatedBlockSeen(t *testing.T) {
	idA, _ := pqcrypto.GenerateIdentity()
	idB, _ := pqcrypto.GenerateIdentity()
	nA, err := NewNode(idA, "127.0.0.1:0", Handlers{
		OnZKSyncBatch: func(blocks []*zkpool.ZKBlock, hasMore bool) {
			// Simulate rejection by Daemon (do NOT call MarkBlockSeen).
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

	blk := &zkpool.ZKBlock{Height: 99, Round: 0}
	digest := blk.HeaderDigest()
	nA.mu.Lock()
	nA.pendingSyncReq[nB.PeerID()] = pendingSyncTracker{count: 1, expiresAt: time.Now().Add(time.Minute)}
	nA.mu.Unlock()
	payload, _ := json.Marshal(&ZKSyncResponse{Blocks: []*zkpool.ZKBlock{blk}})
	nA.handleEnvelope(nB.PeerID(), &Envelope{Type: MsgZKSyncResp, Payload: payload})
	if nA.peekBlockSeen(digest) {
		t.Fatal("MEDIUM (R8-P2-2): MsgZKSyncResp must NOT mark unvalidated block seen before OnZKSyncBatch accepts it")
	}
}

// TestReadEnvelopeMaxBlocksLeadingWhitespaceBypass verifies R8-P2-3.
func TestReadEnvelopeMaxBlocksLeadingWhitespaceBypass(t *testing.T) {
	raw := append([]byte("   "), []byte(`{"type":21,"payload":"`+string(bytes.Repeat([]byte("A"), MaxVotePayloadBytes+512))+`"}`)...)
	var frame bytes.Buffer
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(raw)))
	frame.Write(lenBuf[:])
	frame.Write(raw)
	if _, err := readEnvelopeMax(&frame, MaxFrameBytes); err == nil {
		t.Fatal("LOW (R8-P2-3): expected oversized JSON frame with leading whitespace to be rejected pre-allocation")
	}
}

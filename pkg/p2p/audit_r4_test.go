package p2p

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sync/atomic"
	"testing"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
	"pqpay/pkg/zkpool"
)

// TestCompactBlockFinalizedDoesNotCollideWithPendingProposal verifies R4-P2-1.
func TestCompactBlockFinalizedDoesNotCollideWithPendingProposal(t *testing.T) {
	id, _ := pqcrypto.GenerateIdentity()
	valID, _ := pqcrypto.GenerateIdentity()
	var gotProposal atomic.Int32
	var gotBlock atomic.Int32
	var gotQC atomic.Int32

	n, err := NewNode(id, "127.0.0.1:0", Handlers{
		ValidateZKProposal: func(b *zkpool.ZKBlock) (bool, bool) {
			gotProposal.Add(1)
			return true, false
		},
		ValidateZKBlock: func(b *zkpool.ZKBlock) (bool, bool) {
			gotBlock.Add(1)
			gotQC.Store(int32(len(b.QuorumCert)))
			return true, false
		},
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer n.Close()

	tx := &zkpool.ZKTransaction{
		Version:        2,
		Fee:            10_000,
		Nullifiers:     []stark.Digest{{1}},
		AnchorRoots:    []stark.Digest{{2}},
		OutCommitments: []stark.Digest{{3}},
		EncryptedNotes: []*pqcrypto.EncryptedNote{{KEMAlg: pqcrypto.KEMAlgMLKEM1024}},
	}
	propBlk := &zkpool.ZKBlock{Height: 77, Txs: []*zkpool.ZKTransaction{tx}}
	propCB := buildCompactBlock(propBlk)

	finalBlk := &zkpool.ZKBlock{Height: 77, Txs: []*zkpool.ZKTransaction{tx}}
	vote, err := zkpool.SignZKPhaseVote(valID, 77, 0, zkpool.VotePhaseCommit, finalBlk.HeaderDigest())
	if err != nil {
		t.Fatalf("SignZKPhaseVote: %v", err)
	}
	finalBlk.QuorumCert = []*zkpool.ZKVote{vote}
	finalCB := buildCompactBlock(finalBlk)

	peer := pqcrypto.HashDomain("r4.compact", []byte("peer"))
	n.handleCompactBlock(peer, propCB, true)
	n.handleCompactBlock(peer, finalCB, false)

	// Deliver missing tx for the finalized compact block (IsProposal=false).
	n.handleCompactTxResp(peer, &CompactBlockTxResp{
		BlockDigest: finalCB.HeaderOnly.HeaderDigestWithTxHashes(finalCB.TxHashes),
		Indices:     []uint32{0},
		Txs:         []*zkpool.ZKTransaction{tx},
		IsProposal:  false,
	})
	if gotBlock.Load() != 1 {
		t.Fatalf("MEDIUM (R4-P2-1): expected finalized compact block delivered to ValidateZKBlock, got block=%d proposal=%d", gotBlock.Load(), gotProposal.Load())
	}
	if gotQC.Load() != 1 {
		t.Fatalf("MEDIUM (R4-P2-1): expected finalized compact block to preserve QuorumCert (len=1), got %d", gotQC.Load())
	}
}

// TestReadEnvelopeMaxRejectsOversizedJSONMissingLeadingType verifies R4-P2-2.
func TestReadEnvelopeMaxRejectsOversizedJSONMissingLeadingType(t *testing.T) {
	// Place "type" well past byte 128 in a JSON frame > MaxVotePayloadBytes.
	padding := bytes.Repeat([]byte("A"), MaxVotePayloadBytes+512)
	frame := append([]byte(`{"payload":"`), padding...)
	frame = append(frame, []byte(`","type":12}`)...)

	var wire bytes.Buffer
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(frame)))
	wire.Write(lenBuf[:])
	wire.Write(frame)

	_, err := readEnvelopeMax(&wire, MaxFrameBytes)
	if err == nil {
		t.Fatal("MEDIUM (R4-P2-2): expected oversized JSON frame without leading \"type\" to be rejected pre-allocation")
	}
	var ove oversizedFrameError
	if !errors.As(err, &ove) {
		t.Fatalf("expected oversizedFrameError, got %T: %v", err, err)
	}
}

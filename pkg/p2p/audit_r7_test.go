package p2p

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"testing"
	"time"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

// TestSnapshotChunkDuplicateFromOtherPeerCannotHijackAndAbort verifies R7-P2-1.
func TestSnapshotChunkDuplicateFromOtherPeerCannotHijackAndAbort(t *testing.T) {
	id, _ := pqcrypto.GenerateIdentity()
	n, err := NewNode(id, "127.0.0.1:0", Handlers{
		OnZKSyncSnapshot: func(*zkpool.PoolSnapshot) {},
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer n.Close()

	honest := pqcrypto.HashDomain("r7.snap", []byte("honest"))
	evil := pqcrypto.HashDomain("r7.snap", []byte("evil"))
	payload := []byte("0123456789abcdef")
	chunkSize := 8
	snapID := pqcrypto.Hash(pqcrypto.HashDomain("r7.snapid", payload))
	root, proofs := buildSnapshotChunkMerkle(payload, chunkSize)

	now := time.Now()
	n.snapSync.mu.Lock()
	n.snapSync.peerRequestedUntil[honest] = now.Add(time.Minute)
	n.snapSync.mu.Unlock()

	mustJSON := func(c *ZKSyncSnapshotChunk) json.RawMessage {
		b, err := json.Marshal(c)
		if err != nil {
			t.Fatalf("marshal chunk: %v", err)
		}
		return b
	}

	// Honest peer sends chunk 0 -> creates assembly owned by honest.
	n.handleSnapshotChunk(honest, mustJSON(&ZKSyncSnapshotChunk{
		SnapshotID:  snapID,
		Height:      42,
		TotalChunks: 2,
		ChunkIndex:  0,
		TotalBytes:  uint64(len(payload)),
		Compression: "gzip",
		ChunkRoot:   root,
		ChunkProof:  proofs[0],
		Data:        payload[:8],
	}))

	// Unrequested evil peer sends duplicate chunk 0, then mismatched metadata chunk 1.
	n.handleSnapshotChunk(evil, mustJSON(&ZKSyncSnapshotChunk{
		SnapshotID:  snapID,
		Height:      42,
		TotalChunks: 2,
		ChunkIndex:  0,
		TotalBytes:  uint64(len(payload)),
		Compression: "gzip",
		ChunkRoot:   root,
		ChunkProof:  proofs[0],
		Data:        payload[:8],
	}))
	n.handleSnapshotChunk(evil, mustJSON(&ZKSyncSnapshotChunk{
		SnapshotID:  snapID,
		Height:      999, // mismatched height
		TotalChunks: 2,
		ChunkIndex:  1,
		TotalBytes:  uint64(len(payload)),
		Compression: "gzip",
		ChunkRoot:   root,
		ChunkProof:  proofs[1],
		Data:        payload[8:],
	}))

	n.snapSync.mu.Lock()
	asm, ok := n.snapSync.assemblies[snapID]
	n.snapSync.mu.Unlock()
	if !ok || asm == nil {
		t.Fatal("LOW (R7-P2-1): unrequested peer hijacked duplicate chunk and aborted active snapshot assembly")
	}
	if asm.lastPeerID != honest {
		t.Fatalf("LOW (R7-P2-1): expected lastPeerID to stay honest (%s), got %s", honest.Short(), asm.lastPeerID.Short())
	}
}

// TestReadEnvelopeMaxAllowsJSONWrapperOverhead verifies R7-P2-2.
func TestReadEnvelopeMaxAllowsJSONWrapperOverhead(t *testing.T) {
	// Build a legacy JSON MsgZKBlockVote envelope whose total length is just over MaxVotePayloadBytes
	// by wrapper bytes (~35 bytes), which is valid within limit+128.
	env := Envelope{
		Type:    MsgZKBlockVote,
		TTL:     1,
		Payload: bytes.Repeat([]byte("a"), MaxVotePayloadBytes-10),
	}
	// Encode raw JSON with quoted base64-like string payload using exact size slightly over limit.
	raw, err := json.Marshal(&Envelope{Type: MsgZKBlockVote, TTL: 1, Payload: json.RawMessage(`"` + string(bytes.Repeat([]byte("A"), MaxVotePayloadBytes-8)) + `"`)})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if len(raw) <= MaxVotePayloadBytes || len(raw) > MaxVotePayloadBytes+128 {
		t.Fatalf("test fixture size out of intended window: %d", len(raw))
	}
	_ = env
	var frame bytes.Buffer
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(raw)))
	frame.Write(lenBuf[:])
	frame.Write(raw)
	if _, err := readEnvelopeMax(&frame, MaxFrameBytes); err != nil {
		t.Fatalf("LOW (R7-P2-2): expected JSON envelope within wrapper overhead (+128) to succeed, got: %v", err)
	}

	// Oversized beyond limit+128 MUST still be rejected pre-allocation.
	tooBig, _ := json.Marshal(&Envelope{Type: MsgZKBlockVote, TTL: 1, Payload: json.RawMessage(`"` + string(bytes.Repeat([]byte("A"), MaxVotePayloadBytes+512)) + `"`)})
	frame.Reset()
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(tooBig)))
	frame.Write(lenBuf[:])
	frame.Write(tooBig)
	if _, err := readEnvelopeMax(&frame, MaxFrameBytes); err == nil {
		t.Fatal("expected oversized JSON envelope (> limit+128) to be rejected")
	}
}

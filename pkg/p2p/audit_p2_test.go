package p2p

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"testing"
	"time"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
	"pqpay/pkg/zkpool"
)

// TestReadEnvelopeMaxPreAllocRejectsOversizedBinaryPing verifies P2-05.
func TestReadEnvelopeMaxPreAllocRejectsOversizedBinaryPing(t *testing.T) {
	var buf bytes.Buffer
	// Declare a 10 MiB binary MsgPing frame but only write the 6-byte binary header.
	// readEnvelopeMax must reject BEFORE allocating or trying to read 10 MiB.
	var lenHdr [4]byte
	binary.BigEndian.PutUint32(lenHdr[:], wireHeaderSz+10*1024*1024)
	buf.Write(lenHdr[:])
	buf.Write([]byte{wireMagic0, wireMagic1, wireVersion1, byte(MsgPing), 0, wireFlagGob})

	_, err := readEnvelopeMax(&buf, MaxFrameBytes)
	var ovf oversizedFrameError
	if !errors.As(err, &ovf) {
		t.Fatalf("expected oversizedFrameError, got %v", err)
	}
}

// TestAcceptLoopStalledConnectionsClosePromptly verifies P2-01.
func TestAcceptLoopStalledConnectionsClosePromptly(t *testing.T) {
	id, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("gen id: %v", err)
	}
	n, err := NewNode(id, "127.0.0.1:0", Handlers{})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	var conns []net.Conn
	for i := 0; i < maxPendingHandshakes+5; i++ {
		c, err := net.DialTimeout("tcp", n.Addr(), 2*time.Second)
		if err == nil {
			conns = append(conns, c)
		}
	}
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	done := make(chan struct{})
	go func() {
		_ = n.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Node.Close hung on stalled pre-auth TLS connections (P2-01)")
	}
}

// TestCompactBlockFallbackQueriesSecondPeer verifies P2-04.
func TestCompactBlockFallbackQueriesSecondPeer(t *testing.T) {
	id, _ := pqcrypto.GenerateIdentity()
	n, err := NewNode(id, "127.0.0.1:0", Handlers{})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer n.Close()

	blk := &zkpool.ZKBlock{
		Height: 10,
		Txs: []*zkpool.ZKTransaction{
			{Version: 2, Fee: 10000, Nullifiers: []stark.Digest{{1}}, AnchorRoots: []stark.Digest{{2}}, OutCommitments: []stark.Digest{{3}}, EncryptedNotes: []*pqcrypto.EncryptedNote{{KEMAlg: pqcrypto.KEMAlgMLKEM1024}}},
		},
	}
	cb := buildCompactBlock(blk)
	digest := cb.HeaderOnly.HeaderDigestWithTxHashes(cb.TxHashes)
	peerA := pqcrypto.HashDomain("test.peer", []byte("A"))
	peerB := pqcrypto.HashDomain("test.peer", []byte("B"))

	n.handleCompactBlock(peerA, cb, true)
	n.compact.mu.Lock()
	pc := n.compact.pending[pendingCompactKey{digest: digest, isProposal: true}]
	if pc == nil {
		n.compact.mu.Unlock()
		t.Fatal("expected pending compact block entry")
	}
	pc.lastReqAt = time.Now().Add(-2 * compactFallbackDelay)
	n.compact.mu.Unlock()

	n.handleCompactBlock(peerB, cb, true)
	n.compact.mu.Lock()
	_, queriedB := pc.queriedPeers[peerB]
	n.compact.mu.Unlock()
	if !queriedB {
		t.Fatal("expected peerB to be added to queriedPeers after fallback delay (P2-04)")
	}
}

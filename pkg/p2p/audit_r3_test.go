package p2p

import (
	"crypto/tls"
	"encoding/json"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

// TestMsgZKBlockDoesNotShadowHeaderDigestOnInvalidQC verifies R3-P2-1.
func TestMsgZKBlockDoesNotShadowHeaderDigestOnInvalidQC(t *testing.T) {
	id, _ := pqcrypto.GenerateIdentity()
	var accept atomic.Bool
	var calls atomic.Int32

	n, err := NewNode(id, "127.0.0.1:0", Handlers{
		ValidateZKBlock: func(b *zkpool.ZKBlock) (bool, bool) {
			calls.Add(1)
			if !accept.Load() {
				return false, false
			}
			return true, true
		},
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	defer n.Close()

	blk := &zkpool.ZKBlock{Height: 42}
	payload, _ := json.Marshal(blk)
	env := &Envelope{Type: MsgZKBlock, Payload: payload}
	evil := pqcrypto.HashDomain("peer", []byte("evil"))
	honest := pqcrypto.HashDomain("peer", []byte("honest"))

	// 1. Forged/empty-QC block fails ValidateZKBlock -> must NOT mark seenBlocks!
	n.handleEnvelope(evil, env)
	if n.peekBlockSeen(blk.HeaderDigest()) {
		t.Fatal("HIGH (R3-P2-1): invalid MsgZKBlock poisoned seenBlocks with HeaderDigest")
	}

	// 2. Subsequent legitimate block sharing the exact same HeaderDigest MUST be accepted & marked seen!
	accept.Store(true)
	n.handleEnvelope(honest, env)
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected legitimate MsgZKBlock to reach ValidateZKBlock (calls=2), got %d", got)
	}
	if !n.peekBlockSeen(blk.HeaderDigest()) {
		t.Fatal("expected valid MsgZKBlock to be marked in seenBlocks")
	}

	// 3. Replaying the already-accepted block is ignored via peekBlockSeen.
	n.handleEnvelope(honest, env)
	if got := calls.Load(); got != 2 {
		t.Fatalf("expected duplicate valid MsgZKBlock to be deduplicated, got %d calls", got)
	}
}

// TestHandshakeReplacesStaleSameVersionPeerConn verifies R3-P2-2.
func TestHandshakeReplacesStaleSameVersionPeerConn(t *testing.T) {
	idA, _ := pqcrypto.GenerateIdentity()
	idB, _ := pqcrypto.GenerateIdentity()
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

	if err := nodeB.Connect(nodeA.Addr()); err != nil {
		t.Fatalf("initial Connect: %v", err)
	}
	time.Sleep(50 * time.Millisecond)

	nodeA.mu.Lock()
	oldPC := nodeA.peers[nodeB.peerID]
	if oldPC == nil {
		nodeA.mu.Unlock()
		t.Fatal("expected nodeB registered on nodeA")
	}
	oldPC.connectedAt = time.Now().Add(-5 * time.Second)
	nodeA.mu.Unlock()

	// Reconnect nodeB with the same softwareVersion while nodeA still holds the "stale" socket.
	rawConn, err := net.DialTimeout("tcp", nodeA.Addr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	tc := tls.Client(rawConn, nodeB.tlsClientCfg)
	if err := tc.Handshake(); err != nil {
		_ = rawConn.Close()
		t.Fatalf("tls handshake: %v", err)
	}
	if err := nodeB.handshakeAndRegister(tc, nodeA.Addr()); err != nil {
		t.Fatalf("reconnect handshakeAndRegister: %v", err)
	}
	time.Sleep(50 * time.Millisecond)

	nodeA.mu.RLock()
	newPC := nodeA.peers[nodeB.peerID]
	nodeA.mu.RUnlock()
	if newPC == nil || newPC == oldPC {
		t.Fatal("expected stale same-version peerConn to be replaced on reconnect (R3-P2-2)")
	}
}

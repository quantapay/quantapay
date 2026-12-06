package p2p

import (
	"crypto/tls"
	"sync/atomic"
	"testing"
	"time"

	"pqpay/pkg/ledger"
	"pqpay/pkg/pqcrypto"
)

func TestPQTLSHandshakeAndDandelionDiffusion(t *testing.T) {
	const count = 4
	nodes := make([]*Node, count)
	var received [count]atomic.Int32

	for i := 0; i < count; i++ {
		id, err := pqcrypto.GenerateIdentity()
		if err != nil {
			t.Fatalf("GenerateIdentity %d: %v", i, err)
		}
		idx := i
		n, err := NewNode(id, "127.0.0.1:0", Handlers{
			OnTx: func(tx *ledger.Transaction, fromStem bool) {
				received[idx].Add(1)
			},
		})
		if err != nil {
			t.Fatalf("NewNode %d: %v", i, err)
		}
		defer n.Close()
		nodes[i] = n
	}

	// Build a connected mesh (ring + chords).
	for i := 0; i < count; i++ {
		for j := i + 1; j < count; j++ {
			if err := nodes[i].Connect(nodes[j].Addr()); err != nil {
				t.Fatalf("connect %d->%d: %v", i, j, err)
			}
		}
	}

	// Verify TLS 1.3 negotiated Post-Quantum ML-KEM hybrid key exchange.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		allConnected := true
		for i := 0; i < count; i++ {
			if nodes[i].PeerCount() < count-1 {
				allConnected = false
				break
			}
		}
		if allConnected {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	for i := 0; i < count; i++ {
		curves := nodes[i].NegotiatedCurves()
		if len(curves) < count-1 {
			t.Fatalf("node %d only connected to %d peers", i, len(curves))
		}
		for _, c := range curves {
			if c != tls.SecP384r1MLKEM1024 && c != tls.X25519MLKEM768 {
				t.Fatalf("expected post-quantum ML-KEM TLS curve, got %v", c)
			}
		}
	}

	// Originate a tx from node 0 via Dandelion++ stem phase and confirm all peers receive it.
	dummyTx := &ledger.Transaction{
		Version:    1,
		AnchorRoot: pqcrypto.HashDomain("dummy.anchor"),
		Fee:        42,
	}
	if err := nodes[0].SubmitTxDandelion(dummyTx); err != nil {
		t.Fatalf("SubmitTxDandelion: %v", err)
	}

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if received[1].Load() == 1 && received[2].Load() == 1 && received[3].Load() == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("Dandelion++ tx did not reach all peers: counts=[%d,%d,%d,%d]",
		received[0].Load(), received[1].Load(), received[2].Load(), received[3].Load())
}

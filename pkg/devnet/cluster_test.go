package devnet

import (
	"crypto/tls"
	"testing"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/wallet"
)

func TestEndToEndMultiNodePQPrivatePayments(t *testing.T) {
	cluster, err := Start(4, monetary.DevnetPolicy())
	if err != nil {
		t.Fatalf("Start cluster: %v", err)
	}
	defer cluster.Close()

	curve := cluster.NegotiatedCurve()
	if curve != tls.SecP384r1MLKEM1024 && curve != tls.X25519MLKEM768 {
		t.Fatalf("expected post-quantum ML-KEM TLS 1.3 curve, got %v", curve)
	}

	alice, err := wallet.Generate()
	if err != nil {
		t.Fatalf("wallet.Generate alice: %v", err)
	}
	bob, err := wallet.Generate()
	if err != nil {
		t.Fatalf("wallet.Generate bob: %v", err)
	}

	// Block 1: Fund Alice with 50 PQP via shielded coinbase.
	b1, lat1, err := cluster.ProduceAndFinalizeBlock(alice.Address())
	if err != nil {
		t.Fatalf("ProduceAndFinalizeBlock 1: %v", err)
	}
	t.Logf("Block 1 finalized in %v (hash=%s, curve=%v)", lat1, b1.Hash().Short(), curve)

	if _, err := alice.Scan(cluster.Nodes[0].Ledger); err != nil {
		t.Fatalf("alice Scan: %v", err)
	}
	if alice.Balance() != 50*monetary.AtomicUnitsPerCoin {
		t.Fatalf("unexpected alice balance: %d", alice.Balance())
	}

	// Alice submits a private stealth payment via Dandelion++ from node 0.
	sendAmt := uint64(15 * monetary.AtomicUnitsPerCoin)
	fee := uint64(50_000)
	tx, err := alice.CreatePayment(cluster.Nodes[0].Ledger, bob.Address(), sendAmt, fee, []byte("e2e-quantum-safe"))
	if err != nil {
		t.Fatalf("alice CreatePayment: %v", err)
	}
	if err := cluster.SubmitTx(0, tx); err != nil {
		t.Fatalf("SubmitTx: %v", err)
	}
	if err := cluster.WaitMempoolSync(1, 2*time.Second); err != nil {
		t.Fatalf("WaitMempoolSync: %v", err)
	}

	// Block 2: Finalize private payment across all 4 validators.
	b2, lat2, err := cluster.ProduceAndFinalizeBlock(nil)
	if err != nil {
		t.Fatalf("ProduceAndFinalizeBlock 2: %v", err)
	}
	if len(b2.Txs) != 1 {
		t.Fatalf("expected 1 tx in block 2, got %d", len(b2.Txs))
	}
	t.Logf("Block 2 finalized in %v with %d shielded tx", lat2, len(b2.Txs))

	// Scan from a different validator node (node 3) to verify full replicated privacy state.
	if _, err := alice.Scan(cluster.Nodes[3].Ledger); err != nil {
		t.Fatalf("alice rescan: %v", err)
	}
	if _, err := bob.Scan(cluster.Nodes[3].Ledger); err != nil {
		t.Fatalf("bob scan: %v", err)
	}

	wantAlice := 50*monetary.AtomicUnitsPerCoin - sendAmt - fee
	if alice.Balance() != wantAlice {
		t.Fatalf("alice balance mismatch: got %d, want %d", alice.Balance(), wantAlice)
	}
	if bob.Balance() != sendAmt {
		t.Fatalf("bob balance mismatch: got %d, want %d", bob.Balance(), sendAmt)
	}
	if string(bob.UnspentNotes()[0].Memo) != "e2e-quantum-safe" {
		t.Fatalf("bob memo mismatch: %q", string(bob.UnspentNotes()[0].Memo))
	}
}

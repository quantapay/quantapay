package wallet

import (
	"testing"

	"pqpay/pkg/ledger"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
)

func TestWalletShieldedLifecycle(t *testing.T) {
	alice, err := Generate()
	if err != nil {
		t.Fatalf("Generate alice: %v", err)
	}
	bob, err := Generate()
	if err != nil {
		t.Fatalf("Generate bob: %v", err)
	}
	validator, _ := pqcrypto.GenerateIdentity()

	l := ledger.New(monetary.DevnetPolicy(), nil)

	// Block 1: Fund Alice with 50 PQP via shielded coinbase.
	b1, err := l.BuildCandidateBlock(validator, alice.Address(), nil)
	if err != nil {
		t.Fatalf("BuildCandidateBlock 1: %v", err)
	}
	if _, err := l.ApplyBlock(b1); err != nil {
		t.Fatalf("ApplyBlock 1: %v", err)
	}

	found, err := alice.Scan(l)
	if err != nil || found != 1 {
		t.Fatalf("alice Scan: found=%d err=%v", found, err)
	}
	if alice.Balance() != 50*monetary.AtomicUnitsPerCoin {
		t.Fatalf("unexpected alice balance: %d", alice.Balance())
	}

	// Alice sends 12.5 PQP to Bob with 0.01 PQP fee.
	sendAmt := uint64(12_5000_0000)
	fee := uint64(100_0000)
	tx, err := alice.CreatePayment(l, bob.Address(), sendAmt, fee, []byte("private invoice #7"))
	if err != nil {
		t.Fatalf("CreatePayment: %v", err)
	}

	// Block 2: Finalize payment.
	b2, err := l.BuildCandidateBlock(validator, validator.PublicAddress(), []*ledger.Transaction{tx})
	if err != nil {
		t.Fatalf("BuildCandidateBlock 2: %v", err)
	}
	if _, err := l.ApplyBlock(b2); err != nil {
		t.Fatalf("ApplyBlock 2: %v", err)
	}

	if _, err := alice.Scan(l); err != nil {
		t.Fatalf("alice rescan: %v", err)
	}
	if _, err := bob.Scan(l); err != nil {
		t.Fatalf("bob scan: %v", err)
	}

	wantAlice := 50*monetary.AtomicUnitsPerCoin - sendAmt - fee
	if alice.Balance() != wantAlice {
		t.Fatalf("alice balance mismatch: got %d, want %d", alice.Balance(), wantAlice)
	}
	if bob.Balance() != sendAmt {
		t.Fatalf("bob balance mismatch: got %d, want %d", bob.Balance(), sendAmt)
	}
	if string(bob.UnspentNotes()[0].Memo) != "private invoice #7" {
		t.Fatalf("bob memo mismatch: %q", string(bob.UnspentNotes()[0].Memo))
	}
}

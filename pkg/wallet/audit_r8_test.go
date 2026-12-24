package wallet

import (
	"sync"
	"sync/atomic"
	"testing"

	"pqpay/pkg/ledger"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
)

// TestConcurrentCreatePaymentNoDoubleNoteSelection verifies R8-P7-1.
func TestConcurrentCreatePaymentNoDoubleNoteSelection(t *testing.T) {
	aliceID, _ := pqcrypto.GenerateIdentity()
	bobID, _ := pqcrypto.GenerateIdentity()
	alice := New(aliceID)
	bob := New(bobID)
	l := ledger.New(monetary.DevnetPolicy(), nil)

	// Block 1: Fund Alice with a single shielded coinbase note.
	validator, _ := pqcrypto.GenerateIdentity()
	b1, err := l.BuildCandidateBlock(validator, alice.Address(), nil)
	if err != nil {
		t.Fatalf("BuildCandidateBlock 1: %v", err)
	}
	if _, err := l.ApplyBlock(b1); err != nil {
		t.Fatalf("ApplyBlock 1: %v", err)
	}

	var okCount atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := alice.CreatePayment(l, bob.Address(), 500, 10, []byte("race")); err == nil {
				okCount.Add(1)
			}
		}()
	}
	wg.Wait()
	if okCount.Load() != 1 {
		t.Fatalf("MEDIUM (R8-P7-1): expected exactly 1 concurrent CreatePayment to reserve the single note, got %d", okCount.Load())
	}
}

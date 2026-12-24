package wallet

import (
	"sync"
	"testing"

	"pqpay/pkg/ledger"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
)

// TestE2EWalletConcurrentSpendsAndScansRace hammers Alice's wallet with concurrent
// CreatePayment, forced-error overspend, and Scan goroutines under -race, verifying
// zero double-selected nullifiers, clean reservation rollback (R8-P7-1), and exact value conservation.
func TestE2EWalletConcurrentSpendsAndScansRace(t *testing.T) {
	aliceID, _ := pqcrypto.GenerateIdentity()
	bobID, _ := pqcrypto.GenerateIdentity()
	valID, _ := pqcrypto.GenerateIdentity()
	alice := New(aliceID)
	bob := New(bobID)
	l := ledger.New(monetary.DevnetPolicy(), nil)

	// Fund Alice with 6 separate shielded coinbase notes across 6 blocks.
	var totalFunded uint64
	for i := 0; i < 6; i++ {
		b, err := l.BuildCandidateBlock(valID, alice.Address(), nil)
		if err != nil {
			t.Fatalf("BuildCandidateBlock %d: %v", i, err)
		}
		if _, err := l.ApplyBlock(b); err != nil {
			t.Fatalf("ApplyBlock %d: %v", i, err)
		}
		totalFunded += b.Coinbase.Value
	}
	if _, err := alice.Scan(l); err != nil {
		t.Fatalf("initial alice.Scan: %v", err)
	}
	if alice.Balance() != totalFunded {
		t.Fatalf("initial alice balance=%d want %d", alice.Balance(), totalFunded)
	}

	// Force an overspend first to confirm note reservations release cleanly (R8-P7-1).
	if _, err := alice.CreatePayment(l, bob.Address(), totalFunded+1, 10, []byte("overspend")); err == nil {
		t.Fatal("expected overspend to fail")
	}

	const spendAmt uint64 = 500
	const fee uint64 = 10
	txCh := make(chan *ledger.Transaction, 12)
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			if idx%3 == 0 {
				_, _ = alice.Scan(l)
			}
			tx, err := alice.CreatePayment(l, bob.Address(), spendAmt, fee, []byte("concurrent"))
			if err == nil && tx != nil {
				txCh <- tx
			}
		}(i)
	}
	wg.Wait()
	close(txCh)

	var txs []*ledger.Transaction
	seenNullifiers := make(map[pqcrypto.Hash]struct{})
	for tx := range txCh {
		for _, inp := range tx.Spends {
			if _, dup := seenNullifiers[inp.Nullifier]; dup {
				t.Fatalf("R8-P7-1 regression: duplicate nullifier %s across concurrent CreatePayment", inp.Nullifier.Short())
			}
			seenNullifiers[inp.Nullifier] = struct{}{}
		}
		txs = append(txs, tx)
	}
	if len(txs) == 0 {
		t.Fatal("expected at least 1 valid concurrent transaction")
	}

	// Apply every returned transaction in a block (reward goes to valID so Alice+Bob+fees stay exact).
	bFinal, err := l.BuildCandidateBlock(valID, New(valID).Address(), txs)
	if err != nil {
		t.Fatalf("BuildCandidateBlock final: %v", err)
	}
	if _, err := l.ApplyBlock(bFinal); err != nil {
		t.Fatalf("ApplyBlock final: %v", err)
	}
	if _, err := alice.Scan(l); err != nil {
		t.Fatalf("final alice.Scan: %v", err)
	}
	if _, err := bob.Scan(l); err != nil {
		t.Fatalf("final bob.Scan: %v", err)
	}

	totalFees := uint64(len(txs)) * fee
	if bob.Balance() != uint64(len(txs))*spendAmt {
		t.Fatalf("bob balance=%d want %d", bob.Balance(), uint64(len(txs))*spendAmt)
	}
	if alice.Balance()+bob.Balance()+totalFees != totalFunded {
		t.Fatalf("value conservation broken: alice=%d + bob=%d + fees=%d != funded=%d",
			alice.Balance(), bob.Balance(), totalFees, totalFunded)
	}
}

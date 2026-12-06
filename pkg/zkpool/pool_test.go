package zkpool

import (
	"testing"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
)

func TestPhase2FullZeroKnowledgePrivatePaymentsAndFounderStream(t *testing.T) {
	founder, err := GenerateZKWallet()
	if err != nil {
		t.Fatalf("GenerateZKWallet founder: %v", err)
	}
	alice, _ := GenerateZKWallet()
	bob, _ := GenerateZKWallet()
	carol, _ := GenerateZKWallet()

	// Zcash-style Epoch-0 80/20 streaming founder policy (0% Genesis pre-mine!).
	pool := NewZKPool(monetary.DevnetStreamingPolicy(), founder.Address())
	if pool.TotalMinted() != 0 {
		t.Fatalf("expected 0 Genesis pre-mine, got %d", pool.TotalMinted())
	}

	// Block 1: Mint 50 PQP -> 40 PQP to Alice (80%), 10 PQP to Founder stream (20%).
	valPay, fndPay, err := pool.ApplyZKBlock(alice.Address(), nil)
	if err != nil {
		t.Fatalf("ApplyZKBlock 1: %v", err)
	}
	if valPay != 40*monetary.AtomicUnitsPerCoin || fndPay != 10*monetary.AtomicUnitsPerCoin {
		t.Fatalf("unexpected 80/20 split: val=%d fnd=%d", valPay, fndPay)
	}

	if _, err := alice.Scan(pool); err != nil {
		t.Fatalf("alice Scan: %v", err)
	}
	if _, err := founder.Scan(pool); err != nil {
		t.Fatalf("founder Scan: %v", err)
	}
	if alice.Balance() != 40*monetary.AtomicUnitsPerCoin {
		t.Fatalf("alice expected 40 PQP, got %d", alice.Balance())
	}
	if founder.Balance() != 10*monetary.AtomicUnitsPerCoin {
		t.Fatalf("founder expected 10 PQP, got %d", founder.Balance())
	}

	// Alice sends 15.5 PQP to Bob with 0.001 PQP fee — ZERO amounts, ZERO leaf indices,
	// ZERO spend public keys on-chain; verified purely by transparent Goldilocks zk-STARK!
	sendAmt := uint64(15_5000_0000)
	fee := uint64(100_000)

	t0 := time.Now()
	tx, err := alice.CreateZKPayment(pool, bob.Address(), sendAmt, fee, []byte("fully-hidden-zk-stark"))
	if err != nil {
		t.Fatalf("CreateZKPayment: %v", err)
	}
	proveDur := time.Since(t0)

	t1 := time.Now()
	if err := pool.VerifyZKTransaction(tx); err != nil {
		t.Fatalf("VerifyZKTransaction failed on valid ZK tx: %v", err)
	}
	verifyDur := time.Since(t1)
	t.Logf("Phase 2 Full ZK Payment: prove=%v, verify=%v, binaryProof=%.1f KB",
		proveDur, verifyDur, float64(len(tx.ProofBytes))/1024.0)

	// Adversarial 1: Tampering with encrypted note ciphertext invalidates STARK SigHash binding!
	badEncTx := *tx
	badEncTx.EncryptedNotes = append([]*pqcrypto.EncryptedNote(nil), tx.EncryptedNotes...)
	cpEnc := *tx.EncryptedNotes[0]
	cpEnc.Ciphertext = append([]byte(nil), cpEnc.Ciphertext...)
	cpEnc.Ciphertext[0] ^= 0xFF
	badEncTx.EncryptedNotes[0] = &cpEnc
	if err := pool.VerifyZKTransaction(&badEncTx); err == nil {
		t.Fatalf("expected ZK verifier to reject tampered encrypted memo (SigHash SoK)")
	}

	// Adversarial 2: Intra-batch double-spend caught by parallel verifier!
	if err := pool.VerifyBatchParallel([]*ZKTransaction{tx, tx}, 4); err == nil {
		t.Fatalf("expected intra-batch ZK double-spend to be rejected")
	}

	// Block 2: Finalize Alice -> Bob ZK payment; validator Carol receives 40 PQP + 0.001 PQP fee!
	v2, f2, err := pool.ApplyZKBlock(carol.Address(), []*ZKTransaction{tx})
	if err != nil {
		t.Fatalf("ApplyZKBlock 2: %v", err)
	}
	if v2 != 40*monetary.AtomicUnitsPerCoin+fee || f2 != 10*monetary.AtomicUnitsPerCoin {
		t.Fatalf("unexpected block 2 payouts: val=%d fnd=%d", v2, f2)
	}

	// Adversarial 3: Cross-block double-spend must fail!
	if err := pool.VerifyZKTransaction(tx); err == nil {
		t.Fatalf("expected cross-block ZK double-spend to be rejected")
	}

	// Scan all wallets & confirm exact zero-leakage shielded balances!
	_, _ = alice.Scan(pool)
	_, _ = bob.Scan(pool)
	_, _ = carol.Scan(pool)
	_, _ = founder.Scan(pool)

	wantAlice := 40*monetary.AtomicUnitsPerCoin - sendAmt - fee
	if alice.Balance() != wantAlice {
		t.Fatalf("alice balance mismatch: got %d, want %d", alice.Balance(), wantAlice)
	}
	if bob.Balance() != sendAmt {
		t.Fatalf("bob balance mismatch: got %d, want %d", bob.Balance(), sendAmt)
	}
	if carol.Balance() != 40*monetary.AtomicUnitsPerCoin+fee {
		t.Fatalf("carol balance mismatch: got %d", carol.Balance())
	}
	if founder.Balance() != 20*monetary.AtomicUnitsPerCoin {
		t.Fatalf("founder stream balance mismatch: got %d", founder.Balance())
	}

	// Bob now spends his received ZK note to Carol (proves multi-hop ZK spendability!).
	tx2, err := bob.CreateZKPayment(pool, carol.Address(), 5*monetary.AtomicUnitsPerCoin, fee, []byte("hop-2"))
	if err != nil {
		t.Fatalf("bob CreateZKPayment: %v", err)
	}
	if _, _, err := pool.ApplyZKBlock(carol.Address(), []*ZKTransaction{tx2}); err != nil {
		t.Fatalf("ApplyZKBlock 3: %v", err)
	}
	_, _ = bob.Scan(pool)
	_, _ = carol.Scan(pool)
	if bob.Balance() != sendAmt-5*monetary.AtomicUnitsPerCoin-fee {
		t.Fatalf("bob balance mismatch after hop-2: got %d", bob.Balance())
	}
	if pool.TotalMinted() != 150*monetary.AtomicUnitsPerCoin || pool.FounderMinted() != 30*monetary.AtomicUnitsPerCoin {
		t.Fatalf("unexpected supply accounting: total=%d founder=%d", pool.TotalMinted(), pool.FounderMinted())
	}
	_ = stark.Zero
}

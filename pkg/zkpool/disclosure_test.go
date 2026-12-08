package zkpool

import (
	"testing"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
)

func TestViewingKeyAuditPaymentProofAndPaymentURI(t *testing.T) {
	valID, _ := pqcrypto.GenerateIdentity()
	founder, _ := GenerateZKWallet()
	alice := NewZKWallet(valID)
	bob, _ := GenerateZKWallet()
	carol, _ := GenerateZKWallet()

	policy := monetary.DevnetFullEconomicsPolicy()
	pool := NewZKPool(policy, founder.Address())
	if _, err := pool.ProduceBlock(valID, alice.Address(), nil); err != nil {
		t.Fatalf("ProduceBlock 1: %v", err)
	}
	_, _ = alice.Scan(pool)

	// 1. Alice sends 15.5 QTP to Bob with memo "Invoice #42" and captures a selective PaymentProof receipt.
	payAtoms := uint64(15_5000_0000)
	tx, receipt, err := alice.CreateZKPaymentWithReceipt(pool, bob.Address(), payAtoms, 10_000, []byte("Invoice #42"))
	if err != nil {
		t.Fatalf("CreateZKPaymentWithReceipt: %v", err)
	}
	if _, err := pool.ProduceBlock(valID, alice.Address(), []*ZKTransaction{tx}); err != nil {
		t.Fatalf("ProduceBlock 2: %v", err)
	}

	// 2. Bob exports a read-only ViewingKey ("qtpvk1...") and hands it to an external auditor.
	vkEncoded := bob.ExportViewingKey().Encode()
	vk, err := ParseViewingKey(vkEncoded)
	if err != nil {
		t.Fatalf("ParseViewingKey: %v", err)
	}
	// Corrupted viewing key checksum must be rejected.
	badVK := vkEncoded[:len(vkEncoded)-1]
	if vkEncoded[len(vkEncoded)-1] == 'a' {
		badVK += "b"
	} else {
		badVK += "a"
	}
	if _, err := ParseViewingKey(badVK); err == nil {
		t.Fatal("expected corrupted ViewingKey checksum to fail")
	}

	// Auditor scans all on-chain outputs using ONLY the ViewingKey (ZERO SpendKey!).
	allOutputs := pool.OutputsSince(0)
	audited, total, err := vk.AuditOutputs(allOutputs)
	if err != nil {
		t.Fatalf("AuditOutputs: %v", err)
	}
	if len(audited) != 1 || total != payAtoms || audited[0].Memo != "Invoice #42" {
		t.Fatalf("auditor expected 1 note of %d atoms ('Invoice #42'), got count=%d total=%d notes=%+v",
			payAtoms, len(audited), total, audited)
	}

	// Carol's viewing key must see 0 notes (zero privacy leakage!).
	carolVK := carol.ExportViewingKey()
	carolNotes, carolTotal, err := carolVK.AuditOutputs(allOutputs)
	if err != nil || len(carolNotes) != 0 || carolTotal != 0 {
		t.Fatalf("expected Carol ViewingKey to see 0 notes, got %d (%d)", len(carolNotes), carolTotal)
	}

	// 3. Encode & verify Alice's selective PaymentProof against the live on-chain record!
	encodedProof, err := receipt.Encode()
	if err != nil {
		t.Fatalf("receipt.Encode: %v", err)
	}
	decodedProof, err := ParsePaymentProof(encodedProof)
	if err != nil {
		t.Fatalf("ParsePaymentProof: %v", err)
	}
	onChainRec, found := pool.FindOutputByCommitment(decodedProof.Commitment)
	if !found {
		t.Fatal("expected paid note commitment to exist on-chain")
	}
	if err := VerifyPaymentProof(decodedProof, onChainRec, bob.Address()); err != nil {
		t.Fatalf("VerifyPaymentProof valid receipt failed: %v", err)
	}

	// Adversarial 1: Wrong recipient (claiming Alice paid Carol) MUST fail!
	if err := VerifyPaymentProof(decodedProof, onChainRec, carol.Address()); err == nil {
		t.Fatal("expected VerifyPaymentProof to reject wrong recipient address")
	}

	// Adversarial 2: Forged amount (+1 atomic unit) MUST fail Poseidon opening!
	forgedAmt := *decodedProof
	forgedAmt.Value++
	if err := VerifyPaymentProof(&forgedAmt, onChainRec, bob.Address()); err == nil {
		t.Fatal("expected VerifyPaymentProof to reject forged amount")
	}

	// Adversarial 3: Forged non-existent commitment MUST fail on-chain check!
	fakeRec := *onChainRec
	fakeRec.Commitment[0] = fakeRec.Commitment[0].Add(stark.One)
	if err := VerifyPaymentProof(decodedProof, &fakeRec, bob.Address()); err == nil {
		t.Fatal("expected VerifyPaymentProof to reject mismatched on-chain commitment")
	}

	// 4. Test standardized quantapay: QR Payment URI round-trip + validation.
	uri, err := FormatPaymentURI(bob.Address().Encode(), payAtoms, "Coffee & Donut")
	if err != nil {
		t.Fatalf("FormatPaymentURI: %v", err)
	}
	parsedURI, err := ParsePaymentURI(uri)
	if err != nil {
		t.Fatalf("ParsePaymentURI: %v", err)
	}
	if parsedURI.Address != bob.Address().Encode() || parsedURI.AmountAtoms != payAtoms || parsedURI.Memo != "Coffee & Donut" {
		t.Fatalf("PaymentURI round-trip mismatch: got %+v", parsedURI)
	}
	if _, err := ParsePaymentURI("bitcoin:bc1qtest?amount=1"); err == nil {
		t.Fatal("expected non-quantapay URI scheme to be rejected")
	}
	if _, err := ParsePaymentURI("quantapay:" + bob.Address().Encode() + "?amount=99999999"); err == nil {
		t.Fatal("expected >21M QTP URI amount to be rejected")
	}

	// 5. Verify Light-Client Merkle-Path Proving (CreateLightZKPayment) requires ZERO full-tree rebuild!
	bobNotes, _, err := bob.ExportViewingKey().AuditOutputs(allOutputs)
	if err != nil || len(bobNotes) != 1 {
		t.Fatalf("bob audit failed: count=%d err=%v", len(bobNotes), err)
	}
	bobPath, err := pool.PathForLeaf(bobNotes[0].LeafIndex)
	if err != nil {
		t.Fatalf("PathForLeaf: %v", err)
	}
	lightTx, lightReceipt, err := bob.CreateLightZKPayment(
		[]LightSpendInput{{
			Note: &ZKNote{
				LeafIndex:  bobNotes[0].LeafIndex,
				Commitment: bobNotes[0].Commitment,
				Value:      bobNotes[0].Value,
				Blinding:   bobNotes[0].Blinding,
			},
			Path: bobPath,
		}},
		pool.Root(),
		carol.Address(),
		5_0000_0000,
		10_000,
		[]byte("light-tx"),
	)
	if err != nil {
		t.Fatalf("CreateLightZKPayment: %v", err)
	}
	if err := pool.VerifyZKTransaction(lightTx); err != nil {
		t.Fatalf("pool rejected light-client 128-bit STARK tx: %v", err)
	}
	if _, err := pool.ProduceBlock(valID, alice.Address(), []*ZKTransaction{lightTx}); err != nil {
		t.Fatalf("ProduceBlock light tx: %v", err)
	}
	lightOnChain, ok := pool.FindOutputByCommitment(lightReceipt.Commitment)
	if !ok {
		t.Fatal("expected light tx output commitment on-chain")
	}
	if err := VerifyPaymentProof(lightReceipt, lightOnChain, carol.Address()); err != nil {
		t.Fatalf("VerifyPaymentProof on light tx receipt failed: %v", err)
	}
}

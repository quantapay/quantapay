package ledger

import (
	"testing"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
)

func buildSignedTx(t *testing.T, l *Ledger, sender *pqcrypto.Identity, spendLeaf uint64, spendValue uint64, spendBlinding [32]byte, spendShared [32]byte, recipient *pqcrypto.PublicAddress, sendAmt, fee uint64) *Transaction {
	t.Helper()
	proof, err := l.ProofForLeaf(spendLeaf)
	if err != nil {
		t.Fatalf("ProofForLeaf(%d): %v", spendLeaf, err)
	}
	nf := ComputePhase1Nullifier(sender.SpendPKHash, proof.Leaf, spendLeaf, spendShared)

	sealedPay, err := pqcrypto.SealNote(recipient, sendAmt, []byte("payment"))
	if err != nil {
		t.Fatalf("SealNote payment: %v", err)
	}
	outputs := []NoteOutput{
		{
			Commitment: sealedPay.Commitment,
			Encrypted:  sealedPay.Encrypted,
			Phase1Opening: &OutputOpening{
				Value:        sendAmt,
				StealthOwner: sealedPay.StealthOwner,
				Blinding:     sealedPay.Blinding,
			},
		},
	}

	change := spendValue - sendAmt - fee
	if change > 0 {
		sealedChange, err := pqcrypto.SealNote(sender.PublicAddress(), change, []byte("change"))
		if err != nil {
			t.Fatalf("SealNote change: %v", err)
		}
		outputs = append(outputs, NoteOutput{
			Commitment: sealedChange.Commitment,
			Encrypted:  sealedChange.Encrypted,
			Phase1Opening: &OutputOpening{
				Value:        change,
				StealthOwner: sealedChange.StealthOwner,
				Blinding:     sealedChange.Blinding,
			},
		})
	}

	tx := &Transaction{
		Version:    1,
		AnchorRoot: proof.Root,
		Spends: []SpendInput{
			{
				Nullifier: nf,
				Phase1Witness: &SpendWitness{
					Value:        spendValue,
					Blinding:     spendBlinding,
					SharedSecret: spendShared,
					MerkleProof:  proof,
				},
			},
		},
		Outputs: outputs,
		Fee:     fee,
	}
	sh := tx.SigHash()
	sig, err := pqcrypto.SignMessage(sender.SpendKey, pqcrypto.CtxSpendAuth, sh[:])
	if err != nil {
		t.Fatalf("SignMessage: %v", err)
	}
	tx.Spends[0].SpendAuth = sig
	return tx
}

func TestLedgerShieldedPaymentDoubleSpendAndInflationDefenses(t *testing.T) {
	alice, _ := pqcrypto.GenerateIdentity()
	bob, _ := pqcrypto.GenerateIdentity()
	val, _ := pqcrypto.GenerateIdentity()

	policy := monetary.Policy{
		MaxSupply:       1_000,
		InitialReward:   500,
		HalvingInterval: 10,
	}
	l := New(policy, nil)

	// Block 1: Mint 500 to Alice via shielded coinbase.
	b1, err := l.BuildCandidateBlock(val, alice.PublicAddress(), nil)
	if err != nil {
		t.Fatalf("BuildCandidateBlock 1: %v", err)
	}
	recs1, err := l.ApplyBlock(b1)
	if err != nil {
		t.Fatalf("ApplyBlock 1: %v", err)
	}
	if l.TotalMinted() != 500 {
		t.Fatalf("want TotalMinted=500, got %d", l.TotalMinted())
	}

	// Alice scans block 1 and opens her stealth coinbase note.
	opened, ok, err := pqcrypto.OpenNote(alice, recs1[0].Output.Commitment, recs1[0].Output.Encrypted)
	if err != nil || !ok || opened.Value != 500 {
		t.Fatalf("alice failed to open coinbase note: ok=%v err=%v", ok, err)
	}

	// Valid spend: Alice pays Bob 300 with fee 10 (190 change back to Alice).
	tx1 := buildSignedTx(t, l, alice, recs1[0].LeafIndex, opened.Value, opened.Blinding, opened.SharedSecret, bob.PublicAddress(), 300, 10)
	if err := l.VerifyTransaction(tx1); err != nil {
		t.Fatalf("valid tx1 rejected: %v", err)
	}

	// Adversarial check 1: Hidden inflation attempt (outputs exceed inputs by 1).
	inflated := buildSignedTx(t, l, alice, recs1[0].LeafIndex, opened.Value, opened.Blinding, opened.SharedSecret, bob.PublicAddress(), 300, 10)
	inflated.Fee = 11 // 300 + 190 + 11 = 501 > 500
	shInf := inflated.SigHash()
	inflated.Spends[0].SpendAuth, _ = pqcrypto.SignMessage(alice.SpendKey, pqcrypto.CtxSpendAuth, shInf[:])
	if err := l.VerifyTransaction(inflated); err == nil {
		t.Fatalf("expected inflation tx to be rejected")
	}

	// Adversarial check 2: Forged spend by Bob trying to spend Alice's note.
	forged := buildSignedTx(t, l, alice, recs1[0].LeafIndex, opened.Value, opened.Blinding, opened.SharedSecret, bob.PublicAddress(), 300, 10)
	shForged := forged.SigHash()
	forged.Spends[0].SpendAuth, _ = pqcrypto.SignMessage(bob.SpendKey, pqcrypto.CtxSpendAuth, shForged[:])
	if err := l.VerifyTransaction(forged); err == nil {
		t.Fatalf("expected forged spend signed by bob to be rejected")
	}

	// Adversarial check 3: Intra-batch double-spend caught by parallel verifier.
	tx1Dup := buildSignedTx(t, l, alice, recs1[0].LeafIndex, opened.Value, opened.Blinding, opened.SharedSecret, bob.PublicAddress(), 200, 10)
	if err := l.VerifyTransactionsParallel([]*Transaction{tx1, tx1Dup}, 4); err == nil {
		t.Fatalf("expected intra-batch double-spend to be rejected")
	}

	// Block 2: Apply valid tx1 (and mint remaining 500 -> hits 1,000 hard cap!).
	b2, err := l.BuildCandidateBlock(val, val.PublicAddress(), []*Transaction{tx1})
	if err != nil {
		t.Fatalf("BuildCandidateBlock 2: %v", err)
	}
	if _, err := l.ApplyBlock(b2); err != nil {
		t.Fatalf("ApplyBlock 2: %v", err)
	}
	if l.TotalMinted() != 1_000 {
		t.Fatalf("want TotalMinted=1000 (hard cap), got %d", l.TotalMinted())
	}
	// Block 2 coinbase must be 500 subsidy + 10 recycled fee = 510.
	if b2.Coinbase.Value != 510 {
		t.Fatalf("want block 2 coinbase 510, got %d", b2.Coinbase.Value)
	}

	// Adversarial check 4: Cross-block double-spend of tx1 must fail.
	if err := l.VerifyTransaction(tx1); err == nil {
		t.Fatalf("expected cross-block double-spend to be rejected")
	}

	// Adversarial check 5: Block 3 attempting to mint even 1 unit over hard cap must fail atomically.
	b3, err := l.BuildCandidateBlock(val, val.PublicAddress(), nil)
	if err != nil {
		t.Fatalf("BuildCandidateBlock 3: %v", err)
	}
	if b3.Coinbase.Value != 0 {
		t.Fatalf("expected 0 post-cap coinbase with 0 fees, got %d", b3.Coinbase.Value)
	}
	// Tamper block 3 to mint 1 illegal unit over cap.
	badCB, _ := pqcrypto.SealNote(val.PublicAddress(), 1, nil)
	b3.Coinbase = Coinbase{
		Value: 1,
		Output: NoteOutput{
			Commitment: badCB.Commitment,
			Encrypted:  badCB.Encrypted,
			Phase1Opening: &OutputOpening{
				Value:        1,
				StealthOwner: badCB.StealthOwner,
				Blinding:     badCB.Blinding,
			},
		},
	}
	b3.Header.TxRoot = ComputeTxRoot(b3.Coinbase, b3.Txs)
	b3.Header.TotalMinted = 1_001
	bh := b3.Header.Hash()
	b3.ProposerSig, _ = pqcrypto.SignMessage(val.ConsensusKey, pqcrypto.CtxBlockPropose, bh[:])
	if _, err := l.ApplyBlock(b3); err == nil {
		t.Fatalf("expected hard-cap inflation block to be rejected")
	}
	if l.Height() != 2 || l.TotalMinted() != 1_000 {
		t.Fatalf("ledger state mutated after rejected block: height=%d minted=%d", l.Height(), l.TotalMinted())
	}
}

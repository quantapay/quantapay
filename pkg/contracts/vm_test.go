package contracts

import (
	"testing"

	"pqpay/pkg/pqcrypto"
)

func signForTest(t *testing.T, id *pqcrypto.Identity, sighash pqcrypto.Hash) *pqcrypto.SignatureEnvelope {
	t.Helper()
	sig, err := pqcrypto.SignMessage(id.SpendKey, pqcrypto.CtxSpendAuth, sighash[:])
	if err != nil {
		t.Fatalf("SignMessage: %v", err)
	}
	return sig
}

func TestTimelockPredicate(t *testing.T) {
	alice, _ := pqcrypto.GenerateIdentity()
	bob, _ := pqcrypto.GenerateIdentity()
	prog := NewTimelockPredicate(alice.SpendPKHash, 100)
	sh := pqcrypto.HashDomain("test.sighash.timelock")

	aliceSig := signForTest(t, alice, sh)
	bobSig := signForTest(t, bob, sh)

	// Too early (height 99 < 100) must fail.
	if res, err := Execute(prog, &Witness{Signatures: []*pqcrypto.SignatureEnvelope{aliceSig}}, EvalContext{
		BlockHeight: 99,
		SigHash:     sh,
	}); err == nil || res.Passed {
		t.Fatalf("expected timelock to reject spend before unlock height")
	}

	// Right height, wrong signer (Bob) must fail.
	if res, err := Execute(prog, &Witness{Signatures: []*pqcrypto.SignatureEnvelope{bobSig}}, EvalContext{
		BlockHeight: 100,
		SigHash:     sh,
	}); err == nil || res.Passed {
		t.Fatalf("expected timelock to reject unauthorized signer")
	}

	// Right height + Alice ML-DSA-87 signature must pass.
	res, err := Execute(prog, &Witness{Signatures: []*pqcrypto.SignatureEnvelope{aliceSig}}, EvalContext{
		BlockHeight: 100,
		SigHash:     sh,
	})
	if err != nil || !res.Passed {
		t.Fatalf("expected timelock to pass: res=%+v err=%v", res, err)
	}
}

func TestMultiSigAndDuplicateSignerDefense(t *testing.T) {
	a, _ := pqcrypto.GenerateIdentity()
	b, _ := pqcrypto.GenerateIdentity()
	c, _ := pqcrypto.GenerateIdentity()
	attacker, _ := pqcrypto.GenerateIdentity()

	prog, err := NewMultiSigPredicate(2, []pqcrypto.Hash{a.SpendPKHash, b.SpendPKHash, c.SpendPKHash})
	if err != nil {
		t.Fatalf("NewMultiSigPredicate: %v", err)
	}
	sh := pqcrypto.HashDomain("test.sighash.multisig")
	sigA := signForTest(t, a, sh)
	sigC := signForTest(t, c, sh)
	sigAtk := signForTest(t, attacker, sh)

	// Adversarial: repeating Alice's valid signature twice must NOT satisfy 2-of-3!
	if res, err := Execute(prog, &Witness{Signatures: []*pqcrypto.SignatureEnvelope{sigA, sigA}}, EvalContext{SigHash: sh}); err == nil || res.Passed {
		t.Fatalf("duplicate signature replay bypassed 2-of-3 multisig!")
	}

	// Adversarial: 1 valid signer + 1 unauthorized signer must fail.
	if res, err := Execute(prog, &Witness{Signatures: []*pqcrypto.SignatureEnvelope{sigA, sigAtk}}, EvalContext{SigHash: sh}); err == nil || res.Passed {
		t.Fatalf("unauthorized signer bypassed 2-of-3 multisig!")
	}

	// Valid: Alice + Carol satisfy 2-of-3.
	if res, err := Execute(prog, &Witness{Signatures: []*pqcrypto.SignatureEnvelope{sigA, sigC}}, EvalContext{SigHash: sh}); err != nil || !res.Passed {
		t.Fatalf("valid 2-of-3 multisig failed: res=%+v err=%v", res, err)
	}
}

func TestHTLCClaimAndRefundBranches(t *testing.T) {
	sender, _ := pqcrypto.GenerateIdentity()
	recipient, _ := pqcrypto.GenerateIdentity()
	secret := []byte("quantum-atomic-swap-preimage-2026")
	lock := HashLock(secret)

	prog := NewHTLCPredicate(lock, recipient.SpendPKHash, sender.SpendPKHash, 50)
	sh := pqcrypto.HashDomain("test.sighash.htlc")
	recSig := signForTest(t, recipient, sh)
	sndSig := signForTest(t, sender, sh)

	// Claim with wrong preimage must fail.
	if res, err := Execute(prog, &Witness{
		StackItems: [][]byte{{1}, []byte("wrong-secret")},
		Signatures: []*pqcrypto.SignatureEnvelope{recSig},
	}, EvalContext{BlockHeight: 10, SigHash: sh}); err == nil || res.Passed {
		t.Fatalf("expected HTLC claim with wrong preimage to fail")
	}

	// Claim with right preimage + recipient sig passes before timeout.
	if res, err := Execute(prog, &Witness{
		StackItems: [][]byte{{1}, secret},
		Signatures: []*pqcrypto.SignatureEnvelope{recSig},
	}, EvalContext{BlockHeight: 10, SigHash: sh}); err != nil || !res.Passed {
		t.Fatalf("valid HTLC claim failed: res=%+v err=%v", res, err)
	}

	// Early refund (height 49) must fail.
	if res, err := Execute(prog, &Witness{
		StackItems: [][]byte{{0}},
		Signatures: []*pqcrypto.SignatureEnvelope{sndSig},
	}, EvalContext{BlockHeight: 49, SigHash: sh}); err == nil || res.Passed {
		t.Fatalf("expected early HTLC refund to fail")
	}

	// Refund at height 50 passes with sender sig.
	if res, err := Execute(prog, &Witness{
		StackItems: [][]byte{{0}},
		Signatures: []*pqcrypto.SignatureEnvelope{sndSig},
	}, EvalContext{BlockHeight: 50, SigHash: sh}); err != nil || !res.Passed {
		t.Fatalf("valid HTLC refund failed: res=%+v err=%v", res, err)
	}
}

func TestEscrowAndCovenantVault(t *testing.T) {
	buyer, _ := pqcrypto.GenerateIdentity()
	seller, _ := pqcrypto.GenerateIdentity()
	arbiter, _ := pqcrypto.GenerateIdentity()
	sh := pqcrypto.HashDomain("test.sighash.escrow")

	escrow := NewEscrowPredicate(buyer.SpendPKHash, seller.SpendPKHash, arbiter.SpendPKHash, 200)
	// Dispute resolved by Seller + Arbiter (2-of-3).
	if res, err := Execute(escrow, &Witness{
		StackItems: [][]byte{{1}},
		Signatures: []*pqcrypto.SignatureEnvelope{signForTest(t, seller, sh), signForTest(t, arbiter, sh)},
	}, EvalContext{BlockHeight: 20, SigHash: sh}); err != nil || !res.Passed {
		t.Fatalf("2-of-3 escrow settlement failed: res=%+v err=%v", res, err)
	}

	// Covenant vault: hot key can only spend if >= 900 goes to recoveryTag.
	hot, _ := pqcrypto.GenerateIdentity()
	cold, _ := pqcrypto.GenerateIdentity()
	recoveryTag := pqcrypto.HashDomain("cold.vault.tag")
	asset := pqcrypto.Hash{} // Native PQP
	vault := NewCovenantVaultPredicate(hot.SpendPKHash, cold.SpendPKHash, recoveryTag, asset, 900)

	// Hot key trying to steal funds to an unapproved output must fail covenant check!
	if res, err := Execute(vault, &Witness{
		StackItems: [][]byte{{0}},
		Signatures: []*pqcrypto.SignatureEnvelope{signForTest(t, hot, sh)},
	}, EvalContext{
		SigHash: sh,
		Outputs: []OutputSummary{{AssetID: asset, Value: 900, AppDataHash: pqcrypto.HashDomain("thief.tag")}},
	}); err == nil || res.Passed {
		t.Fatalf("covenant vault allowed hot key to divert funds!")
	}

	// Hot key paying >= 900 to recoveryTag passes!
	if res, err := Execute(vault, &Witness{
		StackItems: [][]byte{{0}},
		Signatures: []*pqcrypto.SignatureEnvelope{signForTest(t, hot, sh)},
	}, EvalContext{
		SigHash: sh,
		Outputs: []OutputSummary{{AssetID: asset, Value: 900, AppDataHash: recoveryTag}},
	}); err != nil || !res.Passed {
		t.Fatalf("valid covenant vault spend failed: res=%+v err=%v", res, err)
	}
}

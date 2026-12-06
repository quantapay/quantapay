package pqcrypto

import (
	"bytes"
	"testing"
)

func TestDeterministicSeedDerivation(t *testing.T) {
	id1, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	id2, err := DeriveIdentityFromSeed(id1.Seed)
	if err != nil {
		t.Fatalf("DeriveIdentityFromSeed: %v", err)
	}
	if id1.SpendPKHash != id2.SpendPKHash {
		t.Fatalf("spend PK hash mismatch after deterministic re-derivation")
	}
	if id1.NullifierKey != id2.NullifierKey {
		t.Fatalf("nullifier key mismatch after deterministic re-derivation")
	}
	if id1.PublicAddress().Encode() != id2.PublicAddress().Encode() {
		t.Fatalf("encoded address mismatch after deterministic re-derivation")
	}
}

func TestAddressRoundTripAndChecksum(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	encoded := id.PublicAddress().Encode()
	parsed, err := ParsePublicAddress(encoded)
	if err != nil {
		t.Fatalf("ParsePublicAddress: %v", err)
	}
	if parsed.SpendPKHash != id.SpendPKHash {
		t.Fatalf("parsed SpendPKHash mismatch")
	}

	// Corrupt last character to verify checksum catches typos.
	bad := encoded[:len(encoded)-1]
	if encoded[len(encoded)-1] == '0' {
		bad += "1"
	} else {
		bad += "0"
	}
	if _, err := ParsePublicAddress(bad); err == nil {
		t.Fatalf("expected checksum error on tampered address")
	}
}

func TestMLDSADomainSeparation(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	msg := []byte("spend-tx-digest-001")
	env, err := SignMessage(id.SpendKey, CtxSpendAuth, msg)
	if err != nil {
		t.Fatalf("SignMessage: %v", err)
	}
	if err := VerifyMessage(env, CtxSpendAuth, msg); err != nil {
		t.Fatalf("VerifyMessage failed on valid signature: %v", err)
	}
	// Cross-context replay must be rejected.
	if err := VerifyMessage(env, CtxBlockVote, msg); err == nil {
		t.Fatalf("expected signature verification failure across different contexts")
	}
	// Modified message must be rejected.
	if err := VerifyMessage(env, CtxSpendAuth, []byte("spend-tx-digest-002")); err == nil {
		t.Fatalf("expected signature verification failure on tampered message")
	}
}

func TestStealthNoteUnlinkabilityAndPrivacy(t *testing.T) {
	alice, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity alice: %v", err)
	}
	bob, err := GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity bob: %v", err)
	}

	addr := alice.PublicAddress()
	memo := []byte("coffee #42")

	n1, err := SealNote(addr, 500_000, memo)
	if err != nil {
		t.Fatalf("SealNote 1: %v", err)
	}
	n2, err := SealNote(addr, 500_000, memo)
	if err != nil {
		t.Fatalf("SealNote 2: %v", err)
	}

	// Two payments of the same amount to the same address must be completely unlinkable on-chain.
	if n1.StealthOwner == n2.StealthOwner {
		t.Fatalf("stealth owners collided across two payments to same recipient")
	}
	if n1.Commitment == n2.Commitment {
		t.Fatalf("commitments collided across two payments")
	}

	// Alice can decrypt her note.
	opened, ok, err := OpenNote(alice, n1.Commitment, n1.Encrypted)
	if err != nil || !ok {
		t.Fatalf("alice failed to open her own note: ok=%v err=%v", ok, err)
	}
	if opened.Value != 500_000 || !bytes.Equal(opened.Memo, memo) {
		t.Fatalf("decrypted content mismatch: got value=%d memo=%q", opened.Value, opened.Memo)
	}

	// Bob cannot decrypt Alice's note.
	if _, ok, err := OpenNote(bob, n1.Commitment, n1.Encrypted); err != nil || ok {
		t.Fatalf("bob should not be able to open alice's note: ok=%v err=%v", ok, err)
	}

	// Transplanting ciphertext onto another commitment must fail AEAD AAD check.
	if _, ok, err := OpenNote(alice, n2.Commitment, n1.Encrypted); err != nil || ok {
		t.Fatalf("expected AAD rejection when commitment does not match ciphertext")
	}
}

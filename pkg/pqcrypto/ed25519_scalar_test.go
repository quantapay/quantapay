package pqcrypto

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"testing"
)

func TestEd25519MatchesStdlibAndHomomorphicSplitKeys(t *testing.T) {
	// 1. Cross-check our pure-Go Ed25519ScalarBaseMult against Go stdlib crypto/ed25519!
	var seed [32]byte
	for i := range seed {
		seed[i] = byte(i + 7)
	}
	stdPriv := ed25519.NewKeyFromSeed(seed[:])
	stdPub := stdPriv.Public().(ed25519.PublicKey)

	// RFC 8032 scalar clamping + mod L reduction matches stdlib public key byte-for-byte.
	h := sha512.Sum512(seed[:])
	h[0] &= 248
	h[31] &= 127
	h[31] |= 64
	clampedReduced := Ed25519ReduceScalar(h[:32])
	gotPub, err := Ed25519ScalarBaseMult(clampedReduced[:])
	if err != nil {
		t.Fatalf("Ed25519ScalarBaseMult: %v", err)
	}
	if !bytes.Equal(gotPub[:], stdPub) {
		t.Fatalf("Ed25519 mismatch vs Go stdlib!\ngot:  %x\nwant: %x", gotPub, stdPub)
	}

	// 2. Verify Monero split-key homomorphism: (sA + sB)*B == sA*B + sB*B
	for trial := 0; trial < 5; trial++ {
		sA, err := Ed25519GenerateScalar()
		if err != nil {
			t.Fatalf("gen sA: %v", err)
		}
		sB, err := Ed25519GenerateScalar()
		if err != nil {
			t.Fatalf("gen sB: %v", err)
		}
		pA, err := Ed25519ScalarBaseMult(sA[:])
		if err != nil {
			t.Fatalf("pA: %v", err)
		}
		pB, err := Ed25519ScalarBaseMult(sB[:])
		if err != nil {
			t.Fatalf("pB: %v", err)
		}
		sAB, err := Ed25519AddScalars(sA[:], sB[:])
		if err != nil {
			t.Fatalf("add scalars: %v", err)
		}
		pFromSumScalar, err := Ed25519ScalarBaseMult(sAB[:])
		if err != nil {
			t.Fatalf("sAB*B: %v", err)
		}
		pFromSumPoints, err := Ed25519AddPoints(pA[:], pB[:])
		if err != nil {
			t.Fatalf("pA+pB: %v", err)
		}
		if pFromSumScalar != pFromSumPoints {
			t.Fatalf("homomorphic split-key failure on trial %d: %x != %x", trial, pFromSumScalar, pFromSumPoints)
		}
	}
}

func TestEd25519ValidatePointRejectsTorsionAndIdentity(t *testing.T) {
	// Identity point (0, 1) encoded canonically: 0x01 followed by 31 zeros.
	var identity [32]byte
	identity[0] = 0x01
	if err := Ed25519ValidatePoint(identity[:]); err == nil {
		t.Fatal("SECURITY FAILURE: identity point accepted by Ed25519ValidatePoint")
	}

	// Order-2 torsion point (0, -1) encoded canonically: y = p - 1.
	order2 := le32FromBig(edSub(edP, edIdentity().Y))
	if err := Ed25519ValidatePoint(order2[:]); err == nil {
		t.Fatal("SECURITY FAILURE: order-2 torsion point accepted by Ed25519ValidatePoint")
	}

	// Valid basepoint-derived point + order-2 torsion point MUST be rejected (cofactor > 1).
	s, err := Ed25519GenerateScalar()
	if err != nil {
		t.Fatalf("Ed25519GenerateScalar: %v", err)
	}
	pValid, err := Ed25519ScalarBaseMult(s[:])
	if err != nil {
		t.Fatalf("Ed25519ScalarBaseMult: %v", err)
	}
	if err := Ed25519ValidatePoint(pValid[:]); err != nil {
		t.Fatalf("expected valid prime-order point to pass Ed25519ValidatePoint, got %v", err)
	}
	tainted, err := Ed25519AddPoints(pValid[:], order2[:])
	if err != nil {
		t.Fatalf("Ed25519AddPoints(valid, order2): %v", err)
	}
	if err := Ed25519ValidatePoint(tainted[:]); err == nil {
		t.Fatal("SECURITY FAILURE: prime-order + 2-torsion point accepted by Ed25519ValidatePoint")
	}
}

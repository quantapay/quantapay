package swap

import (
	"encoding/hex"
	"fmt"
	"testing"

	"pqpay/pkg/pqcrypto"
)

// TestBuildSharedXMRAddressRejectsTorsionAndIdentity verifies P5-02.
func TestBuildSharedXMRAddressRejectsTorsionAndIdentity(t *testing.T) {
	// Small-order torsion point (identity) is 0100...00 in Ed25519 compressed form.
	identityHex := "01" + "00000000000000000000000000000000000000000000000000000000000000"
	scalarOne := "01" + "00000000000000000000000000000000000000000000000000000000000000"
	var one [32]byte
	one[0] = 1
	pub, err := pqcrypto.Ed25519ScalarBaseMult(one[:])
	if err != nil {
		t.Fatalf("Ed25519ScalarBaseMult: %v", err)
	}
	pubHex := hex.EncodeToString(pub[:])
	if _, err := BuildSharedXMRAddress(identityHex, pubHex, scalarOne, scalarOne); err == nil {
		t.Fatal("expected identity point to be rejected by BuildSharedXMRAddress (P5-02)")
	}
	// Negate Ed25519 point by flipping sign bit (high bit of byte 31).
	neg := pub
	neg[31] ^= 0x80
	negHex := hex.EncodeToString(neg[:])
	if _, err := BuildSharedXMRAddress(pubHex, negHex, scalarOne, scalarOne); err == nil {
		t.Fatal("expected cancelling pair (P, -P) to be rejected by BuildSharedXMRAddress (P5-02)")
	}
}

// TestMaxSwapsAppliesOnlyToActiveSwaps verifies P5-01.
func TestMaxSwapsAppliesOnlyToActiveSwaps(t *testing.T) {
	r := NewRegistry()
	for i := 0; i < MaxSwaps+10; i++ {
		id := pqcrypto.HashDomain("test.swap.cap", []byte(fmt.Sprintf("%d", i)))
		r.swaps[id] = &Swap{ID: id, Status: StatusEscrowClaimed, CreatedHeight: uint64(i + 1)}
	}
	if got := r.activeSwapCountLocked(); got != 0 {
		t.Fatalf("expected 0 active swaps, got %d", got)
	}
}

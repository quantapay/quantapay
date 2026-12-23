package staking

import (
	"testing"

	"pqpay/pkg/consensus"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

// TestUnbondRejectsSlashedAndUnbondingValidators verifies R3-P4-1.
func TestUnbondRejectsSlashedAndUnbondingValidators(t *testing.T) {
	v1, _ := pqcrypto.GenerateIdentity()
	v2, _ := pqcrypto.GenerateIdentity()
	v1ID := consensus.ValidatorID(v1)
	v2ID := consensus.ValidatorID(v2)
	reg := NewRegistry(DefaultTestnetPolicy(), []pqcrypto.Hash{v1ID, v2ID})

	// Slash v1 -> Unbond must fail.
	if _, _, ok := reg.SlashEquivocation(v1ID, 5); !ok {
		t.Fatal("expected SlashEquivocation to slash v1")
	}
	u1, err := SignUnbond(v1, 6)
	if err != nil {
		t.Fatalf("SignUnbond v1: %v", err)
	}
	if _, err := reg.Unbond(u1, 6); err == nil {
		t.Fatal("expected Unbond to reject StatusSlashed validator (R3-P4-1)")
	}

	// Transition v2 directly to StatusUnbonding -> second Unbond must fail.
	reg.mu.Lock()
	reg.validators[v2ID].Status = StatusUnbonding
	reg.mu.Unlock()
	u2, err := SignUnbond(v2, 7)
	if err != nil {
		t.Fatalf("SignUnbond v2: %v", err)
	}
	if _, err := reg.Unbond(u2, 7); err == nil {
		t.Fatal("expected Unbond to reject StatusUnbonding validator (R3-P4-1)")
	}
}

// TestDelegateRejectsReplayedNonceWithoutBond verifies R3-P4-2.
func TestDelegateRejectsReplayedNonceWithoutBond(t *testing.T) {
	val, _ := pqcrypto.GenerateIdentity()
	alice, _ := pqcrypto.GenerateIdentity()
	valID := consensus.ValidatorID(val)
	pol := DefaultTestnetPolicy()
	pol.RequireOnChainBond = false
	reg := NewRegistry(pol, []pqcrypto.Hash{valID})
	aliceAddr := zkpool.NewZKWallet(alice).Address().Encode()

	d1, err := SignDelegate(alice, valID, aliceAddr, 50*monetary.AtomicUnitsPerCoin, 1)
	if err != nil {
		t.Fatalf("SignDelegate 1: %v", err)
	}
	if _, err := reg.Delegate(d1, 2); err != nil {
		t.Fatalf("Delegate 1: %v", err)
	}
	// Replaying nonce 1 or lower nonce 0 MUST fail!
	if _, err := reg.Delegate(d1, 3); err == nil {
		t.Fatal("expected replayed delegate nonce 1 to be rejected (R3-P4-2)")
	}
	d0, _ := SignDelegate(alice, valID, aliceAddr, 50*monetary.AtomicUnitsPerCoin, 0)
	if _, err := reg.Delegate(d0, 3); err == nil {
		t.Fatal("expected stale delegate nonce 0 to be rejected (R3-P4-2)")
	}
	d2, _ := SignDelegate(alice, valID, aliceAddr, 50*monetary.AtomicUnitsPerCoin, 2)
	if _, err := reg.Delegate(d2, 3); err != nil {
		t.Fatalf("expected strictly higher delegate nonce 2 to succeed, got %v", err)
	}
}

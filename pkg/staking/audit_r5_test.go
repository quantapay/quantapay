package staking

import (
	"testing"

	"pqpay/pkg/consensus"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

// TestDelegateRejectsOverwriteWhileUnbonding verifies R5-P3-1.
func TestDelegateRejectsOverwriteWhileUnbonding(t *testing.T) {
	val, _ := pqcrypto.GenerateIdentity()
	alice, _ := pqcrypto.GenerateIdentity()
	vID := consensus.ValidatorID(val)
	aliceAddr := zkpool.NewZKWallet(alice).Address().Encode()

	reg := NewRegistry(DefaultTestnetPolicy(), []pqcrypto.Hash{vID})
	d1, err := SignDelegate(alice, vID, aliceAddr, 500*monetary.AtomicUnitsPerCoin, 1)
	if err != nil {
		t.Fatalf("SignDelegate 1: %v", err)
	}
	if _, err := reg.Delegate(d1, 10); err != nil {
		t.Fatalf("Delegate 1: %v", err)
	}
	u1, err := SignUndelegate(alice, vID, 1)
	if err != nil {
		t.Fatalf("SignUndelegate: %v", err)
	}
	if _, err := reg.Undelegate(u1, 12); err != nil {
		t.Fatalf("Undelegate: %v", err)
	}
	d2, err := SignDelegate(alice, vID, aliceAddr, 200*monetary.AtomicUnitsPerCoin, 2)
	if err != nil {
		t.Fatalf("SignDelegate 2: %v", err)
	}
	if _, err := reg.Delegate(d2, 13); err == nil {
		t.Fatal("LOW (R5-P3-1): expected re-delegation during UNBONDING to be rejected instead of discarding principal")
	}
}

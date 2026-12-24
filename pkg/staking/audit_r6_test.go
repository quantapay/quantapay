package staking

import (
	"testing"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

// TestRegisterRejectsValidatorWhileUnbonding verifies R6-P3-3.
func TestRegisterRejectsValidatorWhileUnbonding(t *testing.T) {
	val, _ := pqcrypto.GenerateIdentity()
	addr := zkpool.NewZKWallet(val).Address().Encode()

	reg := NewRegistry(DefaultTestnetPolicy(), nil)
	regReq, err := SignRegister(val, "v1", "", addr, 100*monetary.AtomicUnitsPerCoin)
	if err != nil {
		t.Fatalf("SignRegister 1: %v", err)
	}
	if _, err := reg.Register(regReq, 1); err != nil {
		t.Fatalf("Register 1: %v", err)
	}
	unbReq, err := SignUnbond(val, 2)
	if err != nil {
		t.Fatalf("SignUnbond: %v", err)
	}
	if _, err := reg.Unbond(unbReq, 2); err != nil {
		t.Fatalf("Unbond: %v", err)
	}
	regReq2, err := SignRegister(val, "v1-again", "", addr, 200*monetary.AtomicUnitsPerCoin)
	if err != nil {
		t.Fatalf("SignRegister 2: %v", err)
	}
	if _, err := reg.Register(regReq2, 3); err == nil {
		t.Fatal("LOW (R6-P3-3): expected Register to reject validator currently in StatusUnbonding")
	}
}

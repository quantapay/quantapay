package directory

import (
	"testing"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

// TestDirectoryRejectsUnauthorizedPointerReregistration verifies Pass 7-3.
func TestDirectoryRejectsUnauthorizedPointerReregistration(t *testing.T) {
	alice, _ := pqcrypto.GenerateIdentity()
	mallory, _ := pqcrypto.GenerateIdentity()
	aliceAddr := zkpool.NewZKWallet(alice).Address().Encode()

	reg := New()
	reqA, err := SignRegisterRequest(alice, aliceAddr, "alice", "Alice")
	if err != nil {
		t.Fatalf("SignRegisterRequest alice: %v", err)
	}
	if _, err := reg.ApplyRegister(reqA, 1); err != nil {
		t.Fatalf("ApplyRegister alice: %v", err)
	}
	reqM, err := SignRegisterRequest(mallory, aliceAddr, "mallory", "Mallory")
	if err != nil {
		t.Fatalf("SignRegisterRequest mallory: %v", err)
	}
	if _, err := reg.ApplyRegister(reqM, 2); err == nil {
		t.Fatal("expected unauthorized pointer re-registration by Mallory to fail (Pass 7-3)")
	}
}

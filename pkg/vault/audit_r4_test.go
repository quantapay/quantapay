package vault

import (
	"testing"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

// TestVaultRejectsOverflowDelayBlocksAndClampsExecuteAfterHeight verifies R4-P7-2.
func TestVaultRejectsOverflowDelayBlocksAndClampsExecuteAfterHeight(t *testing.T) {
	owner, _ := pqcrypto.GenerateIdentity()
	newOwner, _ := pqcrypto.GenerateIdentity()
	g1, _ := pqcrypto.GenerateIdentity()
	g2, _ := pqcrypto.GenerateIdentity()
	ownerAddr := zkpool.NewZKWallet(owner).Address().Encode()
	newOwnerAddr := zkpool.NewZKWallet(newOwner).Address().Encode()
	guardians := []pqcrypto.Hash{g1.SpendPKHash, g2.SpendPKHash}
	reg := NewRegistry()

	// 1. DelayBlocks > MaxDelayBlocks must be rejected.
	reqHuge, err := SignCreateVault(owner, "Huge Delay", ownerAddr, guardians, 2, MaxDelayBlocks+1, 1)
	if err != nil {
		t.Fatalf("SignCreateVault huge: %v", err)
	}
	if _, err := reg.CreateVault(reqHuge, 100); err == nil {
		t.Fatal("HIGH (R4-P7-2): expected CreateVault to reject DelayBlocks > MaxDelayBlocks")
	}

	// 2. Near uint64 max height, CreateVault rejects overflow.
	reqValid, err := SignCreateVault(owner, "Edge Vault", ownerAddr, guardians, 2, 100, 2)
	if err != nil {
		t.Fatalf("SignCreateVault valid: %v", err)
	}
	if _, err := reg.CreateVault(reqValid, ^uint64(0)-10); err == nil {
		t.Fatal("HIGH (R4-P7-2): expected CreateVault to reject unlockHeight overflow")
	}

	// 3. ApproveRecovery near uint64 max height clamps ExecuteAfterHeight to ^uint64(0) instead of wrapping.
	v, err := reg.CreateVault(reqValid, 100)
	if err != nil {
		t.Fatalf("CreateVault: %v", err)
	}
	highHeight := ^uint64(0) - 10
	a1, _ := SignApproveRecovery(g1, v.ID, newOwner.SpendPKHash, newOwnerAddr)
	if _, err := reg.ApproveRecovery(a1, highHeight); err != nil {
		t.Fatalf("ApproveRecovery 1: %v", err)
	}
	a2, _ := SignApproveRecovery(g2, v.ID, newOwner.SpendPKHash, newOwnerAddr)
	v, err = reg.ApproveRecovery(a2, highHeight)
	if err != nil {
		t.Fatalf("ApproveRecovery 2: %v", err)
	}
	if v.PendingRecovery.ExecuteAfterHeight != ^uint64(0) {
		t.Fatalf("expected ExecuteAfterHeight clamped to max uint64, got %d (R4-P7-2)", v.PendingRecovery.ExecuteAfterHeight)
	}
	if _, _, err := reg.ExecuteRecovery(v.ID, highHeight); err == nil {
		t.Fatal("HIGH (R4-P7-2): expected ExecuteRecovery at same height to remain timelocked")
	}
}

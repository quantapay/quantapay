package vault

import (
	"testing"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

func TestSocialRecoveryVaultTimelockVetoAndExecution(t *testing.T) {
	owner, _ := pqcrypto.GenerateIdentity()
	newOwner, _ := pqcrypto.GenerateIdentity()
	g1, _ := pqcrypto.GenerateIdentity()
	g2, _ := pqcrypto.GenerateIdentity()
	g3, _ := pqcrypto.GenerateIdentity()
	stranger, _ := pqcrypto.GenerateIdentity()

	ownerAddr := zkpool.NewZKWallet(owner).Address().Encode()
	newOwnerAddr := zkpool.NewZKWallet(newOwner).Address().Encode()
	guardians := []pqcrypto.Hash{g1.SpendPKHash, g2.SpendPKHash, g3.SpendPKHash}

	reg := NewRegistry()

	// 1. Create 2-of-3 vault with 5-block veto timelock at height 100.
	createReq, err := SignCreateVault(owner, "Founder Savings Vault", ownerAddr, guardians, 2, 5, 1)
	if err != nil {
		t.Fatalf("SignCreateVault: %v", err)
	}
	v, err := reg.CreateVault(createReq, 100)
	if err != nil {
		t.Fatalf("CreateVault: %v", err)
	}
	if v.Status != StatusActive || v.PredicateHash.IsZero() {
		t.Fatalf("unexpected vault state: %+v", v)
	}

	// 2. Stranger cannot approve recovery.
	badReq, _ := SignApproveRecovery(stranger, v.ID, newOwner.SpendPKHash, newOwnerAddr)
	if _, err := reg.ApproveRecovery(badReq, 101); err == nil {
		t.Fatalf("expected stranger guardian approval to fail")
	}

	// 3. Guardian 1 & Guardian 2 collude -> triggers RECOVERY_PENDING until block 107 (102 + 5).
	a1, _ := SignApproveRecovery(g1, v.ID, newOwner.SpendPKHash, newOwnerAddr)
	v, err = reg.ApproveRecovery(a1, 101)
	if err != nil || v.Status != StatusActive {
		t.Fatalf("single approval should stay ACTIVE, got status=%s err=%v", v.Status, err)
	}
	a2, _ := SignApproveRecovery(g2, v.ID, newOwner.SpendPKHash, newOwnerAddr)
	v, err = reg.ApproveRecovery(a2, 102)
	if err != nil || v.Status != StatusRecoveryPending || v.PendingRecovery.ExecuteAfterHeight != 107 {
		t.Fatalf("expected RECOVERY_PENDING unlock=107, got %+v err=%v", v, err)
	}

	// 4. Execution before timelock expires MUST fail!
	if _, _, err := reg.ExecuteRecovery(v.ID, 106); err == nil {
		t.Fatalf("expected premature recovery execution at #106 to fail")
	}

	// 5. Rightful owner notices rogue recovery and VETOES it at #104!
	cancelReq, _ := SignCancelRecovery(owner, v.ID, v.PendingRecovery.InitiatedHeight)
	v, err = reg.CancelRecovery(cancelReq, 104)
	if err != nil || v.Status != StatusActive || v.PendingRecovery != nil {
		t.Fatalf("owner cancel failed: %+v err=%v", v, err)
	}

	// 6. Later owner genuinely loses key -> G2 & G3 approve at #200 -> unlock at #205!
	b1, _ := SignApproveRecovery(g2, v.ID, newOwner.SpendPKHash, newOwnerAddr)
	b2, _ := SignApproveRecovery(g3, v.ID, newOwner.SpendPKHash, newOwnerAddr)
	if _, err := reg.ApproveRecovery(b1, 200); err != nil {
		t.Fatalf("ApproveRecovery b1: %v", err)
	}
	if _, err := reg.ApproveRecovery(b2, 200); err != nil {
		t.Fatalf("ApproveRecovery b2: %v", err)
	}

	// 7. At height #205, pkg/contracts VM verifies 2-of-3 ML-DSA-87 + timelock & rotates owner!
	recovered, gas, err := reg.ExecuteRecovery(v.ID, 205)
	if err != nil {
		t.Fatalf("ExecuteRecovery at #205 failed: %v", err)
	}
	if recovered.OwnerPKHash != newOwner.SpendPKHash || recovered.OwnerAddress != newOwnerAddr || gas == 0 {
		t.Fatalf("unexpected recovered vault: owner=%s gas=%d", recovered.OwnerPKHash.Short(), gas)
	}

	// 8. Snapshot & Restore round-trip preserves exact state.
	restored := Restore(reg.Snapshot())
	got, ok := restored.Get(v.ID)
	if !ok || got.OwnerPKHash != newOwner.SpendPKHash {
		t.Fatalf("snapshot restore mismatch")
	}
}

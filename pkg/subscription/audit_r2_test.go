package subscription

import (
	"testing"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

// TestTopUpRejectsReplayedNonce verifies Pass 7-1.
func TestTopUpRejectsReplayedNonce(t *testing.T) {
	subID, _ := pqcrypto.GenerateIdentity()
	merchID, _ := pqcrypto.GenerateIdentity()
	merchAddr := zkpool.NewZKWallet(merchID).Address().Encode()

	reg := New()
	createReq, err := SignCreate(subID, &CreateRequest{
		MerchantPKHash:      merchID.SpendPKHash,
		MerchantAddress:     merchAddr,
		PlanName:            "Pro",
		Denom:               DenomQTP,
		MaxQTPPerPullAtomic: 100_000,
		PeriodBlocks:        10,
		FundingMode:         FundingDeposit,
		SettlementAsset:     "QTP",
		InitialDeposit:      1_000_000,
		Nonce:               1,
	})
	if err != nil {
		t.Fatalf("SignCreate: %v", err)
	}
	rec, err := reg.Create(createReq, 1)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	top1, _ := SignTopUp(subID, rec.ID, 500_000, true, 1)
	if _, err := reg.TopUp(top1); err != nil {
		t.Fatalf("TopUp 1: %v", err)
	}
	// Replaying nonce 1 or lower nonce 0 MUST fail!
	if _, err := reg.TopUp(top1); err == nil {
		t.Fatal("expected replayed TopUp nonce 1 to be rejected (Pass 7-1)")
	}
	top0, _ := SignTopUp(subID, rec.ID, 500_000, true, 0)
	if _, err := reg.TopUp(top0); err == nil {
		t.Fatal("expected stale TopUp nonce 0 to be rejected (Pass 7-1)")
	}
	top2, _ := SignTopUp(subID, rec.ID, 500_000, true, 2)
	if _, err := reg.TopUp(top2); err != nil {
		t.Fatalf("expected strictly higher TopUp nonce 2 to succeed, got %v", err)
	}
}

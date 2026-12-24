package subscription

import (
	"testing"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

// TestSubscriptionRejectsOverflowPeriodBlocksAndClampsNextPullHeight verifies R4-P7-1.
func TestSubscriptionRejectsOverflowPeriodBlocksAndClampsNextPullHeight(t *testing.T) {
	subID, _ := pqcrypto.GenerateIdentity()
	merchID, _ := pqcrypto.GenerateIdentity()
	merchAddr := zkpool.NewZKWallet(merchID).Address().Encode()

	// 1. PeriodBlocks above MaxPeriodBlocks must be rejected.
	if _, err := SignCreate(subID, &CreateRequest{
		MerchantPKHash:      merchID.SpendPKHash,
		MerchantAddress:     merchAddr,
		PlanName:            "Overflow",
		Denom:               DenomQTP,
		MaxQTPPerPullAtomic: 100_000,
		PeriodBlocks:        ^uint64(0),
		FundingMode:         FundingDeposit,
		SettlementAsset:     "QTP",
		InitialDeposit:      1_000_000,
		Nonce:               1,
	}); err == nil {
		t.Fatal("HIGH (R4-P7-1): expected overflow PeriodBlocks to be rejected")
	}

	// 2. Even near uint64 max height, Pull must clamp NextPullHeight to ^uint64(0) instead of wrapping.
	reg := New()
	createReq, err := SignCreate(subID, &CreateRequest{
		MerchantPKHash:      merchID.SpendPKHash,
		MerchantAddress:     merchAddr,
		PlanName:            "EdgeHeight",
		Denom:               DenomQTP,
		MaxQTPPerPullAtomic: 100_000,
		PeriodBlocks:        100,
		FundingMode:         FundingDeposit,
		SettlementAsset:     "QTP",
		InitialDeposit:      1_000_000,
		Nonce:               2,
	})
	if err != nil {
		t.Fatalf("SignCreate: %v", err)
	}
	highHeight := ^uint64(0) - 10
	rec, err := reg.Create(createReq, highHeight)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	pull1, err := SignPull(merchID, rec.ID, 1)
	if err != nil {
		t.Fatalf("SignPull 1: %v", err)
	}
	updated, _, err := reg.Pull(pull1, highHeight, 0, false)
	if err != nil {
		t.Fatalf("Pull 1: %v", err)
	}
	if updated.NextPullHeight != ^uint64(0) {
		t.Fatalf("expected NextPullHeight clamped to max uint64, got %d (R4-P7-1)", updated.NextPullHeight)
	}
	pull2, _ := SignPull(merchID, rec.ID, 2)
	if _, _, err := reg.Pull(pull2, highHeight, 0, false); err == nil {
		t.Fatal("HIGH (R4-P7-1): expected second pull at same height to be rejected")
	}
}

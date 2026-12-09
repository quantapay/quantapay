package subscription

import (
	"testing"

	"pqpay/pkg/monetary"
	"pqpay/pkg/oracle"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

func TestSubscriptionUSDOraclePullYieldTopUpSafetyCapsAndUnconditionalCancel(t *testing.T) {
	subscriber, _ := pqcrypto.GenerateIdentity()
	merchant, _ := pqcrypto.GenerateIdentity()
	attacker, _ := pqcrypto.GenerateIdentity()
	merchantAddr := zkpool.NewZKWallet(merchant).Address().Encode()

	reg := New()

	// 1. Create a USD-denominated Yield-Funded subscription: $10.00 / 100 blocks,
	//    hard crash-guard max 5 QTP/pull, initial buffer 2 QTP, settles to USDC!
	createReq, err := SignCreate(subscriber, &CreateRequest{
		MerchantPKHash:      merchant.SpendPKHash,
		MerchantAddress:     merchantAddr,
		MerchantLabel:       "QuantaStream TV",
		PlanName:            "Pro Monthly ($10/mo)",
		Denom:               DenomUSD,
		AmountMicroUSD:      10 * oracle.MicroUSDPerUSD,
		MaxQTPPerPullAtomic: 5 * monetary.AtomicUnitsPerCoin,
		PeriodBlocks:        100,
		FundingMode:         FundingYieldOnly,
		SettlementAsset:     "USDC",
		InitialDeposit:      2 * monetary.AtomicUnitsPerCoin,
		Nonce:               1,
	})
	if err != nil {
		t.Fatalf("SignCreate: %v", err)
	}
	rec, err := reg.Create(createReq, 10)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	// 2. Stale oracle MUST pause USD pull (fail-safe)!
	pull1, err := SignPull(merchant, rec.ID, 1)
	if err != nil {
		t.Fatalf("SignPull 1: %v", err)
	}
	if _, _, err := reg.Pull(pull1, 10, 50*oracle.MicroUSDPerUSD, true); err == nil {
		t.Fatal("SECURITY FAILURE: USD pull succeeded while oracle feed was stale/frozen")
	}

	// 3. Unauthorized attacker pull MUST be rejected!
	evilPull, _ := SignPull(attacker, rec.ID, 1)
	if _, _, err := reg.Pull(evilPull, 10, 50*oracle.MicroUSDPerUSD, false); err == nil {
		t.Fatal("SECURITY FAILURE: non-merchant pulled subscription funds")
	}

	// 4. Cycle 1 at $50/QTP -> exact pull = $10 / $50 = 0.2 QTP (20,000,000 atomic)!
	rec1, receipt1, err := reg.Pull(pull1, 10, 50*oracle.MicroUSDPerUSD, false)
	if err != nil {
		t.Fatalf("Cycle 1 pull: %v", err)
	}
	wantCycle1 := uint64(20_000_000) // 0.2 QTP
	if receipt1.PulledAtomic != wantCycle1 || rec1.NextPullHeight != 110 {
		t.Fatalf("Cycle 1 mismatch: pulled=%d next=%d", receipt1.PulledAtomic, rec1.NextPullHeight)
	}

	// 5. Early double-charge before height 110 MUST be rejected!
	pull2, _ := SignPull(merchant, rec.ID, 2)
	if _, _, err := reg.Pull(pull2, 109, 50*oracle.MicroUSDPerUSD, false); err == nil {
		t.Fatal("SECURITY FAILURE: merchant double-billed before NextPullHeight")
	}

	// 6. QTP appreciates 10x to $500/QTP! At height 110, Cycle 2 pulls ONLY 0.02 QTP (2,000,000 atomic = STILL $10.00)!
	rec2, receipt2, err := reg.Pull(pull2, 110, 500*oracle.MicroUSDPerUSD, false)
	if err != nil {
		t.Fatalf("Cycle 2 pull at $500/QTP: %v", err)
	}
	if receipt2.PulledAtomic != 2_000_000 {
		t.Fatalf("expected 10x smaller QTP pull (2,000,000 atomic) at $500/QTP, got %d", receipt2.PulledAtomic)
	}

	// 7. Route real staking yield into subscription balance (Yield-Only Self-Paying Top-Up)!
	topReq, err := SignTopUp(subscriber, rec.ID, 1*monetary.AtomicUnitsPerCoin, true, 42)
	if err != nil {
		t.Fatalf("SignTopUp: %v", err)
	}
	recTop, err := reg.TopUp(topReq)
	if err != nil {
		t.Fatalf("TopUp: %v", err)
	}
	if recTop.YieldFundedAtomic != 1*monetary.AtomicUnitsPerCoin || recTop.BalanceAtomic != rec2.BalanceAtomic+1*monetary.AtomicUnitsPerCoin {
		t.Fatalf("unexpected yield top-up balance: %+v", recTop)
	}

	// 8. Unconditional 1-Click Subscriber Cancel -> immediately refunds remaining balance & blocks all future pulls!
	badCancel, _ := SignCancel(merchant, rec.ID)
	if _, err := reg.Cancel(badCancel, 120); err == nil {
		t.Fatal("SECURITY FAILURE: merchant canceled subscriber's vault")
	}
	cancelReq, _ := SignCancel(subscriber, rec.ID)
	recCanceled, err := reg.Cancel(cancelReq, 120)
	if err != nil {
		t.Fatalf("Cancel: %v", err)
	}
	if recCanceled.Status != StatusCanceled || recCanceled.BalanceAtomic != 0 || recCanceled.RefundedAtomic != recTop.BalanceAtomic {
		t.Fatalf("unexpected cancel state: %+v", recCanceled)
	}

	// Future pull after cancel MUST fail permanently!
	pull3, _ := SignPull(merchant, rec.ID, 3)
	if _, _, err := reg.Pull(pull3, 250, 500*oracle.MicroUSDPerUSD, false); err == nil {
		t.Fatal("SECURITY FAILURE: merchant pulled after subscriber canceled")
	}

	// Verify Snapshot -> Restore determinism!
	restored := Restore(reg.Snapshot())
	got, ok := restored.Get(rec.ID)
	if !ok || got.Status != StatusCanceled || got.PullCount != 2 || got.YieldFundedAtomic != 1*monetary.AtomicUnitsPerCoin {
		t.Fatalf("snapshot/restore mismatch: ok=%v rec=%+v", ok, got)
	}
}

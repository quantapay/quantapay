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

func TestYieldFirstWaterfallFallbackGracePeriodAndRunway(t *testing.T) {
	subscriber, _ := pqcrypto.GenerateIdentity()
	merchant, _ := pqcrypto.GenerateIdentity()
	merchantAddr := zkpool.NewZKWallet(merchant).Address().Encode()

	reg := New()
	price500 := 500 * oracle.MicroUSDPerUSD // $10/cycle = 0.02 QTP (2,000,000 atomic)

	// 1. Create YIELD_FIRST_FALLBACK with 0.03 QTP reserve buffer and 100-block grace period.
	createReq, err := SignCreate(subscriber, &CreateRequest{
		MerchantPKHash:      merchant.SpendPKHash,
		MerchantAddress:     merchantAddr,
		MerchantLabel:       "@cloud-ai",
		PlanName:            "AI Pro ($10/cycle)",
		Denom:               DenomUSD,
		AmountMicroUSD:      10 * oracle.MicroUSDPerUSD,
		MaxQTPPerPullAtomic: 10_000_000,
		PeriodBlocks:        50,
		GracePeriodBlocks:   100,
		FundingMode:         FundingYieldFirstFallback,
		SettlementAsset:     "USDC",
		InitialDeposit:      3_000_000, // 0.03 QTP reserve
		Nonce:               99,
	})
	if err != nil {
		t.Fatalf("SignCreate: %v", err)
	}
	rec, err := reg.Create(createReq, 10)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if rec.ReserveBalanceAtomic != 3_000_000 || rec.YieldBalanceAtomic != 0 {
		t.Fatalf("expected 3,000,000 reserve / 0 yield, got %+v", rec)
	}

	// Route 0.012 QTP real staking yield (covers 60% of the $10 cycle!).
	topYield, _ := SignTopUp(subscriber, rec.ID, 1_200_000, true, 1)
	if _, err := reg.TopUp(topYield); err != nil {
		t.Fatalf("TopUp yield: %v", err)
	}

	// Cycle 1 pull: MUST draw 1,200,000 from Yield FIRST + only 800,000 shortfall from Reserve!
	pull1, _ := SignPull(merchant, rec.ID, 1)
	rec1, receipt1, err := reg.Pull(pull1, 10, price500, false)
	if err != nil {
		t.Fatalf("Cycle 1 pull: %v", err)
	}
	if receipt1.UsedYieldAtomic != 1_200_000 || receipt1.UsedReserveAtomic != 800_000 {
		t.Fatalf("waterfall split mismatch: usedYield=%d usedReserve=%d", receipt1.UsedYieldAtomic, receipt1.UsedReserveAtomic)
	}
	if rec1.YieldBalanceAtomic != 0 || rec1.ReserveBalanceAtomic != 2_200_000 {
		t.Fatalf("post-cycle-1 buckets mismatch: yield=%d reserve=%d", rec1.YieldBalanceAtomic, rec1.ReserveBalanceAtomic)
	}
	h1 := ComputeHealth(rec1, 10, price500, false)
	if h1.EffectiveStatus != StatusActive || h1.YieldCoveragePct != 60 || !h1.LowRunwayWarning || h1.RunwayCycles != 1.10 {
		t.Fatalf("unexpected Cycle-1 health: %+v", h1)
	}

	// Cycle 2 pull at height 60: staking yield dipped to 0, seamlessly falls back to reserve (0.02 QTP)!
	pull2, _ := SignPull(merchant, rec.ID, 2)
	rec2, receipt2, err := reg.Pull(pull2, 60, price500, false)
	if err != nil {
		t.Fatalf("Cycle 2 fallback pull: %v", err)
	}
	if receipt2.UsedYieldAtomic != 0 || receipt2.UsedReserveAtomic != 2_000_000 || rec2.ReserveBalanceAtomic != 200_000 {
		t.Fatalf("cycle 2 fallback mismatch: receipt=%+v rec=%+v", receipt2, rec2)
	}

	// Cycle 3 due at height 110, but only 0.002 QTP left -> PAST_DUE inside grace period [110, 210), then PAUSED at 210!
	hGrace := ComputeHealth(rec2, 130, price500, false)
	if hGrace.EffectiveStatus != StatusPastDue || hGrace.GraceBlocksRemaining != 80 {
		t.Fatalf("expected PAST_DUE with 80 grace blocks left, got %+v", hGrace)
	}
	hPaused := ComputeHealth(rec2, 210, price500, false)
	if hPaused.EffectiveStatus != StatusPaused || hPaused.GraceBlocksRemaining != 0 {
		t.Fatalf("expected PAUSED after grace window, got %+v", hPaused)
	}
	pull3, _ := SignPull(merchant, rec.ID, 3)
	if _, _, err := reg.Pull(pull3, 130, price500, false); err == nil {
		t.Fatal("expected insufficient balance error during PAST_DUE grace period")
	}

	// Subscriber tops up staking yield (+0.02 QTP) -> seamlessly recovers to ACTIVE with zero penalties or back-billing!
	recoverTop, _ := SignTopUp(subscriber, rec.ID, 2_000_000, true, 2)
	recRecov, err := reg.TopUp(recoverTop)
	if err != nil {
		t.Fatalf("recovery TopUp: %v", err)
	}
	hRecov := ComputeHealth(recRecov, 220, price500, false)
	if hRecov.EffectiveStatus != StatusActive {
		t.Fatalf("expected ACTIVE after recovery top-up, got %+v", hRecov)
	}
	rec3, receipt3, err := reg.Pull(pull3, 220, price500, false)
	if err != nil {
		t.Fatalf("Cycle 3 pull after recovery: %v", err)
	}
	if receipt3.UsedYieldAtomic != 2_000_000 || rec3.NextPullHeight != 270 {
		t.Fatalf("unexpected recovery pull result: receipt=%+v next=%d", receipt3, rec3.NextPullHeight)
	}

	// Strict YIELD_ONLY invariant: MUST NOT touch non-yield reserve deposit!
	yoReq, _ := SignCreate(subscriber, &CreateRequest{
		MerchantPKHash:      merchant.SpendPKHash,
		MerchantAddress:     merchantAddr,
		PlanName:            "Strict Yield Only",
		Denom:               DenomQTP,
		MaxQTPPerPullAtomic: 1_000_000,
		PeriodBlocks:        10,
		FundingMode:         FundingYieldOnly,
		SettlementAsset:     "USDC",
		InitialDeposit:      0,
		Nonce:               100,
	})
	yoRec, _ := reg.Create(yoReq, 10)
	nonYieldDep, _ := SignTopUp(subscriber, yoRec.ID, 5_000_000, false, 3)
	_, _ = reg.TopUp(nonYieldDep)
	yoPull, _ := SignPull(merchant, yoRec.ID, 1)
	if _, _, err := reg.Pull(yoPull, 10, price500, false); err == nil {
		t.Fatal("SECURITY FAILURE: YIELD_ONLY touched non-yield reserve deposit")
	}
}

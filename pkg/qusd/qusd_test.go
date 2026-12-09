package qusd

import (
	"testing"

	"pqpay/pkg/monetary"
	"pqpay/pkg/oracle"
	"pqpay/pkg/pqcrypto"
)

func TestQUSDStage2OverCollateralizationDebtCapLiquidationAndDirectRedemption(t *testing.T) {
	eng := New(5_000 * MicroQUSDPerQUSD) // conservative $5,000 debt cap

	alice := pqcrypto.HashDomain("qusd.alice")
	bob := pqcrypto.HashDomain("qusd.bob")
	poolLP := pqcrypto.HashDomain("qusd.lp")

	price50 := 50 * oracle.MicroUSDPerUSD // $50 / QTP

	// 1. Stale oracle MUST block all new qUSD minting!
	if _, err := eng.OpenOrAdjustVault(alice, 100*monetary.AtomicUnitsPerCoin, 1_000*MicroQUSDPerQUSD, price50, true); err == nil {
		t.Fatal("SECURITY FAILURE: qUSD minted while BFT oracle feed was stale/frozen")
	}

	// 2. Minting below 200% Safe Mint CR MUST fail! (100 QTP @ $50 = $5,000 -> max mint = $2,500)
	if _, err := eng.OpenOrAdjustVault(alice, 100*monetary.AtomicUnitsPerCoin, 3_000*MicroQUSDPerQUSD, price50, false); err == nil {
		t.Fatal("SECURITY FAILURE: allowed qUSD mint below 200% Safe Mint CR")
	}

	// 3. Alice opens healthy 250% vault: 100 QTP ($5,000) -> mints 2,000 qUSD!
	vA, err := eng.OpenOrAdjustVault(alice, 100*monetary.AtomicUnitsPerCoin, 2_000*MicroQUSDPerQUSD, price50, false)
	if err != nil || vA.DebtMicroQUSD != 2_000*MicroQUSDPerQUSD {
		t.Fatalf("open Alice vault: err=%v v=%+v", err, vA)
	}

	// 4. Bob opens 200% vault: 80 QTP ($4,000) -> mints 2,000 qUSD!
	if _, err := eng.OpenOrAdjustVault(bob, 80*monetary.AtomicUnitsPerCoin, 2_000*MicroQUSDPerQUSD, price50, false); err != nil {
		t.Fatalf("open Bob vault: %v", err)
	}

	// 5. Debt cap ($5,000) MUST block another $1,500 mint even at 400% CR!
	if _, err := eng.OpenOrAdjustVault(alice, 200*monetary.AtomicUnitsPerCoin, 1_500*MicroQUSDPerQUSD, price50, false); err == nil {
		t.Fatal("SECURITY FAILURE: global Debt Cap was exceeded")
	}

	// 6. Direct Redemption ($1.00 Hard Peg Floor): redeem 500 qUSD -> hits lowest-CR vault (Bob @ 200%)!
	// 500 qUSD @ $50/QTP = 10 QTP gross -> 0.50% fee = 0.05 QTP -> 9.95 QTP delivered!
	gotQTP, feeQTP, err := eng.RedeemQUSD(500*MicroQUSDPerQUSD, price50, false)
	if err != nil {
		t.Fatalf("RedeemQUSD: %v", err)
	}
	wantGross := 10 * monetary.AtomicUnitsPerCoin
	wantFee := wantGross * RedemptionFeeBps / 10_000
	if gotQTP != wantGross-wantFee || feeQTP != wantFee {
		t.Fatalf("redemption payout mismatch: got=(%d, fee=%d) want=(%d, fee=%d)", gotQTP, feeQTP, wantGross-wantFee, wantFee)
	}

	// 7. Flash crash to $30/QTP: Bob has 70 QTP ($2,100) / 1,500 qUSD -> CR = 140% (< 150% liquidation threshold)!
	// Alice has 100 QTP ($3,000) / 2,000 qUSD -> CR = 150% (healthy, MUST NOT be liquidated!).
	price30 := 30 * oracle.MicroUSDPerUSD
	if err := eng.DepositStabilityPool(poolLP, 2_000*MicroQUSDPerQUSD); err != nil {
		t.Fatalf("deposit stability pool: %v", err)
	}
	if _, _, err := eng.LiquidateVault(alice, price30); err == nil {
		t.Fatal("SECURITY FAILURE: liquidated healthy 150% vault")
	}
	debtCleared, seizedQTP, err := eng.LiquidateVault(bob, price30)
	if err != nil {
		t.Fatalf("LiquidateVault(bob): %v", err)
	}
	if debtCleared != 1_500*MicroQUSDPerQUSD || seizedQTP != 70*monetary.AtomicUnitsPerCoin {
		t.Fatalf("unexpected liquidation result: debt=%d seized=%d", debtCleared, seizedQTP)
	}
	lpPos, ok := eng.StabilityPositionOf(poolLP)
	if !ok || lpPos.DepositMicroQUSD != 500*MicroQUSDPerQUSD || lpPos.EarnedCollateralAtomic != 70*monetary.AtomicUnitsPerCoin {
		t.Fatalf("unexpected Stability Pool LP accounting: %+v", lpPos)
	}

	// 8. Verify 100% transparent on-chain solvency & zero Admin/Freeze keys!
	st := eng.Status(price30)
	if st.HasAdminOrFreezeKey || st.ActiveVaults != 1 || st.TotalDebtMicroQUSD != 2_000*MicroQUSDPerQUSD || st.GlobalCRBps != 15_000 {
		t.Fatalf("unexpected transparent solvency status: %+v", st)
	}
}

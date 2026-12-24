package qusd

import (
	"testing"

	"pqpay/pkg/monetary"
	"pqpay/pkg/oracle"
	"pqpay/pkg/pqcrypto"
)

// TestRedeemQUSDSkipsUnderwaterVaultPreservingDollarPeg verifies R5-P5-1.
func TestRedeemQUSDSkipsUnderwaterVaultPreservingDollarPeg(t *testing.T) {
	eng := New(10_000 * MicroQUSDPerQUSD)
	underwater := pqcrypto.HashDomain("qusd.underwater")
	healthy := pqcrypto.HashDomain("qusd.healthy")
	price50 := 50 * oracle.MicroUSDPerUSD

	// Open two healthy vaults at $50/QTP.
	if _, err := eng.OpenOrAdjustVault(underwater, 10*monetary.AtomicUnitsPerCoin, 200*MicroQUSDPerQUSD, price50, false); err != nil {
		t.Fatalf("open underwater vault: %v", err)
	}
	if _, err := eng.OpenOrAdjustVault(healthy, 40*monetary.AtomicUnitsPerCoin, 500*MicroQUSDPerQUSD, price50, false); err != nil {
		t.Fatalf("open healthy vault: %v", err)
	}

	// Simulate price crash to $10/QTP:
	// underwater vault has 10 QTP ($100) / $200 debt = 50% CR (< 100%).
	// healthy vault has 40 QTP ($400) / $500 debt = 80% CR -> top up healthy to 100 QTP ($1,000, 200% CR).
	eng.mu.Lock()
	eng.vaults[healthy].CollateralQTPAtomic = 100 * monetary.AtomicUnitsPerCoin
	eng.mu.Unlock()
	price10 := 10 * oracle.MicroUSDPerUSD

	// Redeeming 200 qUSD MUST skip the 50% CR underwater vault and deliver full $200 (20 QTP minus 0.50% fee).
	gotQTP, feeQTP, err := eng.RedeemQUSD(200*MicroQUSDPerQUSD, price10, false)
	if err != nil {
		t.Fatalf("RedeemQUSD: %v", err)
	}
	wantGross := 20 * monetary.AtomicUnitsPerCoin
	wantFee := wantGross * RedemptionFeeBps / 10_000
	if gotQTP != wantGross-wantFee || feeQTP != wantFee {
		t.Fatalf("MEDIUM (R5-P5-1): expected full $1/qUSD payout (%d, fee=%d), got (%d, fee=%d)", wantGross-wantFee, wantFee, gotQTP, feeQTP)
	}
}

package qusd

import (
	"testing"

	"pqpay/pkg/monetary"
	"pqpay/pkg/oracle"
	"pqpay/pkg/pqcrypto"
)

// TestLiquidateVaultExactFullPoolBurnsZeroDust verifies R7-P3-2.
func TestLiquidateVaultExactFullPoolBurnsZeroDust(t *testing.T) {
	eng := New(10_000 * MicroQUSDPerQUSD)
	owner := pqcrypto.HashDomain("r7.qusd", []byte("vault"))
	d1 := pqcrypto.HashDomain("r7.qusd", []byte("d1"))
	d2 := pqcrypto.HashDomain("r7.qusd", []byte("d2"))
	d3 := pqcrypto.HashDomain("r7.qusd", []byte("d3"))

	priceHigh := 100 * oracle.MicroUSDPerUSD
	debt := uint64(3) // non-divisible across deposits (1, 1, 1) -> exact edge case
	// Open a larger healthy vault first, then drop collateral ratio below 150%.
	if _, err := eng.OpenOrAdjustVault(owner, 10*monetary.AtomicUnitsPerCoin, 100*MicroQUSDPerQUSD, priceHigh, false); err != nil {
		t.Fatalf("OpenOrAdjustVault: %v", err)
	}
	eng.mu.Lock()
	eng.vaults[owner].DebtMicroQUSD = debt
	eng.vaults[owner].CollateralQTPAtomic = 100 // < 150% CR at low price
	eng.stabilityPool[d1] = &StabilityPosition{Depositor: d1, DepositMicroQUSD: 1}
	eng.stabilityPool[d2] = &StabilityPosition{Depositor: d2, DepositMicroQUSD: 1}
	eng.stabilityPool[d3] = &StabilityPosition{Depositor: d3, DepositMicroQUSD: 1}
	eng.mu.Unlock()

	priceLow := 1 * oracle.MicroUSDPerUSD
	cleared, _, err := eng.LiquidateVault(owner, priceLow)
	if err != nil {
		t.Fatalf("LiquidateVault: %v", err)
	}
	if cleared != debt {
		t.Fatalf("expected cleared=%d, got %d", debt, cleared)
	}
	eng.mu.RLock()
	rem := eng.totalStabilityLocked()
	eng.mu.RUnlock()
	if rem != 0 {
		t.Fatalf("LOW (R7-P3-2): expected 0 unburned Stability Pool dust when poolTotal == debtToClear, got %d", rem)
	}

	// Also verify general case with larger non-divisible deposits (33, 33, 34 == 100).
	owner2 := pqcrypto.HashDomain("r7.qusd", []byte("vault2"))
	eng.mu.Lock()
	eng.vaults[owner2] = &Vault{Owner: owner2, CollateralQTPAtomic: 100, DebtMicroQUSD: 100}
	eng.stabilityPool[d1] = &StabilityPosition{Depositor: d1, DepositMicroQUSD: 33}
	eng.stabilityPool[d2] = &StabilityPosition{Depositor: d2, DepositMicroQUSD: 33}
	eng.stabilityPool[d3] = &StabilityPosition{Depositor: d3, DepositMicroQUSD: 34}
	eng.mu.Unlock()
	if _, _, err := eng.LiquidateVault(owner2, priceLow); err != nil {
		t.Fatalf("LiquidateVault 2: %v", err)
	}
	eng.mu.RLock()
	rem2 := eng.totalStabilityLocked()
	eng.mu.RUnlock()
	if rem2 != 0 {
		t.Fatalf("LOW (R7-P3-2): expected 0 dust for 33/33/34 split, got %d", rem2)
	}
}

package qusd

import (
	"testing"

	"pqpay/pkg/monetary"
	"pqpay/pkg/oracle"
	"pqpay/pkg/pqcrypto"
)

// TestRedeemQUSDLeavesVaultsUnchangedOnFailure verifies R6-P4-1.
func TestRedeemQUSDLeavesVaultsUnchangedOnFailure(t *testing.T) {
	eng := New(10_000 * MicroQUSDPerQUSD)
	owner1 := pqcrypto.HashDomain("r6.qusd", []byte("v1"))
	owner2 := pqcrypto.HashDomain("r6.qusd", []byte("v2"))
	price := 10 * oracle.MicroUSDPerUSD

	if _, err := eng.OpenOrAdjustVault(owner1, 20*monetary.AtomicUnitsPerCoin, 100*MicroQUSDPerQUSD, price, false); err != nil {
		t.Fatalf("open v1: %v", err)
	}
	if _, err := eng.OpenOrAdjustVault(owner2, 20*monetary.AtomicUnitsPerCoin, 100*MicroQUSDPerQUSD, price, false); err != nil {
		t.Fatalf("open v2: %v", err)
	}

	// Set owner2 to exact boundary where QTPForMicroUSD rounding makes needQTP = CollateralQTPAtomic + 1,
	// while still clearing the 100% CR integer floor check.
	eng.mu.Lock()
	v1Before := *eng.vaults[owner1]
	eng.vaults[owner2].CollateralQTPAtomic = 10*monetary.AtomicUnitsPerCoin - 1
	eng.vaults[owner2].DebtMicroQUSD = 100 * MicroQUSDPerQUSD
	v2Before := *eng.vaults[owner2]
	eng.mu.Unlock()

	if _, _, err := eng.RedeemQUSD(200*MicroQUSDPerQUSD, price, false); err == nil {
		// If integer floor excluded v2 already, verify v1 was NOT mutated either.
		t.Fatalf("expected RedeemQUSD(200) to fail atomically when v2 cannot satisfy exact rounding")
	}

	eng.mu.Lock()
	v1After := *eng.vaults[owner1]
	v2After := *eng.vaults[owner2]
	eng.mu.Unlock()
	if v1After != v1Before || v2After != v2Before {
		t.Fatalf("LOW (R6-P4-1): failed RedeemQUSD mutated vaults: v1=%+v->%+v v2=%+v->%+v", v1Before, v1After, v2Before, v2After)
	}
}

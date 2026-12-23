package qusd

import "testing"

// TestCollateralRatioBpsNoOverflowPanic verifies Pass 7-2.
func TestCollateralRatioBpsNoOverflowPanic(t *testing.T) {
	cr := CollateralRatioBps(^uint64(0), 1_000_000, ^uint64(0))
	if cr != ^uint64(0) {
		t.Fatalf("expected saturated MaxUint64 collateral ratio on overflow, got %d (Pass 7-2)", cr)
	}
}

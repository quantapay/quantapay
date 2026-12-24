package qusd

import (
	"encoding/binary"
	"testing"

	"pqpay/pkg/oracle"
	"pqpay/pkg/pqcrypto"
)

func FuzzQUSDLiquidationAndRedemptionInvariants(f *testing.F) {
	f.Add([]byte{0, 0, 100, 1, 20, 2, 1, 10, 3, 0, 4, 5}, uint64(2*oracle.MinValidPriceMicroUSD*1000))
	f.Add([]byte{0, 1, 200, 2, 0, 50, 2, 1, 50, 3, 1, 4, 100}, uint64(5_000_000))
	f.Add([]byte{}, uint64(0))
	f.Add([]byte{0, 2, 255, 1, 2, 255, 4, 255, 3, 2}, ^uint64(0))

	owners := [3]pqcrypto.Hash{{0x11}, {0x22}, {0x33}}
	depositors := [3]pqcrypto.Hash{{0xaa}, {0xbb}, {0xcc}}

	f.Fuzz(func(t *testing.T, script []byte, initialPrice uint64) {
		if len(script) > 256 {
			return
		}
		eng := New(DefaultDebtCapMicroQUSD)
		price := initialPrice
		if price > 1_000_000_000_000 {
			price = 1_000_000_000_000
		}

		checkInvariants := func(step string) {
			st := eng.Status(price)
			if st.HasAdminOrFreezeKey {
				t.Fatalf("%s: HasAdminOrFreezeKey must always be false", step)
			}
			if st.TotalDebtMicroQUSD > st.DebtCapMicroQUSD {
				t.Fatalf("%s: total debt %d > cap %d", step, st.TotalDebtMicroQUSD, st.DebtCapMicroQUSD)
			}
			var sumCollat, sumDebt uint64
			eng.mu.RLock()
			for _, v := range eng.vaults {
				sumCollat += v.CollateralQTPAtomic
				sumDebt += v.DebtMicroQUSD
			}
			eng.mu.RUnlock()
			if sumCollat != st.TotalCollateralQTPAtomic || sumDebt != st.TotalDebtMicroQUSD {
				t.Fatalf("%s: vault conservation mismatch collat=(%d vs %d) debt=(%d vs %d)",
					step, sumCollat, st.TotalCollateralQTPAtomic, sumDebt, st.TotalDebtMicroQUSD)
			}
		}

		for i := 0; i+1 < len(script); {
			op := script[i] % 6
			i++
			switch op {
			case 0: // OpenOrAdjustVault
				if i+2 >= len(script) {
					i = len(script)
					continue
				}
				owner := owners[script[i]%3]
				collat := uint64(script[i+1]) * 1_000_000_000
				mint := uint64(script[i+2]) * 1_000_000
				stale := (script[i] & 0x80) != 0
				i += 3
				_, _ = eng.OpenOrAdjustVault(owner, collat, mint, price, stale)
				checkInvariants("OpenOrAdjustVault")
			case 1: // RepayAndWithdraw
				if i+2 >= len(script) {
					i = len(script)
					continue
				}
				owner := owners[script[i]%3]
				repay := uint64(script[i+1]) * 1_000_000
				withdraw := uint64(script[i+2]) * 1_000_000_000
				i += 3
				_, _ = eng.RepayAndWithdraw(owner, repay, withdraw, price)
				checkInvariants("RepayAndWithdraw")
			case 2: // DepositStabilityPool
				if i+1 >= len(script) {
					i = len(script)
					continue
				}
				dep := depositors[script[i]%3]
				amt := uint64(script[i+1]) * 1_000_000
				i += 2
				_ = eng.DepositStabilityPool(dep, amt)
				checkInvariants("DepositStabilityPool")
			case 3: // LiquidateVault (assert zero rounding dust when pool fully drained, R7-P3-2)
				owner := owners[script[i]%3]
				i++
				spBefore := eng.Status(price).StabilityPoolMicroQUSD
				debtCleared, _, err := eng.LiquidateVault(owner, price)
				if err == nil && debtCleared == spBefore {
					spAfter := eng.Status(price).StabilityPoolMicroQUSD
					if spAfter != 0 {
						t.Fatalf("LiquidateVault left rounding dust %d after draining full pool (cleared=%d)", spAfter, debtCleared)
					}
				}
				checkInvariants("LiquidateVault")
			case 4: // RedeemQUSD
				if i+1 >= len(script) {
					i = len(script)
					continue
				}
				amt := uint64(script[i]) * 1_000_000
				stale := (script[i+1] & 0x80) != 0
				i += 2
				_, _, _ = eng.RedeemQUSD(amt, price, stale)
				checkInvariants("RedeemQUSD")
			case 5: // Mutate oracle price
				if i+4 <= len(script) {
					price = uint64(binary.LittleEndian.Uint32(script[i : i+4]))
					i += 4
				} else {
					price = uint64(script[i]) * 100_000
					i++
				}
				checkInvariants("PriceUpdate")
			}
		}
	})
}

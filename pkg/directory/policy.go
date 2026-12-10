package directory

import "pqpay/pkg/monetary"

// Policy governs @handle anti-squatting fee tiers and renewal windows.
// Testnet keeps EnforceHandleFees=false for frictionless onboarding; Mainnet
// gates @handle claims behind length-tiered QTP fees routed via ZKTransaction.Fee
// into the zero-inflation Fee Smoothing Vault.
type Policy struct {
	EnforceHandleFees   bool   `json:"enforce_handle_fees"`
	RenewalPeriodBlocks uint64 `json:"renewal_period_blocks"`
	GracePeriodBlocks   uint64 `json:"grace_period_blocks"`
	Fee3CharAtomic      uint64 `json:"fee_3_char_atomic"`
	Fee4CharAtomic      uint64 `json:"fee_4_char_atomic"`
	Fee5CharAtomic      uint64 `json:"fee_5_char_atomic"`
	Fee6To8CharAtomic   uint64 `json:"fee_6_to_8_char_atomic"`
	Fee9PlusCharAtomic  uint64 `json:"fee_9_plus_char_atomic"`
}

// DefaultTestnetPolicy preserves zero-fee @handle claims on Testnet.
func DefaultTestnetPolicy() Policy {
	return Policy{
		EnforceHandleFees: false,
	}
}

// DefaultMainnetPolicy enforces length-tiered @handle anti-squatting registration
// and annual renewal fees (~1 year @ 3s blocks = 10,512,000 blocks, 30d grace = 864,000 blocks).
func DefaultMainnetPolicy() Policy {
	const qtp = monetary.AtomicUnitsPerCoin
	return Policy{
		EnforceHandleFees:   true,
		RenewalPeriodBlocks: 10_512_000,
		GracePeriodBlocks:   864_000,
		Fee3CharAtomic:      500 * qtp,
		Fee4CharAtomic:      100 * qtp,
		Fee5CharAtomic:      25 * qtp,
		Fee6To8CharAtomic:   5 * qtp,
		Fee9PlusCharAtomic:  1 * qtp,
	}
}

// HandleFeeAtomic returns the required atomic QTP fee for claiming or renewing normHandle.
// Pointer-only qtp1s... registrations (normHandle == "") are always free (0).
func (p Policy) HandleFeeAtomic(normHandle string) uint64 {
	if !p.EnforceHandleFees || normHandle == "" {
		return 0
	}
	n := len(normHandle)
	switch {
	case n <= 3:
		return p.Fee3CharAtomic
	case n == 4:
		return p.Fee4CharAtomic
	case n == 5:
		return p.Fee5CharAtomic
	case n <= 8:
		return p.Fee6To8CharAtomic
	default:
		return p.Fee9PlusCharAtomic
	}
}

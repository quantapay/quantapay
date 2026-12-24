package monetary

import (
	"math"
	"testing"
)

// TestComputeFeeSmoothingAndSubsidySplitNoOverflow verifies R6-P3-2.
func TestComputeFeeSmoothingAndSubsidySplitNoOverflow(t *testing.T) {
	pol := Policy{
		MaxSupply:           math.MaxUint64,
		InitialReward:       math.MaxUint64,
		HalvingInterval:     1000,
		FounderStreamEpochs: 1,
		FounderShareBps:     2_000,
		FeeImmediateBps:     2_000,
		FeeVaultReleaseBps:  500,
	}
	// Fee payout near MaxUint64 must compute exact 20% immediateTip without uint64 overflow.
	totalFees := uint64(math.MaxUint64 / 2)
	valFee, newVault, err := pol.ComputeFeeSmoothing(0, totalFees)
	if err != nil {
		t.Fatalf("ComputeFeeSmoothing: %v", err)
	}
	wantImm := mulDivU64(totalFees, 2_000, 10_000)
	wantDep := totalFees - wantImm
	wantRel := mulDivU64(wantDep, 500, 10_000)
	if valFee != wantImm+wantRel || newVault != wantDep-wantRel {
		t.Fatalf("LOW (R6-P3-2): ComputeFeeSmoothing overflow mismatch: got (%d,%d), want (%d,%d)",
			valFee, newVault, wantImm+wantRel, wantDep-wantRel)
	}

	// BlockSubsidySplit at MaxUint64 must compute exact 20% founder / 80% validator split.
	valSub, fndSub := pol.BlockSubsidySplit(1, 0, 0)
	wantFnd := mulDivU64(math.MaxUint64, 2_000, 10_000)
	if fndSub != wantFnd || valSub != math.MaxUint64-wantFnd {
		t.Fatalf("LOW (R6-P3-2): BlockSubsidySplit overflow mismatch: got (%d,%d), want (%d,%d)",
			valSub, fndSub, math.MaxUint64-wantFnd, wantFnd)
	}
}

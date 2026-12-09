package oracle

import (
	"testing"

	"pqpay/pkg/consensus"
	"pqpay/pkg/pqcrypto"
)

func TestOracleStakeWeightedMedianTWAPCircuitBreakerAndFiveLayerFeeDefense(t *testing.T) {
	// 4 active validators with equal stake (1000 each -> total=4000, quorum=2667 -> needs 3/4).
	vals := make([]*pqcrypto.Identity, 4)
	weights := make(map[pqcrypto.Hash]uint64, 4)
	for i := 0; i < 4; i++ {
		id, err := pqcrypto.GenerateIdentity()
		if err != nil {
			t.Fatalf("gen val %d: %v", i, err)
		}
		vals[i] = id
		weights[consensus.ValidatorID(id)] = 1000
	}

	eng := New(10) // 10-block epochs for crisp testing

	// Before any epoch finalizes, AutoBaseFee stays at safe default ceiling (10,000 atomic = 0.0001 QTP).
	if got := eng.AutoBaseFeeAtomic(DefaultMaxAutoBaseFeeAtomic); got != DefaultMaxAutoBaseFeeAtomic {
		t.Fatalf("expected initial fee=%d, got %d", DefaultMaxAutoBaseFeeAtomic, got)
	}

	// Non-validator vote MUST be rejected!
	outsider, _ := pqcrypto.GenerateIdentity()
	badVote, err := SignPriceVote(outsider, 1, 500*MicroUSDPerUSD)
	if err != nil {
		t.Fatalf("sign outsider vote: %v", err)
	}
	if err := eng.ApplyVote(badVote, 1, weights); err == nil {
		t.Fatal("SECURITY FAILURE: non-validator oracle vote was accepted")
	}

	// Forged signature (tampered price after signing) MUST be rejected!
	v0, _ := SignPriceVote(vals[0], 1, 500*MicroUSDPerUSD)
	tampered := *v0
	tampered.PriceMicroUSD = 999_999 * MicroUSDPerUSD
	if err := eng.ApplyVote(&tampered, 1, weights); err == nil {
		t.Fatal("SECURITY FAILURE: tampered ML-DSA-65 oracle vote was accepted")
	}

	// Epoch 1: 3 honest validators report ~$500/QTP, 1 Byzantine attacker reports $1,000,000/QTP!
	// Stake-weighted median MUST completely ignore the 1/4 Byzantine outlier!
	pricesE1 := []uint64{495 * MicroUSDPerUSD, 500 * MicroUSDPerUSD, 505 * MicroUSDPerUSD, 1_000_000 * MicroUSDPerUSD}
	for i, p := range pricesE1 {
		vote, err := SignPriceVote(vals[i], 1, p)
		if err != nil {
			t.Fatalf("sign vote %d: %v", i, err)
		}
		op, err := EncodeStateOp(vote)
		if err != nil {
			t.Fatalf("encode state op %d: %v", i, err)
		}
		if err := eng.ApplyStateOp(op, uint64(i+1), weights); err != nil {
			t.Fatalf("apply vote %d: %v", i, err)
		}
	}
	closed, twap := eng.OnBlockFinalized(10, weights)
	if !closed || twap != 500*MicroUSDPerUSD {
		t.Fatalf("expected Epoch 1 TWAP=$500.00 (%d), got closed=%v twap=%d", 500*MicroUSDPerUSD, closed, twap)
	}
	// At $500/QTP, $0.005 target = 0.00001 QTP = 1,000 atomic (10x cheaper than 10,000!).
	if fee := eng.AutoBaseFeeAtomic(DefaultMaxAutoBaseFeeAtomic); fee != 1_000 {
		t.Fatalf("expected auto fee=1000 atomic ($0.005 at $500/QTP), got %d", fee)
	}

	// Epoch 2: Sudden 10x spike attempt ($5,000/QTP) -> +/-25% Circuit Breaker MUST clamp median to $625!
	for i := 0; i < 3; i++ {
		vote, _ := SignPriceVote(vals[i], 2, 5_000*MicroUSDPerUSD)
		if err := eng.ApplyVote(vote, 11, weights); err != nil {
			t.Fatalf("apply epoch 2 vote %d: %v", i, err)
		}
	}
	closed, twap2 := eng.OnBlockFinalized(20, weights)
	if !closed || !eng.Status(20, DefaultMaxAutoBaseFeeAtomic).CircuitBreakerClamped {
		t.Fatalf("expected Epoch 2 circuit breaker clamp active! closed=%v twap=%d", closed, twap2)
	}
	// Clamped median = $625 -> 2-epoch TWAP = ($500 + $625) / 2 = $562.50!
	wantTWAP2 := (500*MicroUSDPerUSD + 625*MicroUSDPerUSD) / 2
	if twap2 != wantTWAP2 {
		t.Fatalf("expected 2-epoch TWAP=%d, got %d", wantTWAP2, twap2)
	}

	// Epoch 3: Stale feed (< 2/3 quorum: only 2/4 validators vote) -> MUST fail-safe freeze at twap2!
	for i := 0; i < 2; i++ {
		vote, _ := SignPriceVote(vals[i], 3, 1_000*MicroUSDPerUSD)
		_ = eng.ApplyVote(vote, 21, weights)
	}
	closed, twap3 := eng.OnBlockFinalized(30, weights)
	if !closed || !eng.IsStaleFrozen() || twap3 != wantTWAP2 {
		t.Fatalf("expected stale-feed fail-safe freeze at %d, got closed=%v frozen=%v twap=%d", wantTWAP2, closed, eng.IsStaleFrozen(), twap3)
	}

	// Verify Snapshot -> Restore determinism!
	restored := Restore(eng.Snapshot(), 10)
	if restored.TWAPPriceMicroUSD() != eng.TWAPPriceMicroUSD() || restored.IsStaleFrozen() != eng.IsStaleFrozen() {
		t.Fatalf("snapshot/restore mismatch: got twap=%d frozen=%v", restored.TWAPPriceMicroUSD(), restored.IsStaleFrozen())
	}

	// Verify 5-layer fee ladder across 100,000x price range ($0.01 -> $100,000 / QTP)!
	cases := []struct {
		priceUSD uint64
		wantFee  uint64
	}{
		{0, DefaultMaxAutoBaseFeeAtomic},        // uninitialized -> ceiling 10,000
		{1, DefaultMaxAutoBaseFeeAtomic},        // $1/QTP -> cartel-proof ceiling 10,000 (0.0001 QTP = $0.0001)
		{50, 10_000},                            // $50/QTP -> 10,000 atomic = $0.005
		{500, 1_000},                            // $500/QTP -> 1,000 atomic = $0.005
		{5_000, 100},                            // $5,000/QTP -> 100 atomic = $0.005
		{50_000, 10},                            // $50,000/QTP -> 10 atomic = $0.005
		{100_000, 5},                            // $100,000/QTP -> 5 atomic = $0.005 (NEVER $50 coffee!)
		{1_000_000, MinAutoBaseFeeAtomic},       // $1M/QTP -> hard floor 5 atomic (0.00000005 QTP)
	}
	for _, tc := range cases {
		got := ComputeAutoBaseFeeAtomic(tc.priceUSD*MicroUSDPerUSD, DefaultTargetFeeMicroUSD, DefaultMaxAutoBaseFeeAtomic)
		if got != tc.wantFee {
			t.Fatalf("price=$%d/QTP: got auto fee=%d atomic, want %d", tc.priceUSD, got, tc.wantFee)
		}
	}
}

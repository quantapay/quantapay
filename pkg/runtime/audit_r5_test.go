package runtime

import (
	"testing"

	"pqpay/pkg/monetary"
)

// TestRuntimeBundleCodeHashCoversPolicyAndCryptoFlags verifies R5-P3-2.
func TestRuntimeBundleCodeHashCoversPolicyAndCryptoFlags(t *testing.T) {
	base := &RuntimeBundle{
		Version:           1,
		Name:              "test-rt",
		MinTxFee:          10_000,
		MaxBlockGas:       10_000_000,
		ZeroKnowledgeMode: true,
		Policy:            monetary.DevnetStreamingPolicy(),
		Crypto:            DefaultCryptoRegistry(),
	}
	baseHash := base.CodeHash()

	changedFee := base.Clone()
	changedFee.Policy.FeeImmediateBps += 100
	if changedFee.CodeHash() == baseHash {
		t.Fatal("LOW (R5-P3-2): CodeHash did not change when FeeImmediateBps changed")
	}

	changedStark := base.Clone()
	changedStark.Crypto.ActiveSTARKVersion = 7
	if changedStark.CodeHash() == baseHash {
		t.Fatal("LOW (R5-P3-2): CodeHash did not change when ActiveSTARKVersion changed")
	}

	changedActive := base.Clone()
	changedActive.Crypto.SigAlgorithms[0].Active = false
	if changedActive.CodeHash() == baseHash {
		t.Fatal("LOW (R5-P3-2): CodeHash did not change when SigAlgorithm.Active changed")
	}
}

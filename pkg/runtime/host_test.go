package runtime

import (
	"testing"

	"pqpay/pkg/monetary"
)

func TestConstitutionalGuardrailsAndForklessSwap(t *testing.T) {
	host, err := NewHost(DefaultConstitution(5), nil)
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}

	// Adversarial 1: Upgrade trying to inflate 21M hard cap MUST be rejected by Constitution!
	inflated := host.ActiveRuntime()
	inflated.Version = 2
	inflated.Name = "evil-inflate-supply"
	inflated.Policy.MaxSupply = monetary.DefaultMaxSupply + 1
	if err := host.ValidateUpgradeBundle(inflated); err == nil {
		t.Fatalf("expected Constitution to reject MaxSupply > 21M")
	}

	// Adversarial 2: Upgrade trying to extend Founder stream to Epoch 2 MUST be rejected!
	greedy := host.ActiveRuntime()
	greedy.Version = 2
	greedy.Name = "evil-founder-extension"
	greedy.Policy.FounderStreamEpochs = 2
	if err := host.ValidateUpgradeBundle(greedy); err == nil {
		t.Fatalf("expected Constitution to reject extending FounderStreamEpochs > 1")
	}

	// Adversarial 3: Upgrade trying to downgrade to classical Ed25519 (quantum-vulnerable) MUST be rejected!
	classical := host.ActiveRuntime()
	classical.Version = 2
	classical.Name = "evil-classical-sig"
	classical.Crypto.SigAlgorithms = append(classical.Crypto.SigAlgorithms, AlgorithmSpec{
		ID: 99, Name: "Ed25519 (Quantum-Vulnerable)", PostQuantum: false, Active: true,
	})
	if err := host.ValidateUpgradeBundle(classical); err == nil {
		t.Fatalf("expected Constitution to reject non-post-quantum signature algorithm")
	}

	// Valid forkless upgrade: add NIST FN-DSA-512 (Falcon) + SLH-DSA-256 + lower min fee!
	v2 := host.ActiveRuntime()
	v2.Version = 2
	v2.Name = "pqpay-v2.0-fndsa-slhdsa"
	v2.MinTxFee = 2_500
	v2.Crypto.SigAlgorithms = append(v2.Crypto.SigAlgorithms,
		AlgorithmSpec{ID: 3, Name: "FN-DSA-512 (FIPS 206 Falcon)", PostQuantum: true, Active: true},
		AlgorithmSpec{ID: 4, Name: "SLH-DSA-SHAKE-256s (FIPS 205)", PostQuantum: true, Active: true},
	)

	// Timelock below floor (4 < 5) must be rejected.
	if _, err := host.QueueUpgrade(1, v2, 10, 4); err == nil {
		t.Fatalf("expected timelock below constitutional floor to be rejected")
	}

	// Queue with valid timelock (activates at height 10 + 5 = 15).
	su, err := host.QueueUpgrade(1, v2, 10, 5)
	if err != nil {
		t.Fatalf("QueueUpgrade valid v2: %v", err)
	}
	if su.ActivationHeight != 15 {
		t.Fatalf("want ActivationHeight=15, got %d", su.ActivationHeight)
	}

	// Height 14: still v1.
	if act, err := host.OnBlockFinalized(14); err != nil || act != nil {
		t.Fatalf("unexpected early activation at height 14: act=%v err=%v", act, err)
	}
	if host.ActiveRuntime().Version != 1 {
		t.Fatalf("runtime upgraded early")
	}

	// Height 15: automatic forkless hot-swap to v2!
	act, err := host.OnBlockFinalized(15)
	if err != nil || act == nil || act.Version != 2 || act.MinTxFee != 2_500 || len(act.Crypto.SigAlgorithms) != 4 {
		t.Fatalf("forkless activation at height 15 failed: act=%+v err=%v", act, err)
	}
}

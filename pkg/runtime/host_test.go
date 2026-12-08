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

	// Adversarial 4: Emission acceleration exploit (keep 21M cap, drain 100% of supply in 1 block!) MUST be rejected!
	drain := host.ActiveRuntime()
	drain.Version = 2
	drain.Name = "evil-emission-drain"
	drain.Policy.InitialReward = monetary.DefaultMaxSupply
	drain.Policy.HalvingInterval = 1
	if err := host.ValidateUpgradeBundle(drain); err == nil {
		t.Fatalf("expected immutable monetary schedule lock to reject emission acceleration exploit")
	}

	// Adversarial 5: Founder share spike (>20% bps) MUST be rejected!
	founderSpike := host.ActiveRuntime()
	founderSpike.Version = 2
	founderSpike.Name = "evil-founder-share-spike"
	founderSpike.Policy.FounderShareBps = 5_000
	if err := host.ValidateUpgradeBundle(founderSpike); err == nil {
		t.Fatalf("expected Constitution to reject FounderShareBps > 2000")
	}

	// Adversarial 6: STARK soundness downgrade (v3 -> v2) MUST be rejected!
	downgradeSTARK := host.ActiveRuntime()
	downgradeSTARK.Version = 2
	downgradeSTARK.Name = "evil-stark-downgrade"
	downgradeSTARK.Crypto.ActiveSTARKVersion = 2
	if err := host.ValidateUpgradeBundle(downgradeSTARK); err == nil {
		t.Fatalf("expected Constitution to reject STARK soundness downgrade 3 -> 2")
	}

	// Adversarial 7: Fee basis point overflow (>10000 bps) MUST be rejected!
	feeOverflow := host.ActiveRuntime()
	feeOverflow.Version = 2
	feeOverflow.Name = "evil-fee-bps"
	feeOverflow.Policy.FeeImmediateBps = 12_000
	if err := host.ValidateUpgradeBundle(feeOverflow); err == nil {
		t.Fatalf("expected Constitution to reject FeeImmediateBps > 10000")
	}

	// Constitution digest must be non-zero and deterministic.
	d1 := host.Constitution().Digest()
	d2 := DefaultConstitution(5).Digest()
	if d1.IsZero() || d1 != d2 {
		t.Fatalf("constitution digest mismatch: %s vs %s", d1.Hex(), d2.Hex())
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

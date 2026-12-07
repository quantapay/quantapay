package staking

import (
	"testing"

	"pqpay/pkg/consensus"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

func TestPermissionlessStakingEpochActivationUnbondAndSlashing(t *testing.T) {
	g1, _ := pqcrypto.GenerateIdentity()
	g2, _ := pqcrypto.GenerateIdentity()
	g3, _ := pqcrypto.GenerateIdentity()
	v4, _ := pqcrypto.GenerateIdentity()

	pol := Policy{
		MinStakeAtomic:    100 * monetary.AtomicUnitsPerCoin,
		EpochBlocks:       10,
		UnbondDelayBlocks: 20,
	}
	reg := NewRegistry(pol, []pqcrypto.Hash{
		consensus.ValidatorID(g1),
		consensus.ValidatorID(g2),
		consensus.ValidatorID(g3),
	})

	if got := len(reg.ActiveRoster()); got != 3 {
		t.Fatalf("expected 3 genesis active validators, got %d", got)
	}

	// 1. Insufficient stake must be rejected.
	lowReq, err := SignRegister(v4, "community-tokyo", "seed4.example:9000", zkpool.NewZKWallet(v4).Address().Encode(), 50*monetary.AtomicUnitsPerCoin)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := reg.Register(lowReq, 14); err == nil {
		t.Fatalf("expected low stake registration to fail")
	}

	// 2. Valid ML-DSA-65 proof-of-possession registration at height 14 -> activates at epoch boundary #20!
	okReq, err := SignRegister(v4, "community-tokyo", "seed4.example:9000", zkpool.NewZKWallet(v4).Address().Encode(), 250*monetary.AtomicUnitsPerCoin)
	if err != nil {
		t.Fatal(err)
	}
	rec, err := reg.Register(okReq, 14)
	if err != nil {
		t.Fatalf("Register v4 failed: %v", err)
	}
	if rec.Status != StatusPending || rec.ActivationHeight != 20 {
		t.Fatalf("expected PENDING activation=20, got %+v", rec)
	}

	// Before boundary #20: roster stays 3.
	if changed, active := reg.AdvanceEpoch(19); changed || len(active) != 3 {
		t.Fatalf("unexpected early activation at #19: changed=%v len=%d", changed, len(active))
	}
	// At boundary #20: v4 activates cleanly -> roster becomes 4!
	if changed, active := reg.AdvanceEpoch(20); !changed || len(active) != 4 {
		t.Fatalf("expected activation at #20: changed=%v len=%d", changed, len(active))
	}

	// 3. Byzantine equivocation slashing removes 50% stake and jails the offender out of the active set.
	slashed, slashedRec, ok := reg.SlashEquivocation(consensus.ValidatorID(v4), 25)
	if !ok || slashed != 125*monetary.AtomicUnitsPerCoin || slashedRec.Status != StatusSlashed {
		t.Fatalf("unexpected slash result: slashed=%d rec=%+v ok=%v", slashed, slashedRec, ok)
	}
	if got := len(reg.ActiveRoster()); got != 3 {
		t.Fatalf("expected active roster back to 3 after jailing offender, got %d", got)
	}

	// 4. Voluntary unbonding of g3 drops active roster to 2.
	unbondReq, err := SignUnbond(g3, 30)
	if err != nil {
		t.Fatal(err)
	}
	unb, err := reg.Unbond(unbondReq, 30)
	if err != nil || unb.Status != StatusUnbonding || unb.UnbondCompleteHeight != 50 {
		t.Fatalf("Unbond failed: %+v err=%v", unb, err)
	}
	if got := len(reg.ActiveRoster()); got != 2 {
		t.Fatalf("expected 2 active validators after g3 unbond, got %d", got)
	}

	// 5. Snapshot & restore preserves exact state.
	restored := Restore(pol, nil, reg.Snapshot())
	if got := len(restored.ActiveRoster()); got != 2 {
		t.Fatalf("restored active roster = %d, want 2", got)
	}
}

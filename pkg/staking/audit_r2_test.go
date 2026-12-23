package staking

import (
	"testing"

	"pqpay/pkg/consensus"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

// TestClaimRewardsRejectsReplayedNonce verifies Pass 4-3.
func TestClaimRewardsRejectsReplayedNonce(t *testing.T) {
	val, _ := pqcrypto.GenerateIdentity()
	alice, _ := pqcrypto.GenerateIdentity()
	valID := consensus.ValidatorID(val)
	reg := NewRegistry(DefaultTestnetPolicy(), []pqcrypto.Hash{valID})
	aliceAddr := zkpool.NewZKWallet(alice).Address().Encode()

	delReq, err := SignDelegate(alice, valID, aliceAddr, 50*monetary.AtomicUnitsPerCoin, 1)
	if err != nil {
		t.Fatalf("SignDelegate: %v", err)
	}
	if _, err := reg.Delegate(delReq, 2); err != nil {
		t.Fatalf("Delegate: %v", err)
	}
	reg.AccrueBlockReward([]pqcrypto.Hash{valID}, 10*monetary.AtomicUnitsPerCoin)

	claim1, _ := SignClaimRewards(alice, valID, 1)
	if _, _, err := reg.ClaimRewards(claim1, 3); err != nil {
		t.Fatalf("ClaimRewards 1: %v", err)
	}
	reg.AccrueBlockReward([]pqcrypto.Hash{valID}, 10*monetary.AtomicUnitsPerCoin)

	// Replaying nonce 1 or using lower nonce 0 MUST be rejected.
	if _, _, err := reg.ClaimRewards(claim1, 4); err == nil {
		t.Fatal("expected replayed claim nonce 1 to be rejected (Pass 4-3)")
	}
	claim0, _ := SignClaimRewards(alice, valID, 0)
	if _, _, err := reg.ClaimRewards(claim0, 4); err == nil {
		t.Fatal("expected stale claim nonce 0 to be rejected (Pass 4-3)")
	}
	claim2, _ := SignClaimRewards(alice, valID, 2)
	if _, _, err := reg.ClaimRewards(claim2, 4); err != nil {
		t.Fatalf("expected strictly higher claim nonce 2 to succeed, got %v", err)
	}
}

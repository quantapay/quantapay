package runtime

import "testing"

// TestLockMonetaryScheduleLocksVestingAndRewardBatch verifies P4-02.
func TestLockMonetaryScheduleLocksVestingAndRewardBatch(t *testing.T) {
	h, err := NewHost(DefaultConstitution(10), nil)
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	b := h.ActiveRuntime()
	b.Version++
	b.Name = "vesting-bypass"
	b.Policy.FounderVestingStartHeight++
	if err := h.ValidateUpgradeBundle(b); err == nil {
		t.Fatal("expected constitutional rejection for mutating FounderVestingStartHeight")
	}
	b2 := h.ActiveRuntime()
	b2.Version++
	b2.Name = "batch-bypass"
	b2.Policy.RewardBatchEpochBlocks = 999
	if err := h.ValidateUpgradeBundle(b2); err == nil {
		t.Fatal("expected constitutional rejection for mutating RewardBatchEpochBlocks")
	}
}

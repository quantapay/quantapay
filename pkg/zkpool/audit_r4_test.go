package zkpool

import "testing"

// TestVerifyBlockAggProofNilBlockReturnsErrorNotPanic verifies R4-P4-1.
func TestVerifyBlockAggProofNilBlockReturnsErrorNotPanic(t *testing.T) {
	if err := VerifyBlockAggProof(nil); err == nil {
		t.Fatal("expected error for VerifyBlockAggProof(nil)")
	}
	if err := VerifyBlockAggProofStrict(nil, true); err == nil {
		t.Fatal("expected error for VerifyBlockAggProofStrict(nil, true)")
	}
}

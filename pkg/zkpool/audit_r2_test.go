package zkpool

import (
	"testing"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
)

// TestReplaceFromSnapshotRejectsTamperedSupplyCounters verifies Pass 4-1.
func TestReplaceFromSnapshotRejectsTamperedSupplyCounters(t *testing.T) {
	id, _ := pqcrypto.GenerateIdentity()
	w := NewZKWallet(id)
	src := NewZKPool(monetary.DevnetStreamingPolicy(), nil)
	blk, err := src.ProduceBlock(id, w.Address(), nil)
	if err != nil {
		t.Fatalf("ProduceBlock: %v", err)
	}
	vote, err := SignZKVote(id, blk.Height, blk.Round, blk.HeaderDigest())
	if err != nil {
		t.Fatalf("SignZKVote: %v", err)
	}
	blk.QuorumCert = []*ZKVote{vote}
	snap := src.Snapshot()
	snap.RecentBlocks = []*ZKBlock{blk}
	weights := map[pqcrypto.Hash]uint64{vote.VoterID: 100}

	dst := NewZKPool(monetary.DevnetStreamingPolicy(), nil)
	for _, mutate := range []struct {
		name string
		fn   func(*PoolSnapshot)
	}{
		{"TotalMinted", func(s *PoolSnapshot) { s.TotalMinted += 1 }},
		{"FounderMinted", func(s *PoolSnapshot) { s.FounderMinted += 1 }},
		{"FeeVaultBalance", func(s *PoolSnapshot) { s.FeeVaultBalance += 1 }},
	} {
		bad := *snap
		mutate.fn(&bad)
		if err := dst.ReplaceFromSnapshot(&bad, weights); err == nil {
			t.Fatalf("expected ReplaceFromSnapshot to reject tampered %s (Pass 4-1)", mutate.name)
		}
	}
}

// TestBuildCandidateRejectsReleasesWhenAllStateOpsInvalid verifies Pass 4-2.
func TestBuildCandidateRejectsReleasesWhenAllStateOpsInvalid(t *testing.T) {
	id, _ := pqcrypto.GenerateIdentity()
	w := NewZKWallet(id)
	p := NewZKPool(monetary.DevnetStreamingPolicy(), nil)
	rel := &ZKOutputRecord{
		Encrypted: &pqcrypto.EncryptedNote{
			KEMAlg: pqcrypto.KEMAlgMLKEM1024,
		},
	}
	invalidOps := []StateOp{{Kind: 0, Payload: nil}}
	if _, err := p.BuildCandidateBlockWithOpsAndReleases(id, w.Address(), nil, invalidOps, []*ZKOutputRecord{rel}, 0); err == nil {
		t.Fatal("expected BuildCandidateBlockWithOpsAndReleases to reject releases when all stateOps are invalid (Pass 4-2)")
	}
}

package zkpool

import (
	"testing"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
)

// TestPendingRewardsRootAfterPlanPreservesLastPayoutEpochOnZeroPay verifies R7-P3-1.
func TestPendingRewardsRootAfterPlanPreservesLastPayoutEpochOnZeroPay(t *testing.T) {
	id, _ := pqcrypto.GenerateIdentity()
	w := NewZKWallet(id)
	founderID, _ := pqcrypto.GenerateIdentity()
	founderAddr := NewZKWallet(founderID).Address()

	pol := monetary.MainnetPolicy()
	pol.RewardBatchEpochBlocks = 2
	pol.RewardBatchActivationHeight = 1
	pol.FounderVestingStartHeight = 0

	p := NewZKPool(pol, founderAddr)
	p.SetChainID(MainnetChainID)

	// Produce 2 blocks so the validator receives its first epoch payout (lastValPayoutEpoch > 0)
	// and pendingValRewards returns to 0.
	for i := 0; i < 2; i++ {
		if _, err := p.ProduceBlock(id, w.Address(), nil); err != nil {
			t.Fatalf("ProduceBlock #%d: %v", i+1, err)
		}
	}
	proposerID := pqcrypto.HashDomain("pqpay.pkhash.v1", []byte{byte(pqcrypto.SigAlgMLDSA65)}, id.ConsensusKey.PublicKey().Bytes())
	p.mu.Lock()
	if p.lastValPayoutEpoch[proposerID] == 0 {
		p.mu.Unlock()
		t.Fatal("expected lastValPayoutEpoch[proposerID] > 0 after epoch payout")
	}
	if p.pendingValRewards[proposerID] != 0 {
		p.mu.Unlock()
		t.Fatalf("expected pendingValRewards[proposerID] == 0 after flush, got %d", p.pendingValRewards[proposerID])
	}
	// Simulate post-emission state where the next block earns 0 subsidy and 0 fees (valBlockPay == 0).
	p.policy.MaxSupply = p.totalMinted
	p.policy.FounderMaxTotal = p.founderMinted
	p.mu.Unlock()

	cand, err := p.BuildCandidateBlockWithOpsAndReleases(id, w.Address(), nil, nil, nil, 0)
	if err != nil {
		t.Fatalf("BuildCandidateBlockWithOpsAndReleases: %v", err)
	}
	vote, err := SignZKVote(id, cand.Height, cand.Round, cand.HeaderDigest())
	if err != nil {
		t.Fatalf("SignZKVote: %v", err)
	}
	cand.QuorumCert = []*ZKVote{vote}

	// Applying the candidate and snapshotting MUST agree identically on PendingRewardsRoot.
	if err := p.ApplyReplicatedBlock(cand); err != nil {
		t.Fatalf("MEDIUM (R7-P3-1): ApplyReplicatedBlock rejected zero-pay candidate: %v", err)
	}
	p.mu.RLock()
	gotRoot := p.pendingRewardsRootLocked()
	p.mu.RUnlock()
	if gotRoot != cand.PendingRewardsRoot {
		t.Fatalf("MEDIUM (R7-P3-1): PendingRewardsRoot mismatch after zero-pay block: got %s, cand %s",
			gotRoot.Short(), cand.PendingRewardsRoot.Short())
	}

	snap := p.Snapshot()
	snap.RecentBlocks = []*ZKBlock{cand}
	dst := NewZKPool(p.Policy(), founderAddr)
	dst.SetChainID(MainnetChainID)
	weights := map[pqcrypto.Hash]uint64{vote.VoterID: 100}
	if err := dst.ReplaceFromSnapshot(snap, weights); err != nil {
		t.Fatalf("MEDIUM (R7-P3-1): ReplaceFromSnapshot rejected snapshot with zero-pay tip: %v", err)
	}
}

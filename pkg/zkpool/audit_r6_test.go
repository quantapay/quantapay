package zkpool

import (
	"testing"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
)

// TestReplaceFromSnapshotIgnoresForgedAnchorQueueAndVerifiesPendingRewards verifies R6-P3-1.
func TestReplaceFromSnapshotIgnoresForgedAnchorQueueAndVerifiesPendingRewards(t *testing.T) {
	id, _ := pqcrypto.GenerateIdentity()
	w := NewZKWallet(id)
	founderID, _ := pqcrypto.GenerateIdentity()
	founderAddr := NewZKWallet(founderID).Address()

	pol := monetary.MainnetPolicy()
	pol.RewardBatchEpochBlocks = 10
	pol.RewardBatchActivationHeight = 1
	pol.FounderVestingStartHeight = 0

	src := NewZKPool(pol, founderAddr)
	src.SetChainID(MainnetChainID)
	blk, err := src.ProduceBlock(id, w.Address(), nil)
	if err != nil {
		t.Fatalf("ProduceBlock: %v", err)
	}
	if blk.PendingRewardsRoot.IsZero() {
		t.Fatal("expected strict epoch-batched block to populate PendingRewardsRoot")
	}
	vote, err := SignZKVote(id, blk.Height, blk.Round, blk.HeaderDigest())
	if err != nil {
		t.Fatalf("SignZKVote: %v", err)
	}
	blk.QuorumCert = []*ZKVote{vote}
	weights := map[pqcrypto.Hash]uint64{vote.VoterID: 100}

	// 1. Inject a forged AnchorQueue entry; ReplaceFromSnapshot MUST ignore it.
	snap := src.Snapshot()
	snap.RecentBlocks = []*ZKBlock{blk}
	forgedAnchor := stark.Digest{stark.Elem(0xdeadbeef)}
	badAnchorSnap := *snap
	badAnchorSnap.AnchorQueue = append([]stark.Digest{forgedAnchor}, snap.AnchorQueue...)

	dst := NewZKPool(pol, founderAddr)
	dst.SetChainID(MainnetChainID)
	if err := dst.ReplaceFromSnapshot(&badAnchorSnap, weights); err != nil {
		t.Fatalf("ReplaceFromSnapshot with extra AnchorQueue should safely ignore untrusted anchor: %v", err)
	}
	if _, ok := dst.anchorSet[forgedAnchor]; ok {
		t.Fatal("SECURITY FAILURE (R6-P3-1): forged AnchorQueue entry was installed into anchorSet")
	}
	if _, ok := dst.anchorSet[blk.NewRoot]; !ok {
		t.Fatal("expected authenticated tip NewRoot in anchorSet after ReplaceFromSnapshot")
	}

	// 2. Tamper PendingFounderReward; ReplaceFromSnapshot MUST reject via PendingRewardsRoot.
	badFounder := *snap
	badFounder.PendingFounderReward = snap.PendingFounderReward + 1
	dst2 := NewZKPool(pol, founderAddr)
	dst2.SetChainID(MainnetChainID)
	if err := dst2.ReplaceFromSnapshot(&badFounder, weights); err == nil {
		t.Fatal("SECURITY FAILURE (R6-P3-1): tampered PendingFounderReward was accepted")
	}

	// 3. Tamper PendingValRewards; ReplaceFromSnapshot MUST reject via PendingRewardsRoot.
	badVal := *snap
	copied := append([]PendingValidatorReward(nil), snap.PendingValRewards...)
	if len(copied) == 0 {
		t.Fatal("expected at least one accrued validator reward at height 1")
	}
	copied[0].PendingAtomic++
	badVal.PendingValRewards = copied
	dst3 := NewZKPool(pol, founderAddr)
	dst3.SetChainID(MainnetChainID)
	if err := dst3.ReplaceFromSnapshot(&badVal, weights); err == nil {
		t.Fatal("SECURITY FAILURE (R6-P3-1): tampered PendingValRewards was accepted")
	}

	// 4. Duplicate PendingValRewards entry MUST be rejected.
	dupVal := *snap
	dupVal.PendingValRewards = append(append([]PendingValidatorReward(nil), snap.PendingValRewards...), snap.PendingValRewards[0])
	dst4 := NewZKPool(pol, founderAddr)
	dst4.SetChainID(MainnetChainID)
	if err := dst4.ReplaceFromSnapshot(&dupVal, weights); err == nil {
		t.Fatal("SECURITY FAILURE (R6-P3-1): duplicate PendingValRewards entry was accepted")
	}
}

// TestVerifyQCsRejectDuplicateVoterID verifies R6-P1-2.
func TestVerifyQCsRejectDuplicateVoterID(t *testing.T) {
	id, _ := pqcrypto.GenerateIdentity()
	w := NewZKWallet(id)
	p := NewZKPool(monetary.DevnetStreamingPolicy(), nil)
	blk, err := p.ProduceBlock(id, w.Address(), nil)
	if err != nil {
		t.Fatalf("ProduceBlock: %v", err)
	}
	validVote, err := SignZKVote(id, blk.Height, blk.Round, blk.HeaderDigest())
	if err != nil {
		t.Fatalf("SignZKVote: %v", err)
	}
	forgedDup := *validVote
	badSig := *validVote.Sig
	badSig.Sig = append([]byte(nil), validVote.Sig.Sig...)
	badSig.Sig[0] ^= 0xff
	forgedDup.Sig = &badSig

	weights := map[pqcrypto.Hash]uint64{validVote.VoterID: 100}
	qc := &ZKQuorumCert{
		Height:      blk.Height,
		Round:       blk.Round,
		Phase:       VotePhaseCommit,
		BlockDigest: blk.HeaderDigest(),
		Votes:       []*ZKVote{validVote, &forgedDup},
	}
	if err := VerifyZKQuorumCertStrict(qc, weights, false); err == nil {
		t.Fatal("HIGH (R6-P1-2): VerifyZKQuorumCertStrict must reject duplicate VoterID")
	}
	blkDup := *blk
	blkDup.QuorumCert = []*ZKVote{validVote, &forgedDup}
	if err := VerifySnapshotTipWeightedQCStrict(&blkDup, weights, false); err == nil {
		t.Fatal("HIGH (R6-P1-2): VerifySnapshotTipWeightedQCStrict must reject duplicate VoterID")
	}
}

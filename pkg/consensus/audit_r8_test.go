package consensus

import (
	"testing"

	"pqpay/pkg/ledger"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
)

// TestTallyPollExcludesSamePollEquivocatorAndPrunesSeenVotes verifies R8-P1-4 and R8-P1-5.
func TestTallyPollExcludesSamePollEquivocatorAndPrunesSeenVotes(t *testing.T) {
	v1, _ := pqcrypto.GenerateIdentity()
	v2, _ := pqcrypto.GenerateIdentity()
	v3, _ := pqcrypto.GenerateIdentity()

	l := ledger.New(monetary.DevnetPolicy(), nil)
	vals := make([]*Validator, 0, 3)
	for _, id := range []*pqcrypto.Identity{v1, v2, v3} {
		vals = append(vals, &Validator{
			ID:          ValidatorID(id),
			ConsensusPK: id.ConsensusKey.PublicKey().Bytes(),
			Stake:       100,
		})
	}
	vs := NewValidatorSet(vals)
	params := DefaultDevnetParams(3)
	params.QuorumAlpha = 2
	params.DecisionBeta = 1
	eng := NewEngine(v1, l, vs, params)

	rewardAddr := v1.PublicAddress()
	bA, err := l.BuildCandidateBlock(v1, rewardAddr, nil)
	if err != nil {
		t.Fatalf("BuildCandidateBlock A: %v", err)
	}
	if err := eng.OnProposal(bA); err != nil {
		t.Fatalf("OnProposal A: %v", err)
	}
	hashA := bA.Hash()
	hashB := pqcrypto.HashDomain("r8.snowman.conflict")

	signVote := func(id *pqcrypto.Identity, height, round uint64, blockHash pqcrypto.Hash) *Vote {
		v := &Vote{Height: height, Round: round, BlockHash: blockHash, VoterID: ValidatorID(id)}
		d := v.Digest()
		sig, err := pqcrypto.SignMessage(id.ConsensusKey, pqcrypto.CtxBlockVote, d[:])
		if err != nil {
			t.Fatalf("SignMessage: %v", err)
		}
		v.Sig = sig
		return v
	}

	// v1 equivocates in the same poll (votes for hashA first, then hashB).
	// v2 votes for hashA (only 1 honest vote -> must NOT reach QuorumAlpha=2!).
	vt1A := signVote(v1, 1, 0, hashA)
	vt1B := signVote(v1, 1, 0, hashB)
	vt2A := signVote(v2, 1, 0, hashA)

	fin, eqs, err := eng.TallyPoll(1, 0, []*Vote{vt1A, vt2A, vt1B})
	if err != nil {
		t.Fatalf("TallyPoll 1: %v", err)
	}
	if len(eqs) != 1 {
		t.Fatalf("expected 1 equivocation proof, got %d", len(eqs))
	}
	if fin != nil {
		t.Fatal("LOW (R8-P1-5): same-poll equivocator's first vote must be excluded so hashA does not reach QuorumAlpha=2")
	}

	// Now v2 and v3 honestly finalize block A -> seenVotes for height 1 MUST be pruned.
	vt3A := signVote(v3, 1, 1, hashA)
	vt2A2 := signVote(v2, 1, 1, hashA)
	fin2, _, err := eng.TallyPoll(1, 1, []*Vote{vt2A2, vt3A})
	if err != nil {
		t.Fatalf("TallyPoll 2: %v", err)
	}
	if fin2 == nil {
		t.Fatal("expected block #1 to finalize with v2+v3")
	}
	eng.mu.Lock()
	remaining := len(eng.seenVotes)
	eng.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("LOW (R8-P1-4): expected seenVotes pruned after finalization, got %d entries", remaining)
	}
}

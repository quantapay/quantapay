package consensus

import (
	"testing"

	"pqpay/pkg/ledger"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
)

func TestSnowmanFinalityAndEquivocationSlashing(t *testing.T) {
	const numVals = 5
	ids := make([]*pqcrypto.Identity, numVals)
	vals := make([]*Validator, numVals)
	for i := 0; i < numVals; i++ {
		id, err := pqcrypto.GenerateIdentity()
		if err != nil {
			t.Fatalf("GenerateIdentity %d: %v", i, err)
		}
		ids[i] = id
		vals[i] = &Validator{
			ID:          ValidatorID(id),
			ConsensusPK: id.ConsensusKey.PublicKey().Bytes(),
			Stake:       1_000,
		}
	}

	params := DefaultDevnetParams(numVals)
	vsList := make([]*ValidatorSet, numVals)
	ledgers := make([]*ledger.Ledger, numVals)
	engines := make([]*Engine, numVals)
	for i := 0; i < numVals; i++ {
		vsList[i] = NewValidatorSet(vals)
		ledgers[i] = ledger.New(monetary.DevnetPolicy(), nil)
		engines[i] = NewEngine(ids[i], ledgers[i], vsList[i], params)
	}

	// Build and broadcast valid block 1 from leader 0.
	b1, err := ledgers[0].BuildCandidateBlock(ids[0], ids[0].PublicAddress(), nil)
	if err != nil {
		t.Fatalf("BuildCandidateBlock: %v", err)
	}
	for i := 0; i < numVals; i++ {
		if err := engines[i].OnProposal(b1); err != nil {
			t.Fatalf("engine %d OnProposal: %v", i, err)
		}
	}

	// Simulate Byzantine equivocation by validator 4 on round 0: signs a conflicting fake block hash.
	badVote := &Vote{
		Height:    1,
		Round:     0,
		BlockHash: pqcrypto.HashDomain("evil.fork.block"),
		VoterID:   ValidatorID(ids[4]),
	}
	badDigest := badVote.Digest()
	badVote.Sig, err = pqcrypto.SignMessage(ids[4].ConsensusKey, pqcrypto.CtxBlockVote, badDigest[:])
	if err != nil {
		t.Fatalf("sign badVote: %v", err)
	}

	// Run beta Snowman rounds.
	var finalizedCount int
	var slashedCount int
	for round := uint64(0); round < uint64(params.DecisionBeta); round++ {
		votes := make([]*Vote, 0, numVals+1)
		for i := 0; i < numVals; i++ {
			v, err := engines[i].CastVote(1, round)
			if err != nil {
				t.Fatalf("validator %d CastVote round %d: %v", i, round, err)
			}
			votes = append(votes, v)
		}
		if round == 0 {
			votes = append(votes, badVote) // Inject double-sign on round 0
		}

		for i := 0; i < numVals; i++ {
			decided, eqs, err := engines[i].TallyPoll(1, round, votes)
			if err != nil {
				t.Fatalf("engine %d TallyPoll round %d: %v", i, round, err)
			}
			slashedCount += len(eqs)
			if decided != nil {
				finalizedCount++
			}
		}
	}

	if finalizedCount != numVals {
		t.Fatalf("expected all %d validators to finalize block 1, got %d", numVals, finalizedCount)
	}
	if slashedCount != numVals {
		t.Fatalf("expected all %d validators to detect and slash equivocator, got %d", numVals, slashedCount)
	}

	// Verify validator 4's stake was slashed 50% (from 1000 -> 500) and marked slashed everywhere.
	for i := 0; i < numVals; i++ {
		v4, ok := vsList[i].Get(ValidatorID(ids[4]))
		if !ok || !v4.Slashed || v4.Stake != 500 {
			t.Fatalf("node %d did not slash validator 4 properly: %+v", i, v4)
		}
		if ledgers[i].Height() != 1 || ledgers[i].TipHash() != b1.Hash() {
			t.Fatalf("node %d ledger not finalized to block 1", i)
		}
	}
}

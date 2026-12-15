package stark

import (
	"math"
	"testing"
)

func TestZKQuadraticVoteSTARKAndSoundness(t *testing.T) {
	tree := NewPoseidonTree()
	for i := 0; i < 7; i++ {
		tree.Append(DigestFromBytes("voter.decoy", []byte{byte(i)}))
	}
	sk := DigestFromBytes("voter.alice.sk")
	ownerPK := PoseidonOwnerPK(sk)
	blinding := [2]Elem{NewElem(777), NewElem(888)}
	noteValue := uint64(10_000) // sqrt(10_000) = 100 quadratic voting weight!
	cm := PoseidonNoteCommitment(NewElem(noteValue), Zero, blinding, ownerPK)
	leafIdx, _ := tree.Append(cm)
	path, err := tree.Path(leafIdx)
	if err != nil {
		t.Fatalf("tree.Path: %v", err)
	}

	w := VoteWitness{
		SpendKey:   sk,
		Value:      noteValue,
		Blinding:   blinding,
		MerklePath: path,
	}

	// Valid quadratic vote: claimed weight = 100 (100^2 == 10_000).
	vp, err := ProveQuadraticVote(w, 1, VoteYes, 100)
	if err != nil {
		t.Fatalf("ProveQuadraticVote valid: %v", err)
	}
	if err := VerifyQuadraticVote(vp); err != nil {
		t.Fatalf("VerifyQuadraticVote valid failed: %v", err)
	}

	// Verify VoteNullifier is cryptographically disjoint from SpendNullifier!
	spendNF := PoseidonNullifier(sk, cm, leafIdx)
	if vp.Public.VoteNullifier == spendNF {
		t.Fatalf("vote nullifier collided with spend nullifier!")
	}

	// Verify VoteNullifier changes across proposals (unlinkable voting history!).
	vp2, err := ProveQuadraticVote(w, 2, VoteNo, 50) // Voter can even hide exact balance by choosing lower tier weight 50!
	if err != nil {
		t.Fatalf("ProveQuadraticVote proposal 2: %v", err)
	}
	if err := VerifyQuadraticVote(vp2); err != nil {
		t.Fatalf("VerifyQuadraticVote proposal 2 failed: %v", err)
	}
	if vp.Public.VoteNullifier == vp2.Public.VoteNullifier {
		t.Fatalf("vote nullifiers should be unlinkable across different proposals")
	}

	// Adversarial 1: Claiming weight 101 (101^2 = 10_201 > 10_000) must be rejected!
	if _, err := ProveQuadraticVote(w, 1, VoteYes, 101); err == nil {
		t.Fatalf("expected quadratic weight inflation (101 > sqrt(10000)) to be rejected")
	}

	// Adversarial 2: Flipping VoteYes -> VoteNo on a valid proof must fail Fiat-Shamir binding!
	tampered := *vp
	tampered.Public.Choice = VoteNo
	if err := VerifyQuadraticVote(&tampered); err == nil {
		t.Fatalf("expected vote STARK verifier to reject tampered ballot choice")
	}

	// Adversarial 3: Replaying Proposal 1's proof onto Proposal 2 must fail!
	replayed := *vp
	replayed.Public.ProposalID = 2
	if err := VerifyQuadraticVote(&replayed); err == nil {
		t.Fatalf("expected vote STARK verifier to reject cross-proposal replay")
	}
}

func TestVoteAIR_ProposalIDModPAliasingAndWeightOverflow(t *testing.T) {
	basePub := VotePublicInputs{
		ProposalID:    ModP,
		SnapshotRoot:  DigestFromBytes("vote.snap"),
		VoteNullifier: DigestFromBytes("vote.nf"),
		VoteWeight:    1,
		Choice:        VoteYes,
	}
	for _, badID := range []uint64{0, ModP, ModP + 1, math.MaxUint64} {
		p := basePub
		p.ProposalID = badID
		if _, err := NewVoteAIR(p); err == nil {
			t.Fatalf("expected NewVoteAIR to reject out-of-field ProposalID %d", badID)
		}
	}
	if got := MaxQuadraticWeightFor(math.MaxUint64); got != MaxQuadraticVoteWeight {
		t.Fatalf("MaxQuadraticWeightFor(MaxUint64) = %d, want %d", got, MaxQuadraticVoteWeight)
	}
}

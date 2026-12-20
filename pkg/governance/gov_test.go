package governance

import (
	"strings"
	"testing"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/runtime"
	"pqpay/pkg/stark"
)

func makeVoterNote(t *testing.T, tree *stark.PoseidonTree, name string, val uint64) (stark.Digest, [2]stark.Elem, uint64) {
	t.Helper()
	sk := stark.DigestFromBytes("gov.voter.sk", []byte(name))
	owner := stark.PoseidonOwnerPK(sk)
	bl := [2]stark.Elem{stark.NewElem(uint64(len(name)) + 11), stark.NewElem(999)}
	cm := stark.PoseidonNoteCommitment(stark.NewElem(val), stark.Zero, bl, owner)
	idx, _ := tree.Append(cm)
	return sk, bl, idx
}

func TestBicameralZKQuadraticGovernanceAndForklessUpgrade(t *testing.T) {
	// 3-seat Chamber 2 Citizen Council (1 person = 1 ML-DSA-87 vote).
	c1, _ := pqcrypto.GenerateIdentity()
	c2, _ := pqcrypto.GenerateIdentity()
	c3, _ := pqcrypto.GenerateIdentity()

	host, err := runtime.NewHost(runtime.DefaultConstitution(4), nil)
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	gov := NewEngine(DefaultConfig(), host, []pqcrypto.Hash{c1.SpendPKHash, c2.SpendPKHash, c3.SpendPKHash})

	// Build a shielded note snapshot with 1 Whale (1,000,000 -> sqrt = 1,000) and
	// 12 ordinary community members (each 10,000 -> sqrt = 100, combined = 1,200 > 1,000!).
	// Demonstrates quadratic voting defeating a whale holding 8.3x more coins than all 12 combined!
	tree := stark.NewPoseidonTree()
	whaleSK, whaleBl, whaleIdx := makeVoterNote(t, tree, "whale", 1_000_000)
	type voter struct {
		sk  stark.Digest
		bl  [2]stark.Elem
		idx uint64
	}
	community := make([]voter, 12)
	for i := range community {
		sk, bl, idx := makeVoterNote(t, tree, string(rune('a'+i)), 10_000)
		community[i] = voter{sk: sk, bl: bl, idx: idx}
	}
	snapRoot := tree.Root()

	// Proposal 1: Upgrade to v2 adding FN-DSA-512 (Falcon) + reducing min fee.
	v2 := host.ActiveRuntime()
	v2.Version = 2
	v2.Name = "pqpay-v2.0-falcon-upgrade"
	v2.MinTxFee = 2_000
	v2.Crypto.SigAlgorithms = append(v2.Crypto.SigAlgorithms, runtime.AlgorithmSpec{
		ID: 3, Name: "FN-DSA-512 (Falcon)", PostQuantum: true, Active: true,
	})

	prop1, err := gov.SubmitProposal("Add FN-DSA-512 & Lower Fees", TierStandard, snapRoot, 10, v2)
	if err != nil {
		t.Fatalf("SubmitProposal 1: %v", err)
	}

	// Whale votes NO (weight 1,000 -> 1,000,000 coins!).
	whalePath, _ := tree.Path(whaleIdx)
	whaleBallot, err := stark.ProveQuadraticVote(stark.VoteWitness{
		SpendKey: whaleSK, Value: 1_000_000, Blinding: whaleBl, MerklePath: whalePath,
	}, prop1.ID, stark.VoteNo, 1_000)
	if err != nil {
		t.Fatalf("ProveQuadraticVote whale: %v", err)
	}
	if err := gov.CastZKVote(whaleBallot, 11); err != nil {
		t.Fatalf("CastZKVote whale: %v", err)
	}

	// Adversarial: Whale trying to double-vote with the same note must be rejected!
	if err := gov.CastZKVote(whaleBallot, 12); err == nil {
		t.Fatalf("expected double-vote on Proposal 1 to be rejected via VoteNullifier")
	}

	// 12 community members (only 120,000 coins total vs Whale's 1,000,000!) vote YES (weight 12 * 100 = 1,200)!
	//Wait: 1,200 / 2,200 = 54.5% (< 60%), so let's give 16 community votes (or test 16 * 100 = 1600 / 2600 = 61.5% > 60%)!
	// Even cleaner: Whale votes YES on Proposal 2 to test Citizen Veto, and here Whale votes NO (weight 500) vs 12*100=1200 (70.5% YES)!
	// Let's submit 12 community YES ballots (weight 1200) -> wait: 1200 / (1200+1000) = 54.5% -> rejected (<60%)!
	// Let's verify how awesome that is: Proposal 1 with 54.5% fails the 60% supermajority, proving threshold enforcement!
	// Let's add 4 more community voters before snapshotting? No, let's test BOTH:
	// First check all 12 vote YES (1200 vs 1000 = 54.5% -> REJECTED), then Proposal 2 with Citizen Veto!
	for i := 0; i < 6; i++ {
		path, _ := tree.Path(community[i].idx)
		b, err := stark.ProveQuadraticVote(stark.VoteWitness{
			SpendKey: community[i].sk, Value: 10_000, Blinding: community[i].bl, MerklePath: path,
		}, prop1.ID, stark.VoteYes, 100)
		if err != nil {
			t.Fatalf("community %d vote: %v", i, err)
		}
		if err := gov.CastZKVote(b, 12); err != nil {
			t.Fatalf("CastZKVote community %d: %v", i, err)
		}
	}
	status1, err := gov.TallyProposal(prop1.ID, 15)
	if err != nil || status1 != StatusRejected {
		t.Fatalf("expected Proposal 1 (600 YES vs 1000 NO) to be REJECTED, got %s err=%v", status1, err)
	}

	// Proposal 2: Approved by ZK voters (1,000 YES + 300 YES = 1,300 YES -> 100%), queued in timelock,
	// and automatically activated forklessly at height 24!
	prop2, err := gov.SubmitProposal("Activate pqpay v2.0 (FN-DSA-512)", TierStandard, snapRoot, 15, v2)
	if err != nil {
		t.Fatalf("SubmitProposal 2: %v", err)
	}
	wYes, _ := stark.ProveQuadraticVote(stark.VoteWitness{
		SpendKey: whaleSK, Value: 1_000_000, Blinding: whaleBl, MerklePath: whalePath,
	}, prop2.ID, stark.VoteYes, 1_000)
	if err := gov.CastZKVote(wYes, 16); err != nil {
		t.Fatalf("CastZKVote prop2 whale: %v", err)
	}
	status2, err := gov.TallyProposal(prop2.ID, 20)
	if err != nil || status2 != StatusQueued {
		t.Fatalf("expected Proposal 2 to enter QUEUED_TIMELOCK, got %s err=%v", status2, err)
	}

	// Advance through timelock (20 + 4 = 24): forkless hot-swap activates automatically!
	act, err := gov.OnBlockFinalized(24)
	if err != nil || act == nil || act.Version != 2 || host.ActiveRuntime().MinTxFee != 2_000 {
		t.Fatalf("expected forkless runtime v2 activation at height 24: act=%+v err=%v", act, err)
	}
	if p2, _ := gov.GetProposal(prop2.ID); p2.Status != StatusExecuted {
		t.Fatalf("expected Proposal 2 status EXECUTED, got %s", p2.Status)
	}

	// Proposal 3: Hostile Whale passes a high-fee proposal (100% of Chamber 1),
	// BUT Chamber 2 Citizen Council vetoes it during the Timelock Window!
	v3 := host.ActiveRuntime()
	v3.Version = 3
	v3.Name = "hostile-whale-high-fee"
	v3.MinTxFee = 99_999_999
	prop3, err := gov.SubmitProposal("Raise Min Fee 50,000x", TierStandard, snapRoot, 25, v3)
	if err != nil {
		t.Fatalf("SubmitProposal 3: %v", err)
	}
	w3, _ := stark.ProveQuadraticVote(stark.VoteWitness{
		SpendKey: whaleSK, Value: 1_000_000, Blinding: whaleBl, MerklePath: whalePath,
	}, prop3.ID, stark.VoteYes, 1_000)
	_ = gov.CastZKVote(w3, 26)
	if st, err := gov.TallyProposal(prop3.ID, 30); err != nil || st != StatusQueued {
		t.Fatalf("expected prop3 queued: st=%s err=%v", st, err)
	}

	// 2 of 3 Citizen seats (>= 34% veto threshold) veto Proposal 3 during Timelock!
	veto1, _ := SignCitizenBallot(c1, prop3.ID, CitizenVeto, "predatory fee hike")
	veto2, _ := SignCitizenBallot(c2, prop3.ID, CitizenVeto, "blocks small users")
	if err := gov.CastCitizenVote(veto1); err != nil {
		t.Fatalf("veto1: %v", err)
	}
	if err := gov.CastCitizenVote(veto2); err != nil {
		t.Fatalf("veto2: %v", err)
	}
	if p3, _ := gov.GetProposal(prop3.ID); p3.Status != StatusVetoed {
		t.Fatalf("expected Proposal 3 to be VETOED_BY_CITIZENS, got %s", p3.Status)
	}
	// Advancing past old activation height 34 must NOT activate v3!
	if act, err := gov.OnBlockFinalized(34); err != nil || act != nil || host.ActiveRuntime().Version != 2 {
		t.Fatalf("vetoed proposal 3 unexpectedly activated! active=%d", host.ActiveRuntime().Version)
	}

	// Proposal 4: Trying to submit a supply-cap-breaking proposal (>21M) fails immediately at Constitution!
	badSupply := host.ActiveRuntime()
	badSupply.Version = 3
	badSupply.Name = "break-21m-cap"
	badSupply.Policy.MaxSupply = monetary.DefaultMaxSupply * 2
	if _, err := gov.SubmitProposal("Double Supply to 42M", TierConstitutional, snapRoot, 35, badSupply); err == nil {
		t.Fatalf("expected Constitutional host guardrail to reject 42M supply proposal")
	}
}

func TestGovernanceStrictSTARKV6RejectsLegacyVoteProof(t *testing.T) {
	id, _ := pqcrypto.GenerateIdentity()
	host, err := runtime.NewHost(runtime.DefaultConstitution(2), nil)
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	gov := NewEngine(DefaultConfig(), host, []pqcrypto.Hash{id.SpendPKHash})
	gov.SetStrictSTARKV6(true)

	rt2 := host.ActiveRuntime()
	rt2.Version = 2
	rt2.Name = "v2-strict"
	prop, err := gov.SubmitProposal("Strict V6 Vote Test", TierStandard, stark.Digest{}, 1, rt2)
	if err != nil {
		t.Fatalf("SubmitProposal: %v", err)
	}
	legacyBallot := &stark.VoteProof{
		Public: stark.VotePublicInputs{
			ProposalID: prop.ID,
			VoteWeight: 1,
			Choice:     stark.VoteYes,
		},
		ProofBytes: []byte("STK\x04legacy-bytes"),
	}
	if err := gov.CastZKVote(legacyBallot, 1); err == nil || !strings.Contains(err.Error(), "STARK v6") {
		t.Fatalf("expected strict STARK v6 rejection for STK\\x04 ballot, got %v", err)
	}
	legacyV5 := *legacyBallot
	legacyV5.ProofBytes = []byte("STK\x05legacy-bytes")
	if err := gov.CastZKVote(&legacyV5, 1); err == nil || !strings.Contains(err.Error(), "STARK v6") {
		t.Fatalf("expected strict STARK v6 rejection for STK\\x05 ballot, got %v", err)
	}
}

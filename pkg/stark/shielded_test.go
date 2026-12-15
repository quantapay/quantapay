package stark

import (
	"encoding/json"
	"testing"
	"time"
)

func TestShieldedTxSTARKAndAdversarialSoundness(t *testing.T) {
	// Populate a ZK Poseidon Merkle tree with decoy notes so leaf index is non-trivial!
	tree := NewPoseidonTree()
	for i := 0; i < 11; i++ {
		tree.Append(DigestFromBytes("decoy.note", []byte{byte(i)}))
	}

	aliceSpendKey := DigestFromBytes("alice.spend.key")
	sharedSec := DomainPKDigest
	stealthOwner := PoseidonOwnerPK(aliceSpendKey)
	blindingIn := [2]Elem{NewElem(0x1122334455667788), NewElem(0x8877665544332211)}
	inVal := uint64(5_000_000_000) // 50 PQP

	cmIn := PoseidonNoteCommitment(NewElem(inVal), Zero, blindingIn, stealthOwner)
	leafIdx, _ := tree.Append(cmIn)
	// Append extra decoys after Alice's note so leaf is buried in the anonymity set.
	for i := 0; i < 9; i++ {
		tree.Append(DigestFromBytes("decoy.after", []byte{byte(i)}))
	}
	path, err := tree.Path(leafIdx)
	if err != nil {
		t.Fatalf("tree.Path: %v", err)
	}

	bobOwner := DigestFromBytes("bob.stealth.owner")
	aliceChangeOwner := DigestFromBytes("alice.change.owner")
	payVal := uint64(1_250_000_000)    // 12.5 PQP
	fee := uint64(10_000)              // 0.0001 PQP
	changeVal := inVal - payVal - fee  // 37.4999 PQP

	spends := []ShieldedSpendWitness{
		{
			SpendKey:     aliceSpendKey,
			SharedSecret: sharedSec,
			Value:        inVal,
			Blinding:     blindingIn,
			MerklePath:   path,
		},
	}
	outputs := []ShieldedOutputWitness{
		{Value: payVal, Blinding: [2]Elem{NewElem(101), NewElem(202)}, StealthOwner: bobOwner},
		{Value: changeVal, Blinding: [2]Elem{NewElem(303), NewElem(404)}, StealthOwner: aliceChangeOwner},
	}
	txDigest := DigestFromBytes("tx.sighash.v2", []byte("binding")).Bytes()

	t0 := time.Now()
	proof, err := ProveShielded(spends, outputs, fee, txDigest)
	if err != nil {
		t.Fatalf("ProveShielded failed: %v", err)
	}
	proveDur := time.Since(t0)

	t1 := time.Now()
	if err := VerifyShielded(proof); err != nil {
		t.Fatalf("VerifyShielded failed on valid proof: %v", err)
	}
	verifyDur := time.Since(t1)

	raw, _ := json.Marshal(proof)
	t.Logf("1-in/2-out Full ZK-STARK (depth=%d, height=%d): prove=%v, verify=%v, jsonSize=%.1f KB",
		ZKTreeDepth, proof.STARK.TraceHeight, proveDur, verifyDur, float64(len(raw))/1024.0)

	// Adversarial 1: Tampering with BindingDigest (tx sighash -> Signature-of-Knowledge forgery) must fail!
	tamperedBind := *proof
	tamperedBind.Public.BindingDigest[0] ^= 0x01
	if err := VerifyShielded(&tamperedBind); err == nil {
		t.Fatalf("expected STARK verifier to reject tampered tx BindingDigest")
	}

	// Adversarial 2: Tampering with public Fee must fail!
	tamperedFee := *proof
	tamperedFee.Public.TotalFee = fee + 1
	if err := VerifyShielded(&tamperedFee); err == nil {
		t.Fatalf("expected STARK verifier to reject tampered public fee")
	}

	// Adversarial 3: Tampering with public Output Commitment (trying to redirect coins) must fail!
	tamperedOut := *proof
	tamperedOut.Public.OutCommitments = append([]Digest(nil), proof.Public.OutCommitments...)
	tamperedOut.Public.OutCommitments[0][0] = tamperedOut.Public.OutCommitments[0][0].Add(One)
	if err := VerifyShielded(&tamperedOut); err == nil {
		t.Fatalf("expected STARK verifier to reject tampered output commitment")
	}

	// Adversarial 4: Tampering with public Nullifier (trying to bypass double-spend check) must fail!
	tamperedNF := *proof
	tamperedNF.Public.Nullifiers = append([]Digest(nil), proof.Public.Nullifiers...)
	tamperedNF.Public.Nullifiers[0][0] = tamperedNF.Public.Nullifiers[0][0].Add(One)
	if err := VerifyShielded(&tamperedNF); err == nil {
		t.Fatalf("expected STARK verifier to reject tampered nullifier")
	}

	// Adversarial 5: Hidden inflation (+1 unit out > in) rejected by prover/AIR!
	badOutputs := []ShieldedOutputWitness{
		{Value: payVal + 1, Blinding: [2]Elem{NewElem(101), NewElem(202)}, StealthOwner: bobOwner},
		{Value: changeVal, Blinding: [2]Elem{NewElem(303), NewElem(404)}, StealthOwner: aliceChangeOwner},
	}
	if _, err := ProveShielded(spends, badOutputs, fee, txDigest); err == nil {
		t.Fatalf("expected inflation witness (+1 hidden coin) to be rejected")
	}

	// Adversarial 6: Multi-transaction Block Batch Aggregation (4 spends + 8 outputs in ONE STARK proof!).
	batchSpends := make([]ShieldedSpendWitness, 4)
	batchOutputs := make([]ShieldedOutputWitness, 8)
	for i := 0; i < 4; i++ {
		sk := DigestFromBytes("batch.sk", []byte{byte(i)})
		ss := DomainPKDigest
		so := PoseidonOwnerPK(sk)
		bl := [2]Elem{NewElem(uint64(1000 + i)), NewElem(uint64(2000 + i))}
		cm := PoseidonNoteCommitment(NewElem(1_000_000), Zero, bl, so)
		lIdx, _ := tree.Append(cm)
		p, _ := tree.Path(lIdx)
		batchSpends[i] = ShieldedSpendWitness{SpendKey: sk, SharedSecret: ss, Value: 1_000_000, Blinding: bl, MerklePath: p}
		batchOutputs[2*i] = ShieldedOutputWitness{Value: 600_000, Blinding: [2]Elem{NewElem(uint64(3000 + i)), NewElem(1)}, StealthOwner: bobOwner}
		batchOutputs[2*i+1] = ShieldedOutputWitness{Value: 399_000, Blinding: [2]Elem{NewElem(uint64(4000 + i)), NewElem(2)}, StealthOwner: aliceChangeOwner}
	}
	t2 := time.Now()
	batchProof, err := ProveShielded(batchSpends, batchOutputs, 4_000, txDigest)
	if err != nil {
		t.Fatalf("ProveShielded batch failed: %v", err)
	}
	bProve := time.Since(t2)
	t3 := time.Now()
	if err := VerifyShielded(batchProof); err != nil {
		t.Fatalf("VerifyShielded batch failed: %v", err)
	}
	bVerify := time.Since(t3)
	bRaw, _ := json.Marshal(batchProof)
	t.Logf("4-tx Aggregated Block ZK-STARK (height=%d): prove=%v, verify=%v, total=%.1f KB (%.1f KB/tx)",
		batchProof.STARK.TraceHeight, bProve, bVerify, float64(len(bRaw))/1024.0, float64(len(bRaw))/1024.0/4.0)
}

func TestShieldedModPWraparound256OutputsRejected(t *testing.T) {
	// Attempt GHSA-8w74-9p2w-735x: 256 outputs each near 2^56 summing past ModP (2^64 - 2^32 + 1)
	// so sum(outputs) + fee wraps modulo ModP to equal a small input value.
	const outVal uint64 = (uint64(1) << 56) - (uint64(1) << 24)
	tree := NewPoseidonTree()
	sk := DigestFromBytes("wrap.attacker.sk")
	owner := PoseidonOwnerPK(sk)
	blind := [2]Elem{NewElem(11), NewElem(22)}
	cm := PoseidonNoteCommitment(NewElem(1000), Zero, blind, owner)
	idx, _ := tree.Append(cm)
	path, err := tree.Path(idx)
	if err != nil {
		t.Fatalf("tree.Path: %v", err)
	}

	spends := []ShieldedSpendWitness{{
		SpendKey: sk, SharedSecret: DomainPKDigest, Value: 1000, Blinding: blind, MerklePath: path,
	}}
	outs256 := make([]ShieldedOutputWitness, 256)
	outCms256 := make([]Digest, 256)
	for i := range outs256 {
		bl := [2]Elem{NewElem(uint64(i + 1)), NewElem(9)}
		outs256[i] = ShieldedOutputWitness{Value: outVal, Blinding: bl, StealthOwner: owner}
		outCms256[i] = PoseidonNoteCommitment(NewElem(outVal), Zero, bl, owner)
	}

	if _, err := ProveShielded(spends, outs256, 0, [32]byte{1}); err == nil {
		t.Fatal("SECURITY FAILURE: ProveShielded allowed 256 outputs (ModP wraparound risk)")
	}
	pub256 := ShieldedPublicInputs{
		AnchorRoots:    []Digest{path.Root},
		Nullifiers:     []Digest{PoseidonNullifier(sk, cm, idx)},
		OutCommitments: outCms256,
		TotalFee:       0,
		BindingDigest:  [32]byte{1},
	}
	if _, err := NewShieldedAIR(pub256); err == nil {
		t.Fatal("SECURITY FAILURE: NewShieldedAIR allowed 256 outputs")
	}
	if err := VerifyShielded(&ShieldedProof{Public: pub256, STARK: &Proof{}}); err == nil {
		t.Fatal("SECURITY FAILURE: VerifyShielded allowed 256 outputs")
	}

	// Boundary checks: MaxShieldedSpends+1, MaxShieldedOutputs+1, and TotalFee = 1<<56 MUST reject.
	overSpends := make([]Digest, MaxShieldedSpends+1)
	if _, err := NewShieldedAIR(ShieldedPublicInputs{
		AnchorRoots:    overSpends,
		Nullifiers:     make([]Digest, MaxShieldedSpends+1),
		OutCommitments: []Digest{cm},
		TotalFee:       0,
	}); err == nil {
		t.Fatalf("expected NewShieldedAIR to reject %d spends (> %d)", MaxShieldedSpends+1, MaxShieldedSpends)
	}
	if _, err := NewShieldedAIR(ShieldedPublicInputs{
		AnchorRoots:    []Digest{path.Root},
		Nullifiers:     []Digest{PoseidonNullifier(sk, cm, idx)},
		OutCommitments: make([]Digest, MaxShieldedOutputs+1),
		TotalFee:       0,
	}); err == nil {
		t.Fatalf("expected NewShieldedAIR to reject %d outputs (> %d)", MaxShieldedOutputs+1, MaxShieldedOutputs)
	}
	if _, err := NewShieldedAIR(ShieldedPublicInputs{
		AnchorRoots:    []Digest{path.Root},
		Nullifiers:     []Digest{PoseidonNullifier(sk, cm, idx)},
		OutCommitments: []Digest{cm},
		TotalFee:       MaxShieldedValue + 1,
	}); err == nil {
		t.Fatal("expected NewShieldedAIR to reject TotalFee >= 2^56")
	}
}

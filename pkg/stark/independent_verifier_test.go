package stark

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"testing"
)

func runIndependentPythonVerifier(t *testing.T, mode string, payload any) (string, error) {
	t.Helper()
	pyBin, err := exec.LookPath("python3")
	if err != nil {
		pyBin, err = exec.LookPath("python")
	}
	if err != nil {
		t.Skip("python3/python not installed; skipping independent Python STARK verifier check")
	}
	script := filepath.Join("..", "..", "audit", "verifier_py", "verify_stark.py")
	cmd := exec.Command(pyBin, script, "--mode", mode)
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatalf("marshal payload: %v", err)
		}
		cmd.Stdin = bytes.NewReader(raw)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestIndependentPythonSecondImplementationVerifier(t *testing.T) {
	// 1. Independent 21M Hard-Cap Supply & Founder Ceiling Audit.
	supOut, err := runIndependentPythonVerifier(t, "supply", nil)
	if err != nil {
		t.Fatalf("independent supply audit failed: %v\n%s", err, supOut)
	}
	t.Logf("Independent Supply Audit: %s", supOut)

	// 2. Generate a real 128-bit PQ STARK v4 ShieldedAIR proof (2 inputs -> 2 outputs + fee) in Go,
	//    then verify it with the zero-dependency Python second implementation!
	tree := NewPoseidonTree()
	spendKey1 := DigestFromBytes("indep.sk.1")
	spendKey2 := DigestFromBytes("indep.sk.2")
	owner1 := PoseidonOwnerPK(spendKey1)
	owner2 := PoseidonOwnerPK(spendKey2)
	blind1 := [2]Elem{111, 222}
	blind2 := [2]Elem{333, 444}
	cm1 := PoseidonNoteCommitment(NewElem(600_000), Zero, blind1, owner1)
	cm2 := PoseidonNoteCommitment(NewElem(400_000), Zero, blind2, owner2)
	idx1, _ := tree.Append(cm1)
	idx2, _ := tree.Append(cm2)
	path1, err := tree.Path(idx1)
	if err != nil {
		t.Fatalf("Path idx1: %v", err)
	}
	path2, err := tree.Path(idx2)
	if err != nil {
		t.Fatalf("Path idx2: %v", err)
	}

	var sigHash [32]byte
	for i := range sigHash {
		sigHash[i] = byte(i + 7)
	}
	spends := []ShieldedSpendWitness{
		{SpendKey: spendKey1, SharedSecret: DomainPKDigest, Value: 600_000, Blinding: blind1, MerklePath: path1},
		{SpendKey: spendKey2, SharedSecret: DomainPKDigest, Value: 400_000, Blinding: blind2, MerklePath: path2},
	}
	outputs := []ShieldedOutputWitness{
		{Value: 750_000, Blinding: [2]Elem{555, 666}, StealthOwner: DigestFromBytes("indep.recv")},
		{Value: 240_000, Blinding: [2]Elem{777, 888}, StealthOwner: owner1},
	}
	sp, err := ProveShielded(spends, outputs, 10_000, sigHash)
	if err != nil {
		t.Fatalf("ProveShielded: %v", err)
	}
	proofBin, err := sp.STARK.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}

	makeShieldedPayload := func(pub ShieldedPublicInputs, raw []byte) map[string]any {
		anchors := make([]string, len(pub.AnchorRoots))
		nfs := make([]string, len(pub.Nullifiers))
		cms := make([]string, len(pub.OutCommitments))
		for i, a := range pub.AnchorRoots {
			anchors[i] = a.Hex()
		}
		for i, n := range pub.Nullifiers {
			nfs[i] = n.Hex()
		}
		for i, c := range pub.OutCommitments {
			cms[i] = c.Hex()
		}
		return map[string]any{
			"public": map[string]any{
				"anchor_roots":    anchors,
				"nullifiers":      nfs,
				"out_commitments": cms,
				"total_fee":       pub.TotalFee,
				"binding_digest":  hex.EncodeToString(pub.BindingDigest[:]),
			},
			"proof_hex": hex.EncodeToString(raw),
		}
	}

	// Authentic 2-in/2-out Johnson-hardened STARK v6 ("STK\x06", F_{p^4}, rho=1/16, 68 queries) proof MUST PASS independent Python verifier!
	shOut, err := runIndependentPythonVerifier(t, "shielded", makeShieldedPayload(sp.Public, proofBin))
	if err != nil {
		t.Fatalf("independent Python verifier rejected valid ShieldedAIR STARK v6: %v\n%s", err, shOut)
	}
	t.Logf("Independent Python ShieldedAIR v6 (2-in/2-out, 138-bit PQ): %s", shOut)

	// Spoofing the v6 magic byte ("STK\x06" -> "STK\x05" or "STK\x04") MUST BE REJECTED by Python verifier too!
	for _, spoofVer := range []uint8{STARKProofVersionV5, STARKProofVersionV4} {
		spoof := append([]byte(nil), proofBin...)
		spoof[3] = spoofVer
		if out, err := runIndependentPythonVerifier(t, "shielded", makeShieldedPayload(sp.Public, spoof)); err == nil {
			t.Fatalf("SECURITY FAILURE: independent Python verifier accepted STK\\x06 proof spoofed as v%d: %s", spoofVer, out)
		}
	}

	// Adversarial 1: Single bit-flip in STARK binary proof MUST BE REJECTED!
	flipped := append([]byte(nil), proofBin...)
	flipped[len(flipped)/2] ^= 0x01
	if out, err := runIndependentPythonVerifier(t, "shielded", makeShieldedPayload(sp.Public, flipped)); err == nil {
		t.Fatalf("SECURITY FAILURE: independent verifier accepted bit-flipped STARK proof: %s", out)
	}

	// Adversarial 2: Inflating TotalFee by +1 atomic unit (value conservation attack) MUST BE REJECTED!
	inflatedPub := sp.Public
	inflatedPub.TotalFee++
	if out, err := runIndependentPythonVerifier(t, "shielded", makeShieldedPayload(inflatedPub, proofBin)); err == nil {
		t.Fatalf("SECURITY FAILURE: independent verifier accepted +1 atomic inflated fee: %s", out)
	}

	// Adversarial 3: Mutating BindingDigest (SigHash forgery) MUST BE REJECTED!
	badSigPub := sp.Public
	badSigPub.BindingDigest[0] ^= 0x80
	if out, err := runIndependentPythonVerifier(t, "shielded", makeShieldedPayload(badSigPub, proofBin)); err == nil {
		t.Fatalf("SECURITY FAILURE: independent verifier accepted tampered BindingDigest: %s", out)
	}

	// 3. Generate a real Phase 10.3 128-bit BlockAggAIR proof (4 txs) in Go & verify in Python!
	txStmts := []Digest{
		DigestFromBytes("tx.stmt.1"),
		DigestFromBytes("tx.stmt.2"),
		DigestFromBytes("tx.stmt.3"),
		DigestFromBytes("tx.stmt.4"),
	}
	txFees := []uint64{10_000, 20_000, 15_000, 5_000}
	stmtRoot, totalFees, err := ComputeBlockStmtRoot(txStmts, txFees)
	if err != nil {
		t.Fatalf("ComputeBlockStmtRoot: %v", err)
	}
	var witRoot [32]byte
	witRoot[0] = 0x42
	baPub := BlockAggPublicInputs{
		BlockHeight:   42_000,
		TxCount:       uint32(len(txStmts)),
		TotalFees:     totalFees,
		ParentRoot:    DigestFromBytes("parent.root"),
		NewRoot:       DigestFromBytes("new.root"),
		WitnessRoot:   witRoot,
		BlockStmtRoot: stmtRoot,
	}
	baProof, err := ProveBlockAgg(baPub, txStmts, txFees)
	if err != nil {
		t.Fatalf("ProveBlockAgg: %v", err)
	}

	makeBlockAggPayload := func(pub BlockAggPublicInputs, raw []byte) map[string]any {
		return map[string]any{
			"public": map[string]any{
				"block_height":    pub.BlockHeight,
				"tx_count":        pub.TxCount,
				"total_fees":      pub.TotalFees,
				"parent_root":     pub.ParentRoot.Hex(),
				"new_root":        pub.NewRoot.Hex(),
				"witness_root":    hex.EncodeToString(pub.WitnessRoot[:]),
				"block_stmt_root": pub.BlockStmtRoot.Hex(),
			},
			"proof_hex": hex.EncodeToString(raw),
		}
	}

	baOut, err := runIndependentPythonVerifier(t, "block_agg", makeBlockAggPayload(baPub, baProof))
	if err != nil {
		t.Fatalf("independent Python verifier rejected valid BlockAggAIR STARK v6: %v\n%s", err, baOut)
	}
	t.Logf("Independent Python BlockAggAIR v6 (4 txs, 138-bit PQ): %s", baOut)

	// Genuine legacy v5 ("STK\x05", 64 queries) and v4 ("STK\x04", 56 queries) proofs MUST ALSO PASS independent Python verifier!
	baAir, baTrace, err := buildBlockAggTrace(baPub, txStmts, txFees)
	if err != nil {
		t.Fatalf("buildBlockAggTrace: %v", err)
	}
	baV5Proof, err := ProveLegacyV5(baAir, baTrace)
	if err != nil {
		t.Fatalf("ProveLegacyV5 BlockAgg: %v", err)
	}
	baV5Bin, err := baV5Proof.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary legacy v5: %v", err)
	}
	if out, err := runIndependentPythonVerifier(t, "block_agg", makeBlockAggPayload(baPub, baV5Bin)); err != nil {
		t.Fatalf("independent Python verifier rejected valid legacy v5 BlockAggAIR: %v\n%s", err, out)
	}
	baV4Proof, err := ProveLegacyV4(baAir, baTrace)
	if err != nil {
		t.Fatalf("ProveLegacyV4 BlockAgg: %v", err)
	}
	baV4Bin, err := baV4Proof.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary legacy v4: %v", err)
	}
	if out, err := runIndependentPythonVerifier(t, "block_agg", makeBlockAggPayload(baPub, baV4Bin)); err != nil {
		t.Fatalf("independent Python verifier rejected valid legacy v4 BlockAggAIR: %v\n%s", err, out)
	}

	// Adversarial 4: Inflating BlockAgg TotalFees by +1 atomic unit MUST BE REJECTED!
	badBaPub := baPub
	badBaPub.TotalFees++
	if out, err := runIndependentPythonVerifier(t, "block_agg", makeBlockAggPayload(badBaPub, baProof)); err == nil {
		t.Fatalf("SECURITY FAILURE: independent verifier accepted +1 atomic inflated BlockAgg TotalFees: %s", out)
	}

	// Adversarial 5: 256-tx BlockAgg payload with TotalFees > MaxBlockAggFee (52-bit) MUST BE REJECTED!
	badBa256Pub := baPub
	badBa256Pub.TxCount = 256
	badBa256Pub.TotalFees = MaxBlockAggFee + 1
	if out, err := runIndependentPythonVerifier(t, "block_agg", makeBlockAggPayload(badBa256Pub, baProof)); err == nil {
		t.Fatalf("SECURITY FAILURE: independent verifier accepted 256-tx BlockAgg TotalFees > 52-bit bound: %s", out)
	}

	// Adversarial 6 (GHSA-8w74-9p2w-735x): 256 outputs attempting Goldilocks ModP wraparound MUST BE REJECTED!
	wrapPub := sp.Public
	wrapPub.OutCommitments = make([]Digest, 256)
	for i := range wrapPub.OutCommitments {
		wrapPub.OutCommitments[i] = sp.Public.OutCommitments[0]
	}
	if out, err := runIndependentPythonVerifier(t, "shielded", makeShieldedPayload(wrapPub, proofBin)); err == nil {
		t.Fatalf("SECURITY FAILURE: independent Python verifier accepted 256-output ModP wraparound payload: %s", out)
	}
}

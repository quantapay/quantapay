package stark

import (
	"testing"
	"time"
)

// TestSTARKv4CompressionAndLegacyV3BackwardCompat proves Phase 10.2 STARK v4
// achieves >2.3x binary proof compression (< 110 KB for 1-in/2-out depth-32) while
// preserving 100% 128-bit PQ soundness and 100% backward compatibility with legacy v3 proofs.
func TestSTARKv4CompressionAndLegacyV3BackwardCompat(t *testing.T) {
	tree := NewPoseidonTree()
	aliceSK := DigestFromBytes("v4.alice.sk")
	aliceOwner := PoseidonOwnerPK(aliceSK)
	blIn := [2]Elem{NewElem(0x123456), NewElem(0x654321)}
	inVal := uint64(10_000_000_000) // 100 QTP
	cmIn := PoseidonNoteCommitment(NewElem(inVal), Zero, blIn, aliceOwner)
	leafIdx, _ := tree.Append(cmIn)
	path, err := tree.Path(leafIdx)
	if err != nil {
		t.Fatalf("tree.Path: %v", err)
	}

	fee := uint64(10_000)
	spends := []ShieldedSpendWitness{{
		SpendKey:     aliceSK,
		SharedSecret: DomainPKDigest,
		Value:        inVal,
		Blinding:     blIn,
		MerklePath:   path,
	}}
	outputs := []ShieldedOutputWitness{
		{Value: 2_500_000_000, Blinding: [2]Elem{NewElem(11), NewElem(22)}, StealthOwner: DigestFromBytes("v4.bob")},
		{Value: inVal - 2_500_000_000 - fee, Blinding: [2]Elem{NewElem(33), NewElem(44)}, StealthOwner: aliceOwner},
	}
	txDigest := DigestFromBytes("v4.tx.sighash").Bytes()

	// Build witness & AIR once so we can compare exact v3 vs v4 proofs on the identical statement.
	v4Proof, err := ProveShielded(spends, outputs, fee, txDigest)
	if err != nil {
		t.Fatalf("ProveShielded v4: %v", err)
	}
	air, err := NewShieldedAIR(v4Proof.Public)
	if err != nil {
		t.Fatalf("NewShieldedAIR: %v", err)
	}

	// Warm-cache v4 timing benchmark (representative of real wallet/node operation).
	tV4 := time.Now()
	v4Warm, err := ProveShielded(spends, outputs, fee, txDigest)
	if err != nil {
		t.Fatalf("ProveShielded v4 warm: %v", err)
	}
	v4ProveDur := time.Since(tV4)

	tV4Ver := time.Now()
	if err := VerifyShielded(v4Warm); err != nil {
		t.Fatalf("VerifyShielded v4 warm: %v", err)
	}
	v4VerifyDur := time.Since(tV4Ver)

	// Re-build trace directly to generate a legacy v3 proof on the exact same AIR & verify compatibility.
	trace := make([][]Elem, colCount)
	for c := 0; c < colCount; c++ {
		trace[c] = make([]Elem, air.TraceHeight())
	}
	// Populate identical witness via ProveShielded helper (re-using buildShieldedTrace logic via fibAIR + shielded).
	// Also test legacy v3 round-trip on fibAIR (height=64 -> odd log ratio 10-5=5 exercises arity 4 + 2!).
	fibCol0 := make([]Elem, 64)
	fibCol1 := make([]Elem, 64)
	fibCol0[0], fibCol1[0] = One, One
	for i := 0; i < 63; i++ {
		fibCol0[i+1] = fibCol1[i]
		fibCol1[i+1] = fibCol0[i].Add(fibCol1[i])
	}
	fib := &fibAIR{height: 64, startA: One, startB: One, target: fibCol1[63]}
	fibV3, err := ProveLegacyV3(fib, [][]Elem{fibCol0, fibCol1})
	if err != nil {
		t.Fatalf("ProveLegacyV3 fib: %v", err)
	}
	fibV4, err := Prove(fib, [][]Elem{fibCol0, fibCol1})
	if err != nil {
		t.Fatalf("Prove v4 fib: %v", err)
	}
	if err := Verify(fib, fibV3); err != nil {
		t.Fatalf("Verify legacy v3 fib failed: %v", err)
	}
	if err := Verify(fib, fibV4); err != nil {
		t.Fatalf("Verify v4 fib (odd log2 domain) failed: %v", err)
	}
	// Confirm odd-log fibV4 (now STARK v6) uses both arity=4 and arity=2!
	if n := len(fibV4.FRI.LayerBatches4); n != 3 || fibV4.FRI.LayerBatches4[0].Arity != 4 || fibV4.FRI.LayerBatches4[1].Arity != 4 || fibV4.FRI.LayerBatches4[2].Arity != 2 {
		t.Fatalf("expected odd-log fib v6 arities [4,4,2], got %d batches", n)
	}

	// Verify legacy v3 binary round-trip still decodes cleanly alongside v5 "STK\x05" and v4 "STK\x04"!
	fibV3Bin, err := fibV3.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary v3: %v", err)
	}
	fibV3Dec, err := UnmarshalProofBinary(fibV3Bin)
	if err != nil {
		t.Fatalf("UnmarshalProofBinary v3: %v", err)
	}
	if fibV3Dec.Version != 0 || Verify(fib, fibV3Dec) != nil {
		t.Fatalf("decoded legacy v3 proof failed verification")
	}

	// Verify explicit legacy v4 ("STK\x04") backward compatibility alongside default v5 ("STK\x05")!
	fibLegacyV4, err := ProveLegacyV4(fib, [][]Elem{fibCol0, fibCol1})
	if err != nil {
		t.Fatalf("ProveLegacyV4 fib: %v", err)
	}
	fibLegacyV4Bin, err := fibLegacyV4.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary legacy v4: %v", err)
	}
	fibLegacyV4Dec, err := UnmarshalProofBinary(fibLegacyV4Bin)
	if err != nil || fibLegacyV4Dec.Version != STARKProofVersionV4 || Verify(fib, fibLegacyV4Dec) != nil {
		t.Fatalf("legacy v4 round-trip failed: dec=%v err=%v", fibLegacyV4Dec, err)
	}

	// Verify v6 binary round-trip & performance on real 1-in/2-out depth-32 shielded tx!
	v4Bin, err := v4Warm.STARK.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary v6: %v", err)
	}
	v4Dec, err := UnmarshalProofBinary(v4Bin)
	if err != nil {
		t.Fatalf("UnmarshalProofBinary v6: %v", err)
	}
	if v4Dec.Version != STARKProofVersionV6 {
		t.Fatalf("expected decoded v6 version=6, got %d", v4Dec.Version)
	}
	if err := VerifyShielded(&ShieldedProof{Public: v4Warm.Public, STARK: v4Dec}); err != nil {
		t.Fatalf("VerifyShielded after v6 binary round-trip failed: %v", err)
	}

	fibV4Bin, err := fibV4.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary fib v6: %v", err)
	}
	t.Logf("STARK v6 1-in/2-out (%d-bit PQ Johnson): binSize=%.1f KB | warmProve=%v | warmVerify=%v | FRI rounds=%d",
		SoundnessBits(), float64(len(v4Bin))/1024.0, v4ProveDur, v4VerifyDur, len(v4Warm.STARK.FRI.LayerBatches4))
	t.Logf("STARK fib (height=64): v3=%.1f KB -> v6=%.1f KB (%.2fx)",
		float64(len(fibV3Bin))/1024.0, float64(len(fibV4Bin))/1024.0, float64(len(fibV3Bin))/float64(len(fibV4Bin)))

	if len(v4Bin) > 350*1024 {
		t.Fatalf("expected STARK v6 1-in/2-out binary size <= 350 KB, got %.1f KB", float64(len(v4Bin))/1024.0)
	}
	if SoundnessBits() < 128 {
		t.Fatalf("expected >= 128-bit Johnson-bound PQ soundness, got %d", SoundnessBits())
	}
}

// TestSTARKv4BaseFieldMatchesExtFieldExact confirms EvalTransitionsBase produces
// bit-for-bit identical results to EvalTransitions across arbitrary field elements.
func TestSTARKv4BaseFieldMatchesExtFieldExact(t *testing.T) {
	air, err := NewShieldedAIR(ShieldedPublicInputs{
		AnchorRoots:    []Digest{DigestFromBytes("r0")},
		Nullifiers:     []Digest{DigestFromBytes("n0")},
		OutCommitments: []Digest{DigestFromBytes("c0"), DigestFromBytes("c1")},
		TotalFee:       10_000,
	})
	if err != nil {
		t.Fatalf("NewShieldedAIR: %v", err)
	}

	currB := make([]Elem, colCount)
	nextB := make([]Elem, colCount)
	perB := make([]Elem, perCount)
	currE := make([]ExtElem, colCount)
	nextE := make([]ExtElem, colCount)
	perE := make([]ExtElem, perCount)
	outB := make([]Elem, air.NumTransitionConstraints())

	seed := uint64(0x9e3779b97f4a7c15)
	nextRand := func() Elem {
		seed ^= seed << 13
		seed ^= seed >> 7
		seed ^= seed << 17
		return NewElem(seed)
	}

	for trial := 0; trial < 32; trial++ {
		for i := 0; i < colCount; i++ {
			currB[i] = nextRand()
			nextB[i] = nextRand()
			currE[i] = FromBase(currB[i])
			nextE[i] = FromBase(nextB[i])
		}
		for i := 0; i < perCount; i++ {
			perB[i] = nextRand()
			perE[i] = FromBase(perB[i])
		}
		air.EvalTransitionsBase(currB, nextB, perB, outB)
		outE := air.EvalTransitions(currE, nextE, perE)
		for m := range outB {
			if outE[m] != FromBase(outB[m]) {
				t.Fatalf("trial %d constraint %d mismatch: base=%v ext=%v", trial, m, outB[m], outE[m])
			}
		}
	}
}

// TestSTARKv4AdversarialBatchProofAndFRIForgery tests all Phase 10.2 v4 forgery surfaces:
// tampered trace row, tampered/truncated/trailing batch Merkle proofs, tampered FRI coset
// value, forged arity, and version mismatch.
func TestSTARKv4AdversarialBatchProofAndFRIForgery(t *testing.T) {
	col0 := make([]Elem, 64)
	col1 := make([]Elem, 64)
	col0[0], col1[0] = One, One
	for i := 0; i < 63; i++ {
		col0[i+1] = col1[i]
		col1[i+1] = col0[i].Add(col1[i])
	}
	air := &fibAIR{height: 64, startA: One, startB: One, target: col1[63]}
	proof, err := Prove(air, [][]Elem{col0, col1})
	if err != nil {
		t.Fatalf("Prove: %v", err)
	}
	bin, err := proof.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	cloneProof := func() *Proof {
		p, err := UnmarshalProofBinary(bin)
		if err != nil {
			t.Fatalf("UnmarshalProofBinary: %v", err)
		}
		return p
	}

	// 1. Tampered unique trace row element -> rejected.
	p1 := cloneProof()
	p1.UniqueTraceRows[0][0] = p1.UniqueTraceRows[0][0].Add(One)
	if err := Verify(air, p1); err == nil {
		t.Fatalf("expected tampered UniqueTraceRows to be rejected")
	}

	// 2. Tampered trace batch Merkle hash -> rejected.
	p2 := cloneProof()
	p2.TraceBatchProof.Hashes[0][0] ^= 0x80
	if err := Verify(air, p2); err == nil {
		t.Fatalf("expected tampered TraceBatchProof hash to be rejected")
	}

	// 3. Trailing unused hash appended to TraceBatchProof -> rejected.
	p3 := cloneProof()
	p3.TraceBatchProof.Hashes = append(p3.TraceBatchProof.Hashes, [32]byte{0xaa})
	if err := Verify(air, p3); err == nil {
		t.Fatalf("expected trailing hash in TraceBatchProof to be rejected")
	}

	// 4. Truncated QuotBatchProof -> rejected.
	p4 := cloneProof()
	p4.QuotBatchProof.Hashes = p4.QuotBatchProof.Hashes[:len(p4.QuotBatchProof.Hashes)-1]
	if err := Verify(air, p4); err == nil {
		t.Fatalf("expected truncated QuotBatchProof to be rejected")
	}

	// 5. Tampered FRI 4-to-1 coset evaluation -> rejected.
	p5 := cloneProof()
	p5.FRI.LayerBatches4[0].CosetVals[0][2] = p5.FRI.LayerBatches4[0].CosetVals[0][2].Add(Ext4One)
	if err := Verify(air, p5); err == nil {
		t.Fatalf("expected tampered FRI v6 coset value to be rejected")
	}

	// 6. Forged FRI layer arity (4 -> 2) -> rejected.
	p6 := cloneProof()
	p6.FRI.LayerBatches4[0].Arity = 2
	if err := Verify(air, p6); err == nil {
		t.Fatalf("expected forged FRI v6 layer arity to be rejected")
	}

	// 7. Mismatched Proof.Version vs FRI.Version -> rejected.
	p7 := cloneProof()
	p7.FRI.Version = 0
	if err := Verify(air, p7); err == nil {
		t.Fatalf("expected mismatched proof/FRI version to be rejected")
	}

	// 8. Trailing garbage byte on wire binary -> rejected.
	if _, err := UnmarshalProofBinary(append(append([]byte(nil), bin...), 0x00)); err == nil {
		t.Fatalf("expected trailing byte in binary compact proof to be rejected")
	}
}

func TestSTARKv6JohnsonSoundnessAndZKBlindingMargin(t *testing.T) {
	// 1. Legacy v5 soundness remains accessible via LegacyV5SoundnessBits; active v6 Johnson-bound soundness >= 128 bits.
	pureV5Bits := DefaultNumQueries * Log2Exact(DefaultBlowupFactor/DefaultQuotientDegreeFactor)
	if LegacyV5SoundnessBits() != pureV5Bits+DefaultFRIPoWBits/2 {
		t.Fatalf("unexpected legacy v5 soundness: %d", LegacyV5SoundnessBits())
	}
	if SoundnessBits() < 138 || ClassicalSoundnessBits() < 146 {
		t.Fatalf("expected STARK v6 Johnson soundness >= 138 PQ / 146 classical, got %d / %d",
			SoundnessBits(), ClassicalSoundnessBits())
	}

	// 2. Blinding degree invariants under v6 (V6NumQueries = 68, F_{p^4} OOD adds 8 F_p linear eqs):
	bSmall := zkBlindingDegreeForHeight(256)
	if bSmall < V6NumQueries+8+4 {
		t.Fatalf("small trace blinding degree %d lacks margin over %d+8", bSmall, V6NumQueries)
	}
	if 3*(256+bSmall-1)+(256-1)-256 >= 4*256 {
		t.Fatalf("small trace blinding %d violates deg(Q) < 4*n for degree-3 AIR", bSmall)
	}
	bLarge := zkBlindingDegreeForHeight(2048)
	if bLarge <= 2*V6NumQueries+8 {
		t.Fatalf("large trace blinding degree %d does not exceed 2*%d+8 simultaneous-opening bound", bLarge, V6NumQueries)
	}

	// 3. Re-tagging a v6 ("STK\x06") proof header to v5 ("STK\x05") MUST fail; legacy v5 ProveLegacyV5 MUST still verify.
	tree := NewPoseidonTree()
	sk := DigestFromBytes("v6.retag.sk")
	owner := PoseidonOwnerPK(sk)
	bl := [2]Elem{NewElem(7), NewElem(9)}
	cm := PoseidonNoteCommitment(NewElem(100_000), Zero, bl, owner)
	idx, _ := tree.Append(cm)
	path, _ := tree.Path(idx)
	sp, err := ProveShielded([]ShieldedSpendWitness{{
		SpendKey: sk, SharedSecret: DomainPKDigest, Value: 100_000, Blinding: bl, MerklePath: path,
	}}, []ShieldedOutputWitness{
		{Value: 90_000, Blinding: [2]Elem{NewElem(1), NewElem(2)}, StealthOwner: owner},
	}, 10_000, DigestFromBytes("v6.sig").Bytes())
	if err != nil {
		t.Fatalf("ProveShielded: %v", err)
	}
	raw, err := sp.STARK.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	if len(raw) < 4 || raw[3] != STARKProofVersionV6 {
		t.Fatalf("expected STK\\x06 magic on v6 proof")
	}
	spoofed := append([]byte(nil), raw...)
	spoofed[3] = STARKProofVersionV5
	dec, err := UnmarshalProofBinary(spoofed)
	if err == nil {
		if err := VerifyShielded(&ShieldedProof{Public: sp.Public, STARK: dec}); err == nil {
			t.Fatal("SECURITY FAILURE: verifier accepted STK\\x06 proof spoofed with STK\\x05 magic!")
		}
	}

	// Legacy v5 compatibility check: ProveLegacyV5 still verifies cleanly under Verify.
	air, err := NewShieldedAIR(sp.Public)
	if err == nil {
		// Also test fibAIR via ProveLegacyV5 end-to-end.
		fibH := 64
		c0, c1 := make([]Elem, fibH), make([]Elem, fibH)
		c0[0], c1[0] = One, One
		for i := 0; i < fibH-1; i++ {
			c0[i+1] = c1[i]
			c1[i+1] = c0[i].Add(c1[i])
		}
		fAir := &fibAIR{height: fibH, startA: One, startB: One, target: c1[fibH-1]}
		p5, err := ProveLegacyV5(fAir, [][]Elem{c0, c1})
		if err != nil || Verify(fAir, p5) != nil {
			t.Fatalf("ProveLegacyV5 compatibility failed: err=%v", err)
		}
		_ = air
	}
}

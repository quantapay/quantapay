package stark

import (
	"encoding/binary"
	"testing"
)

// fibAIR proves knowledge of a Fibonacci-like sequence ending at public target
// without revealing intermediate values (tests DEEP-ALI + ZK blinding + FRI end-to-end).
type fibAIR struct {
	height int
	startA Elem
	startB Elem
	target Elem
}

func (f *fibAIR) Name() string                  { return "test.fib.air.v1" }
func (f *fibAIR) TraceWidth() int               { return 2 }
func (f *fibAIR) TraceHeight() int              { return f.height }
func (f *fibAIR) NumTransitionConstraints() int { return 2 }

func (f *fibAIR) PeriodicColumns() [][]Elem {
	// Mask = 1 on rows 0..height-2, 0 on final row height-1.
	mask := make([]Elem, f.height)
	for i := 0; i < f.height-1; i++ {
		mask[i] = One
	}
	return [][]Elem{mask}
}

func (f *fibAIR) EvalTransitions(curr, next, periodic []ExtElem) []ExtElem {
	mask := periodic[0]
	// next[0] == curr[1]  and  next[1] == curr[0] + curr[1]
	c0 := mask.Mul(next[0].Sub(curr[1]))
	c1 := mask.Mul(next[1].Sub(curr[0].Add(curr[1])))
	return []ExtElem{c0, c1}
}

func (f *fibAIR) EvalTransitionsExt4(curr, next, periodic []Ext4Elem) []Ext4Elem {
	mask := periodic[0]
	c0 := mask.Mul(next[0].Sub(curr[1]))
	c1 := mask.Mul(next[1].Sub(curr[0].Add(curr[1])))
	return []Ext4Elem{c0, c1}
}

func (f *fibAIR) BoundaryConstraints() []BoundaryConstraint {
	return []BoundaryConstraint{
		{Col: 0, Row: 0, Value: f.startA},
		{Col: 1, Row: 0, Value: f.startB},
		{Col: 1, Row: f.height - 1, Value: f.target},
	}
}

func (f *fibAIR) PublicInputsBytes() []byte {
	var b [24]byte
	binary.LittleEndian.PutUint64(b[0:8], uint64(f.startA))
	binary.LittleEndian.PutUint64(b[8:16], uint64(f.startB))
	binary.LittleEndian.PutUint64(b[16:24], uint64(f.target))
	return b[:]
}

func TestSTARKProveVerifyAndSoundness(t *testing.T) {
	const height = 64
	col0 := make([]Elem, height)
	col1 := make([]Elem, height)
	col0[0] = One
	col1[0] = One
	for i := 0; i < height-1; i++ {
		col0[i+1] = col1[i]
		col1[i+1] = col0[i].Add(col1[i])
	}

	air := &fibAIR{height: height, startA: One, startB: One, target: col1[height-1]}
	proof, err := Prove(air, [][]Elem{col0, col1})
	if err != nil {
		t.Fatalf("Prove failed: %v", err)
	}
	if err := Verify(air, proof); err != nil {
		t.Fatalf("Verify failed on valid STARK proof: %v", err)
	}

	// Zero-knowledge check: two proofs for the exact same witness must have different
	// TraceRoots due to fresh random ZK blinding polynomials!
	proof2, err := Prove(air, [][]Elem{col0, col1})
	if err != nil {
		t.Fatalf("Prove 2 failed: %v", err)
	}
	if proof.TraceRoot == proof2.TraceRoot {
		t.Fatalf("expected randomized ZK blinding to yield distinct TraceRoots")
	}

	// Soundness check 1: verifying against wrong public target must fail.
	badAir := *air
	badAir.target = air.target.Add(One)
	if err := Verify(&badAir, proof); err == nil {
		t.Fatalf("expected STARK verifier to reject wrong public target")
	}

	// Soundness check 2: tampering with OOD evaluation must fail.
	badProof := *proof
	badProof.OodQuot4 = proof.OodQuot4.Add(Ext4One)
	if err := Verify(air, &badProof); err == nil {
		t.Fatalf("expected STARK verifier to reject tampered OodQuot4")
	}

	// Soundness check 2b: 128-bit FRI+PoW soundness verification & tampered PoW nonce rejection!
	if bits := SoundnessBits(); bits < 128 {
		t.Fatalf("expected >= 128-bit FRI+PoW soundness, got %d", bits)
	}
	badPoW := *proof
	badFRI := *proof.FRI
	badFRI.PoWNonce ^= 1
	badPoW.FRI = &badFRI
	if err := Verify(air, &badPoW); err == nil {
		t.Fatalf("expected STARK verifier to reject tampered FRI PoWNonce")
	}

	// Binary round-trip check (including PoWNonce).
	bin, err := proof.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	var decoded Proof
	if err := decoded.UnmarshalBinary(bin); err != nil {
		t.Fatalf("UnmarshalBinary: %v", err)
	}
	if err := Verify(air, &decoded); err != nil {
		t.Fatalf("Verify after binary round-trip failed: %v", err)
	}

	// Soundness check 3: prover with invalid witness must fail divisibility check.
	badCol1 := append([]Elem(nil), col1...)
	badCol1[10] = badCol1[10].Add(One)
	if _, err := Prove(air, [][]Elem{col0, badCol1}); err == nil {
		t.Fatalf("expected prover to reject invalid witness trace")
	}
}

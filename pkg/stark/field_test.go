package stark

import (
	"math/big"
	"math/rand/v2"
	"testing"
)

func TestGoldilocksFieldAndExtArithmetic(t *testing.T) {
	// Verify TwoAdicRootOfUnity is an exact primitive 2^32-th root of unity.
	if TwoAdicRootOfUnity.Pow(1<<31) != One.Neg() {
		t.Fatalf("TwoAdicRootOfUnity^(2^31) != -1")
	}
	if TwoAdicRootOfUnity.Pow(1<<32) != One {
		t.Fatalf("TwoAdicRootOfUnity^(2^32) != 1")
	}
	// Verify Generator=7 is a quadratic non-residue in F_p (so F_p[u]/(u^2-7) is a field!).
	if Generator.Pow((ModP-1)/2) != One.Neg() {
		t.Fatalf("Generator 7 is not a quadratic non-residue mod p")
	}

	// Cross-check fast reduce128 Mul against math/big on random + extreme values.
	bigP := new(big.Int).SetUint64(ModP)
	rng := rand.New(rand.NewPCG(42, 99))
	edgeVals := []Elem{0, 1, Elem(ModP - 1), Elem(ModP - 2), 1 << 32, (1 << 32) - 1, Elem(0xdeadbeefcafebabe % ModP)}
	for i := 0; i < 500; i++ {
		var a, b Elem
		if i < len(edgeVals)*len(edgeVals) {
			a = edgeVals[i/len(edgeVals)]
			b = edgeVals[i%len(edgeVals)]
		} else {
			a = Elem(rng.Uint64() % ModP)
			b = Elem(rng.Uint64() % ModP)
		}
		got := a.Mul(b)
		wantBig := new(big.Int).Mul(new(big.Int).SetUint64(uint64(a)), new(big.Int).SetUint64(uint64(b)))
		wantBig.Mod(wantBig, bigP)
		if uint64(got) != wantBig.Uint64() {
			t.Fatalf("Mul(%d, %d): got %d, want %d", a, b, got, wantBig.Uint64())
		}
		if a != 0 && a.Mul(a.Inv()) != One {
			t.Fatalf("Inv failed for %d", a)
		}
	}

	// Verify F_{p^2} multiplication & inversion.
	for i := 0; i < 100; i++ {
		x := ExtElem{A: Elem(rng.Uint64() % ModP), B: Elem(rng.Uint64() % ModP)}
		y := ExtElem{A: Elem(rng.Uint64() % ModP), B: Elem(rng.Uint64() % ModP)}
		if x.IsZero() {
			continue
		}
		if x.Mul(x.Inv()) != ExtOne {
			t.Fatalf("ExtElem.Inv failed for %+v", x)
		}
		if x.Mul(y).Div(x) != y {
			t.Fatalf("ExtElem Mul/Div roundtrip failed")
		}
	}
}

func TestNTTRoundTripAndCosetLDE(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 11))
	const n = 256
	orig := make([]Elem, n)
	for i := range orig {
		orig[i] = Elem(rng.Uint64() % ModP)
	}

	evals := make([]Elem, n)
	copy(evals, orig)
	NTT(evals)
	// Spot-check NTT evaluation matches direct Horner evaluation.
	w := RootOfUnity(Log2Exact(n))
	for _, idx := range []int{0, 1, 7, 133, 255} {
		pt := w.Pow(uint64(idx))
		want := EvalPoly(orig, pt)
		if evals[idx] != want {
			t.Fatalf("NTT mismatch at %d: got %d, want %d", idx, evals[idx], want)
		}
	}

	INTT(evals)
	for i := range orig {
		if evals[i] != orig[i] {
			t.Fatalf("INTT roundtrip mismatch at %d", i)
		}
	}

	// Verify Coset LDE (blowup 8) matches direct Horner evaluation on shifted coset.
	lde := CosetEvaluate(orig, Generator, n*8)
	eta := RootOfUnity(Log2Exact(n * 8))
	for _, idx := range []int{0, 5, 409, n*8 - 1} {
		x := Generator.Mul(eta.Pow(uint64(idx)))
		if lde[idx] != EvalPoly(orig, x) {
			t.Fatalf("CosetEvaluate mismatch at %d", idx)
		}
	}
	recovered := CosetInterpolate(lde, Generator)
	for i := 0; i < n; i++ {
		if recovered[i] != orig[i] {
			t.Fatalf("CosetInterpolate mismatch at %d", i)
		}
	}
	for i := n; i < n*8; i++ {
		if recovered[i] != Zero {
			t.Fatalf("CosetInterpolate expected zero high coeff at %d, got %d", i, recovered[i])
		}
	}
}

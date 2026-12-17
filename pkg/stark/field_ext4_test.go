package stark

import (
	"math/big"
	"testing"
)

func TestExt4TowerIrreducibilityAndFieldAxioms(t *testing.T) {
	// 1. Prove u = {0, 1} is a non-square in F_{p^2}, i.e., u^((p^2 - 1)/2) == -1 (ModP - 1) in F_{p^2}.
	p := new(big.Int).SetUint64(ModP)
	p2Minus1Half := new(big.Int).Mul(p, p)
	p2Minus1Half.Sub(p2Minus1Half, big.NewInt(1))
	p2Minus1Half.Rsh(p2Minus1Half, 1)

	u := Ext4Elem{Lo: ExtElem{A: 0, B: 1}, Hi: ExtZero}
	euler := u.PowBig(p2Minus1Half)
	wantNegOne := Ext4Elem{Lo: ExtElem{A: Elem(ModP - 1), B: 0}, Hi: ExtZero}
	if euler != wantNegOne {
		t.Fatalf("expected u^((p^2-1)/2) == -1 for irreducibility of w^2 - u, got %+v", euler)
	}

	// Verify w^2 == u and w^4 == 7.
	w := Ext4Elem{Lo: ExtZero, Hi: ExtOne}
	if w.Square() != u {
		t.Fatalf("expected w^2 == u, got %+v", w.Square())
	}
	if w.Pow(4) != FromBase4(Generator) {
		t.Fatalf("expected w^4 == 7, got %+v", w.Pow(4))
	}

	// 2. Field axioms & inverse / BatchInvExt4 verification.
	a := Ext4Elem{Lo: ExtElem{A: 1234567, B: 9876543}, Hi: ExtElem{A: 424242, B: 13371337}}
	b := Ext4Elem{Lo: ExtElem{A: Elem(ModP - 99), B: 777}, Hi: ExtElem{A: 555555, B: Elem(ModP - 17)}}
	c := Ext4Elem{Lo: ExtElem{A: 9, B: 8}, Hi: ExtElem{A: 7, B: 6}}

	if a.Mul(b) != b.Mul(a) {
		t.Fatal("Ext4 multiplication commutativity failed")
	}
	if a.Mul(b).Mul(c) != a.Mul(b.Mul(c)) {
		t.Fatal("Ext4 multiplication associativity failed")
	}
	if a.Mul(b.Add(c)) != a.Mul(b).Add(a.Mul(c)) {
		t.Fatal("Ext4 distributivity failed")
	}
	if a.Mul(a) != a.Square() {
		t.Fatal("Ext4 Square mismatch with Mul")
	}
	if a.Mul(a.Inv()) != Ext4One {
		t.Fatal("Ext4 multiplicative inverse failed")
	}
	batch := BatchInvExt4([]Ext4Elem{a, b, c})
	for i, v := range []Ext4Elem{a, b, c} {
		if v.Mul(batch[i]) != Ext4One {
			t.Fatalf("BatchInvExt4[%d] inverse check failed", i)
		}
	}

	// 3. CosetInterpolateExt4 & EvalExt4Poly roundtrip on shifted degree < 8 polynomial.
	const n = 16
	coeffs := make([]Ext4Elem, n)
	coeffs[0] = a
	coeffs[1] = b
	coeffs[2] = c
	coeffs[5] = w.Add(a)
	shift := Generator
	omega := RootOfUnity(Log2Exact(n))
	evals := make([]Ext4Elem, n)
	x := shift
	for i := 0; i < n; i++ {
		evals[i] = EvalExt4Poly(coeffs, FromBase4(x))
		x = x.Mul(omega)
	}
	rec := CosetInterpolateExt4(evals, shift)
	for i := 0; i < n; i++ {
		if rec[i] != coeffs[i] {
			t.Fatalf("CosetInterpolateExt4 coeff[%d] mismatch: got %+v, want %+v", i, rec[i], coeffs[i])
		}
	}
}

package stark

import (
	"encoding/binary"
	"math/big"
)

// Ext4Elem is an element Lo + Hi*w of the subfield-compatible quartic extension tower
// F_{p^4} = F_{p^2}[w] / (w^2 - u), where F_{p^2} = F_p[u] / (u^2 - 7) and u = {0, 1}.
// Widening DEEP-ALI & FRI challenges to F_{p^4} (~256 bits) lifts commit-phase & ALI
// soundness well above 128 bits (both classical and post-quantum) while preserving 100%
// base-field F_p trace execution and NTT compatibility.
type Ext4Elem struct {
	Lo ExtElem
	Hi ExtElem
}

var (
	Ext4Zero = Ext4Elem{Lo: ExtZero, Hi: ExtZero}
	Ext4One  = Ext4Elem{Lo: ExtOne, Hi: ExtZero}
)

// FromBase4 embeds a Goldilocks base-field element into F_{p^4}.
func FromBase4(a Elem) Ext4Elem {
	return Ext4Elem{Lo: FromBase(a), Hi: ExtZero}
}

// FromExt2 embeds an F_{p^2} element into F_{p^4}.
func FromExt2(e ExtElem) Ext4Elem {
	return Ext4Elem{Lo: e, Hi: ExtZero}
}

func mulByU(e ExtElem) ExtElem {
	// (a + b*u) * u = 7*b + a*u since u^2 = Generator (7).
	return ExtElem{A: e.B.Mul(Generator), B: e.A}
}

func (x Ext4Elem) IsZero() bool {
	return x.Lo.IsZero() && x.Hi.IsZero()
}

func (x Ext4Elem) Add(y Ext4Elem) Ext4Elem {
	return Ext4Elem{Lo: x.Lo.Add(y.Lo), Hi: x.Hi.Add(y.Hi)}
}

func (x Ext4Elem) Sub(y Ext4Elem) Ext4Elem {
	return Ext4Elem{Lo: x.Lo.Sub(y.Lo), Hi: x.Hi.Sub(y.Hi)}
}

func (x Ext4Elem) Neg() Ext4Elem {
	return Ext4Elem{Lo: x.Lo.Neg(), Hi: x.Hi.Neg()}
}

func (x Ext4Elem) Scale(s Elem) Ext4Elem {
	return Ext4Elem{Lo: x.Lo.Scale(s), Hi: x.Hi.Scale(s)}
}

func (x Ext4Elem) ScaleExt2(s ExtElem) Ext4Elem {
	return Ext4Elem{Lo: x.Lo.Mul(s), Hi: x.Hi.Mul(s)}
}

// Mul computes (a0 + a1*w)(b0 + b1*w) in F_{p^2}[w]/(w^2 - u) using Karatsuba (3 F_{p^2} muls).
func (x Ext4Elem) Mul(y Ext4Elem) Ext4Elem {
	v0 := x.Lo.Mul(y.Lo)
	v1 := x.Hi.Mul(y.Hi)
	cross := x.Lo.Add(x.Hi).Mul(y.Lo.Add(y.Hi))
	return Ext4Elem{
		Lo: v0.Add(mulByU(v1)),
		Hi: cross.Sub(v0).Sub(v1),
	}
}

func (x Ext4Elem) Square() Ext4Elem {
	sq0 := x.Lo.Square()
	sq1 := x.Hi.Square()
	twoHi := x.Lo.Mul(x.Hi)
	return Ext4Elem{
		Lo: sq0.Add(mulByU(sq1)),
		Hi: twoHi.Add(twoHi),
	}
}

// Inv computes (Lo + Hi*w)^(-1) = (Lo - Hi*w) / (Lo^2 - u*Hi^2).
func (x Ext4Elem) Inv() Ext4Elem {
	if x.IsZero() {
		panic("stark: division by zero in F_{p^4}")
	}
	norm := x.Lo.Square().Sub(mulByU(x.Hi.Square()))
	invNorm := norm.Inv()
	return Ext4Elem{
		Lo: x.Lo.Mul(invNorm),
		Hi: x.Hi.Neg().Mul(invNorm),
	}
}

func (x Ext4Elem) Div(y Ext4Elem) Ext4Elem {
	return x.Mul(y.Inv())
}

func (x Ext4Elem) Pow(exp uint64) Ext4Elem {
	res := Ext4One
	base := x
	for exp > 0 {
		if exp&1 == 1 {
			res = res.Mul(base)
		}
		base = base.Square()
		exp >>= 1
	}
	return res
}

func (x Ext4Elem) PowBig(exp *big.Int) Ext4Elem {
	res := Ext4One
	base := x
	for i := exp.BitLen() - 1; i >= 0; i-- {
		res = res.Square()
		if exp.Bit(i) == 1 {
			res = res.Mul(base)
		}
	}
	return res
}

// Bytes returns canonical 32-byte little-endian encoding (Lo.A, Lo.B, Hi.A, Hi.B).
func (x Ext4Elem) Bytes() [32]byte {
	var out [32]byte
	binary.LittleEndian.PutUint64(out[0:8], uint64(x.Lo.A))
	binary.LittleEndian.PutUint64(out[8:16], uint64(x.Lo.B))
	binary.LittleEndian.PutUint64(out[16:24], uint64(x.Hi.A))
	binary.LittleEndian.PutUint64(out[24:32], uint64(x.Hi.B))
	return out
}

// BatchInvExt4 computes multiplicative inverses of all non-zero F_{p^4} elements in one inversion.
func BatchInvExt4(vals []Ext4Elem) []Ext4Elem {
	n := len(vals)
	out := make([]Ext4Elem, n)
	if n == 0 {
		return out
	}
	prefix := make([]Ext4Elem, n)
	acc := Ext4One
	for i, v := range vals {
		if v.IsZero() {
			panic("stark: zero element in BatchInvExt4")
		}
		acc = acc.Mul(v)
		prefix[i] = acc
	}
	invAcc := acc.Inv()
	for i := n - 1; i > 0; i-- {
		out[i] = invAcc.Mul(prefix[i-1])
		invAcc = invAcc.Mul(vals[i])
	}
	out[0] = invAcc
	return out
}

// EvalPolyAtExt4 evaluates a base-field F_p polynomial at an F_{p^4} point z via Horner's rule.
func EvalPolyAtExt4(coeffs []Elem, z Ext4Elem) Ext4Elem {
	acc := Ext4Zero
	for i := len(coeffs) - 1; i >= 0; i-- {
		acc = acc.Mul(z).Add(FromBase4(coeffs[i]))
	}
	return acc
}

// EvalExt4Poly evaluates an F_{p^4} polynomial at an F_{p^4} point z via Horner's rule.
func EvalExt4Poly(coeffs []Ext4Elem, z Ext4Elem) Ext4Elem {
	acc := Ext4Zero
	for i := len(coeffs) - 1; i >= 0; i-- {
		acc = acc.Mul(z).Add(coeffs[i])
	}
	return acc
}

// CosetInterpolateExt4 interpolates an F_{p^4} polynomial from evaluations on {shift * w^i}.
func CosetInterpolateExt4(evals []Ext4Elem, shift Elem) []Ext4Elem {
	n := len(evals)
	c0 := make([]Elem, n)
	c1 := make([]Elem, n)
	c2 := make([]Elem, n)
	c3 := make([]Elem, n)
	for i, e := range evals {
		c0[i] = e.Lo.A
		c1[i] = e.Lo.B
		c2[i] = e.Hi.A
		c3[i] = e.Hi.B
	}
	k0 := CosetInterpolate(c0, shift)
	k1 := CosetInterpolate(c1, shift)
	k2 := CosetInterpolate(c2, shift)
	k3 := CosetInterpolate(c3, shift)
	out := make([]Ext4Elem, n)
	for i := range out {
		out[i] = Ext4Elem{
			Lo: ExtElem{A: k0[i], B: k1[i]},
			Hi: ExtElem{A: k2[i], B: k3[i]},
		}
	}
	return out
}

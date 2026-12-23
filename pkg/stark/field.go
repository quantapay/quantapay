// Package stark implements a transparent, post-quantum, hash-based zk-STARK
// (Goldilocks prime field, Fp2 quadratic extension for 128-bit soundness,
// Poseidon-Goldilocks algebraic hash, radix-2 NTT, DEEP-ALI composition, and FRI)
// with zero external dependencies.
package stark

import (
	"encoding/binary"
	"math/bits"
)

const (
	// ModP is the Goldilocks prime: p = 2^64 - 2^32 + 1 = 0xffffffff00000001.
	// Its multiplicative group has 2-adicity 32 (2^32 divides p-1).
	ModP uint64 = 0xffffffff00000001

	// Epsilon = 2^32 - 1 = 2^64 - ModP (used for fast Goldilocks reduction).
	epsilon uint64 = 0xffffffff

	// Generator is a multiplicative generator of F_p* (non-residue in F_p).
	Generator Elem = 7

	// TwoAdicity is the largest k such that 2^k | (p - 1).
	TwoAdicity = 32

	// TwoAdicRootOfUnity is Generator^((p-1)/2^32) mod p = 7^(2^32-1) mod p.
	TwoAdicRootOfUnity Elem = 1753635133440165772
)

// Elem is an element of the Goldilocks prime field F_p in canonical form [0, ModP).
type Elem uint64

// Zero and One are canonical additive and multiplicative identities.
const (
	Zero Elem = 0
	One  Elem = 1
)

// NewElem reduces an arbitrary uint64 into canonical [0, ModP).
func NewElem(x uint64) Elem {
	if x >= ModP {
		return Elem(x - ModP)
	}
	return Elem(x)
}

// Add returns (a + b) mod p.
func (a Elem) Add(b Elem) Elem {
	sum, carry := bits.Add64(uint64(a), uint64(b), 0)
	if carry != 0 || sum >= ModP {
		sum -= ModP
	}
	return Elem(sum)
}

// Sub returns (a - b) mod p.
func (a Elem) Sub(b Elem) Elem {
	diff, borrow := bits.Sub64(uint64(a), uint64(b), 0)
	if borrow != 0 {
		diff += ModP
	}
	return Elem(diff)
}

// Neg returns (-a) mod p.
func (a Elem) Neg() Elem {
	if a == 0 {
		return 0
	}
	return Elem(ModP - uint64(a))
}

// Mul returns (a * b) mod p using fast Goldilocks reduction:
// 2^64 ≡ 2^32 - 1 (mod p), 2^96 ≡ -1 (mod p).
func (a Elem) Mul(b Elem) Elem {
	hi, lo := bits.Mul64(uint64(a), uint64(b))
	return reduce128(hi, lo)
}

// reduce128 reduces a 128-bit integer (hi*2^64 + lo) modulo p = 2^64 - 2^32 + 1.
func reduce128(hi, lo uint64) Elem {
	// Split hi = hiHi*2^32 + hiLo.
	// hi*2^64 = hiHi*2^96 + hiLo*2^64 ≡ -hiHi + hiLo*(2^32 - 1) (mod p).
	hiLo := hi & 0xffffffff
	hiHi := hi >> 32

	// First compute lo - hiHi (mod p).
	t0, borrow := bits.Sub64(lo, hiHi, 0)
	if borrow != 0 {
		// Subtracting borrow*2^64 ≡ -borrow*epsilon; add p = 2^64 - epsilon -> subtract epsilon.
		t0 -= epsilon
	}

	// Next add hiLo * epsilon (fits in 64 bits: (2^32-1)^2 < 2^64).
	t1 := hiLo * epsilon
	res, carry := bits.Add64(t0, t1, 0)
	if carry != 0 {
		// Adding 2^64 ≡ +epsilon (mod p).
		var c2 uint64
		res, c2 = bits.Add64(res, epsilon, 0)
		if c2 != 0 {
			res += epsilon
		}
	}
	if res >= ModP {
		res -= ModP
	}
	return Elem(res)
}

// Square returns a^2 mod p.
func (a Elem) Square() Elem {
	return a.Mul(a)
}

// Pow returns a^exp mod p via binary exponentiation.
func (a Elem) Pow(exp uint64) Elem {
	res := One
	base := a
	for exp > 0 {
		if exp&1 == 1 {
			res = res.Mul(base)
		}
		base = base.Square()
		exp >>= 1
	}
	return res
}

// Inv returns a^(-1) mod p via Fermat's Little Theorem (panics if a == 0).
func (a Elem) Inv() Elem {
	if a == 0 {
		panic("stark: division by zero in F_p")
	}
	return a.Pow(ModP - 2)
}

// Div returns a * b^(-1) mod p.
func (a Elem) Div(b Elem) Elem {
	return a.Mul(b.Inv())
}

// Bytes returns canonical 8-byte little-endian encoding.
func (a Elem) Bytes() [8]byte {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], uint64(a))
	return b
}

// RootOfUnity returns a primitive 2^logN-th root of unity in F_p.
func RootOfUnity(logN int) Elem {
	if logN < 0 || logN > TwoAdicity {
		panic("stark: logN out of 2-adicity range")
	}
	r := TwoAdicRootOfUnity
	for i := TwoAdicity; i > logN; i-- {
		r = r.Square()
	}
	return r
}

// BatchInv computes multiplicative inverses of all non-zero elements in a single
// field inversion using Montgomery's trick (3n multiplications + 1 inversion).
func BatchInv(vals []Elem) []Elem {
	n := len(vals)
	out := make([]Elem, n)
	if n == 0 {
		return out
	}
	prefix := make([]Elem, n)
	BatchInvInto(out, prefix, vals)
	return out
}

// BatchInvInto computes multiplicative inverses of vals into preallocated out and prefix
// slices (both len >= len(vals)) without allocating on the heap.
func BatchInvInto(out, prefix, vals []Elem) {
	n := len(vals)
	if n == 0 {
		return
	}
	acc := One
	for i, v := range vals {
		if v == 0 {
			panic("stark: zero element in BatchInv")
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
}

// ExtElem is an element A + B*u of the quadratic extension F_{p^2} = F_p[u]/(u^2 - 7).
// Drawing Fiat-Shamir challenges (OOD points, constraint alphas, FRI betas) from F_{p^2}
// achieves ~128-bit cryptographic soundness over the 64-bit Goldilocks base field.
type ExtElem struct {
	A Elem
	B Elem
}

var (
	ExtZero = ExtElem{A: 0, B: 0}
	ExtOne  = ExtElem{A: 1, B: 0}
)

// FromBase embeds a base-field element into F_{p^2}.
func FromBase(a Elem) ExtElem {
	return ExtElem{A: a, B: 0}
}

func (x ExtElem) IsZero() bool {
	return x.A == 0 && x.B == 0
}

func (x ExtElem) Add(y ExtElem) ExtElem {
	return ExtElem{A: x.A.Add(y.A), B: x.B.Add(y.B)}
}

func (x ExtElem) Sub(y ExtElem) ExtElem {
	return ExtElem{A: x.A.Sub(y.A), B: x.B.Sub(y.B)}
}

func (x ExtElem) Neg() ExtElem {
	return ExtElem{A: x.A.Neg(), B: x.B.Neg()}
}

func (x ExtElem) Scale(s Elem) ExtElem {
	return ExtElem{A: x.A.Mul(s), B: x.B.Mul(s)}
}

// Mul computes (a + b*u)(c + d*u) = (ac + 7bd) + (ad + bc)*u.
func (x ExtElem) Mul(y ExtElem) ExtElem {
	ac := x.A.Mul(y.A)
	bd := x.B.Mul(y.B)
	ad := x.A.Mul(y.B)
	bc := x.B.Mul(y.A)
	return ExtElem{
		A: ac.Add(bd.Mul(Generator)),
		B: ad.Add(bc),
	}
}

func (x ExtElem) Square() ExtElem {
	return x.Mul(x)
}

// Inv computes (a + b*u)^(-1) = (a - b*u) / (a^2 - 7*b^2).
func (x ExtElem) Inv() ExtElem {
	if x.IsZero() {
		panic("stark: division by zero in F_{p^2}")
	}
	norm := x.A.Square().Sub(x.B.Square().Mul(Generator))
	invNorm := norm.Inv()
	return ExtElem{
		A: x.A.Mul(invNorm),
		B: x.B.Neg().Mul(invNorm),
	}
}

func (x ExtElem) Div(y ExtElem) ExtElem {
	return x.Mul(y.Inv())
}

func (x ExtElem) Pow(exp uint64) ExtElem {
	res := ExtOne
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

func (x ExtElem) Bytes() [16]byte {
	var out [16]byte
	binary.LittleEndian.PutUint64(out[0:8], uint64(x.A))
	binary.LittleEndian.PutUint64(out[8:16], uint64(x.B))
	return out
}

// BatchInvExt computes inverses of a slice of non-zero F_{p^2} elements in one inversion.
func BatchInvExt(vals []ExtElem) []ExtElem {
	n := len(vals)
	out := make([]ExtElem, n)
	if n == 0 {
		return out
	}
	prefix := make([]ExtElem, n)
	acc := ExtOne
	for i, v := range vals {
		if v.IsZero() {
			panic("stark: zero element in BatchInvExt")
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

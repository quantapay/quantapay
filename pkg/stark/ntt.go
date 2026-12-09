package stark

import (
	"math/bits"
	"sync"
)

type nttPlan struct {
	bitRev     []int
	fwdTwiddle [][]Elem // fwdTwiddle[s][j] = RootOfUnity(s)^j for s=1..logN, j=0..2^(s-1)-1
	invTwiddle [][]Elem // invTwiddle[s][j] = RootOfUnity(s)^(-j)
	invN       Elem
}

var (
	nttPlansMu sync.RWMutex
	nttPlans   = make(map[int]*nttPlan)
)

func getNTTPlan(logN int) *nttPlan {
	nttPlansMu.RLock()
	p := nttPlans[logN]
	nttPlansMu.RUnlock()
	if p != nil {
		return p
	}

	n := 1 << logN
	bitRev := make([]int, n)
	for i, j := 1, 0; i < n; i++ {
		bit := n >> 1
		for ; j&bit != 0; bit >>= 1 {
			j ^= bit
		}
		j ^= bit
		bitRev[i] = j
	}
	fwd := make([][]Elem, logN+1)
	inv := make([][]Elem, logN+1)
	for s := 1; s <= logN; s++ {
		half := 1 << (s - 1)
		wStep := RootOfUnity(s)
		iwStep := wStep.Inv()
		ft := make([]Elem, half)
		it := make([]Elem, half)
		w, iw := One, One
		for j := 0; j < half; j++ {
			ft[j] = w
			it[j] = iw
			w = w.Mul(wStep)
			iw = iw.Mul(iwStep)
		}
		fwd[s] = ft
		inv[s] = it
	}
	plan := &nttPlan{
		bitRev:     bitRev,
		fwdTwiddle: fwd,
		invTwiddle: inv,
		invN:       Elem(uint64(n)).Inv(),
	}

	nttPlansMu.Lock()
	if existing := nttPlans[logN]; existing != nil {
		nttPlansMu.Unlock()
		return existing
	}
	nttPlans[logN] = plan
	nttPlansMu.Unlock()
	return plan
}

// Log2Exact returns k if n == 2^k, or panics.
func Log2Exact(n int) int {
	if n <= 0 || (n&(n-1)) != 0 {
		panic("stark: domain size must be a positive power of 2")
	}
	return bits.TrailingZeros(uint(n))
}

// NTT performs an in-place radix-2 Cooley-Tukey Number Theoretic Transform
// using precomputed twiddle tables (halving inner-loop field multiplications).
func NTT(a []Elem) {
	n := len(a)
	if n <= 1 {
		return
	}
	logN := Log2Exact(n)
	plan := getNTTPlan(logN)
	bitRev := plan.bitRev

	for i := 1; i < n; i++ {
		if j := bitRev[i]; i < j {
			a[i], a[j] = a[j], a[i]
		}
	}

	for s := 1; s <= logN; s++ {
		m := 1 << s
		half := m >> 1
		tw := plan.fwdTwiddle[s]
		for k := 0; k < n; k += m {
			for j := 0; j < half; j++ {
				t := tw[j].Mul(a[k+j+half])
				u := a[k+j]
				a[k+j] = u.Add(t)
				a[k+j+half] = u.Sub(t)
			}
		}
	}
}

// INTT performs the inverse NTT converting evaluations on {1, w, ..., w^(n-1)}
// back to polynomial coefficients using precomputed inverse twiddle tables.
func INTT(a []Elem) {
	n := len(a)
	if n <= 1 {
		return
	}
	logN := Log2Exact(n)
	plan := getNTTPlan(logN)
	bitRev := plan.bitRev

	for i := 1; i < n; i++ {
		if j := bitRev[i]; i < j {
			a[i], a[j] = a[j], a[i]
		}
	}

	for s := 1; s <= logN; s++ {
		m := 1 << s
		half := m >> 1
		tw := plan.invTwiddle[s]
		for k := 0; k < n; k += m {
			for j := 0; j < half; j++ {
				t := tw[j].Mul(a[k+j+half])
				u := a[k+j]
				a[k+j] = u.Add(t)
				a[k+j+half] = u.Sub(t)
			}
		}
	}

	invN := plan.invN
	for i := range a {
		a[i] = a[i].Mul(invN)
	}
}

// CosetEvaluate evaluates a polynomial (coefficients coeffs) over the shifted coset
// {shift * w^i : 0 <= i < domainSize}, where domainSize is a power of 2 >= len(coeffs).
func CosetEvaluate(coeffs []Elem, shift Elem, domainSize int) []Elem {
	if len(coeffs) > domainSize {
		panic("stark: polynomial degree exceeds evaluation domain size")
	}
	buf := make([]Elem, domainSize)
	pow := One
	for i, c := range coeffs {
		buf[i] = c.Mul(pow)
		pow = pow.Mul(shift)
	}
	NTT(buf)
	return buf
}

// CosetInterpolate recovers polynomial coefficients from evaluations on {shift * w^i}.
func CosetInterpolate(evals []Elem, shift Elem) []Elem {
	coeffs := make([]Elem, len(evals))
	copy(coeffs, evals)
	INTT(coeffs)
	invShift := shift.Inv()
	pow := One
	for i := range coeffs {
		coeffs[i] = coeffs[i].Mul(pow)
		pow = pow.Mul(invShift)
	}
	return coeffs
}

// EvalPoly evaluates a base-field polynomial at a base-field point x via Horner's rule.
func EvalPoly(coeffs []Elem, x Elem) Elem {
	acc := Zero
	for i := len(coeffs) - 1; i >= 0; i-- {
		acc = acc.Mul(x).Add(coeffs[i])
	}
	return acc
}

// EvalPolyAtExt evaluates a base-field polynomial at an F_{p^2} point z via Horner's rule.
func EvalPolyAtExt(coeffs []Elem, z ExtElem) ExtElem {
	acc := ExtZero
	for i := len(coeffs) - 1; i >= 0; i-- {
		acc = acc.Mul(z).Add(FromBase(coeffs[i]))
	}
	return acc
}

// EvalExtPoly evaluates an F_{p^2} polynomial at an F_{p^2} point z via Horner's rule.
func EvalExtPoly(coeffs []ExtElem, z ExtElem) ExtElem {
	acc := ExtZero
	for i := len(coeffs) - 1; i >= 0; i-- {
		acc = acc.Mul(z).Add(coeffs[i])
	}
	return acc
}

// CosetEvaluateExt evaluates an F_{p^2} polynomial over {shift * w^i} via two base NTTs.
func CosetEvaluateExt(coeffs []ExtElem, shift Elem, domainSize int) []ExtElem {
	re := make([]Elem, len(coeffs))
	im := make([]Elem, len(coeffs))
	for i, c := range coeffs {
		re[i] = c.A
		im[i] = c.B
	}
	reEval := CosetEvaluate(re, shift, domainSize)
	imEval := CosetEvaluate(im, shift, domainSize)
	out := make([]ExtElem, domainSize)
	for i := 0; i < domainSize; i++ {
		out[i] = ExtElem{A: reEval[i], B: imEval[i]}
	}
	return out
}

// CosetInterpolateExt interpolates an F_{p^2} polynomial from evaluations on {shift * w^i}.
func CosetInterpolateExt(evals []ExtElem, shift Elem) []ExtElem {
	re := make([]Elem, len(evals))
	im := make([]Elem, len(evals))
	for i, e := range evals {
		re[i] = e.A
		im[i] = e.B
	}
	reC := CosetInterpolate(re, shift)
	imC := CosetInterpolate(im, shift)
	out := make([]ExtElem, len(evals))
	for i := range out {
		out[i] = ExtElem{A: reC[i], B: imC[i]}
	}
	return out
}

package stark

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"sync"
)

const (
	// DefaultBlowupFactor is 16: with max quotient degree < 4*N, FRI runs at exact rate rho = 1/4.
	DefaultBlowupFactor = 16

	// DefaultQuotientDegreeFactor caps deg(Q) < 4*N, so LDE rateInv = 16/4 = 4.
	DefaultQuotientDegreeFactor = 4

	// DefaultNumQueries = 56 gives 4^(-56) = 2^(-112) FRI query soundness.
	DefaultNumQueries = 56

	// DefaultFRIPoWBits = 16 adds 16 bits of SHA3-256 Fiat-Shamir PoW grinding before query sampling,
	// yielding 112 + 16 = 128-bit conjectured FRI soundness matching 128-bit F_{p^2} OOD/DEEP-ALI.
	DefaultFRIPoWBits = 16

	// DefaultZKBlindingDegree adds > NumQueries + 2 random evaluations on Z_H(x) for perfect zero-knowledge.
	DefaultZKBlindingDegree = 60
)

// SoundnessBits returns the active conjectured FRI + PoW soundness level in bits (128).
func SoundnessBits() int {
	rateInv := DefaultBlowupFactor / DefaultQuotientDegreeFactor
	return DefaultNumQueries*Log2Exact(rateInv) + DefaultFRIPoWBits
}

// BoundaryConstraint enforces Trace[Col][Row] == Value.
type BoundaryConstraint struct {
	Col   int
	Row   int
	Value Elem
}

// AIR defines an Algebraic Intermediate Representation proven by the DEEP-ALI + FRI engine.
type AIR interface {
	// Name returns a domain-separation identifier for the AIR.
	Name() string
	// TraceWidth returns the number of execution trace columns.
	TraceWidth() int
	// TraceHeight returns the power-of-2 trace length N.
	TraceHeight() int
	// PeriodicColumns returns optional public periodic selector/constant columns of length N
	// (e.g., Poseidon round constants & masks). Every column is evaluated at OOD point z by verifier.
	PeriodicColumns() [][]Elem
	// NumTransitionConstraints returns the count of algebraic transition/row constraints.
	NumTransitionConstraints() int
	// EvalTransitions evaluates all transition constraints at a point given current row,
	// next row (shifted by omega), and periodic column values at the same point.
	EvalTransitions(curr, next, periodic []ExtElem) []ExtElem
	// BoundaryConstraints returns all public boundary assertions on trace cells.
	BoundaryConstraints() []BoundaryConstraint
	// PublicInputsBytes returns canonical public inputs (including tx sighash!) absorbed into Fiat-Shamir.
	PublicInputsBytes() []byte
}

// QueryOpening pairs one trace row opening and quotient opening at a queried LDE index.
type QueryOpening struct {
	TraceRow   []Elem         `json:"trace_row"`
	TraceProof VecMerkleProof `json:"trace_proof"`
	QuotEval   ExtElem        `json:"quot_eval"`
	QuotProof  VecMerkleProof `json:"quot_proof"`
}

// Proof is a self-contained, transparent, zero-knowledge post-quantum STARK proof.
type Proof struct {
	TraceHeight  int            `json:"trace_height"`
	TraceWidth   int            `json:"trace_width"`
	TraceRoot    [32]byte       `json:"trace_root"`
	QuotientRoot [32]byte       `json:"quotient_root"`
	OodCurr      []ExtElem      `json:"ood_curr"`
	OodNext      []ExtElem      `json:"ood_next"`
	OodQuot      ExtElem        `json:"ood_quot"`
	Openings     []QueryOpening `json:"openings"`
	FRI          *FRIProof      `json:"fri"`
}

func randomElem() (Elem, error) {
	var buf [8]byte
	for {
		if _, err := rand.Read(buf[:]); err != nil {
			return 0, err
		}
		v := binary.LittleEndian.Uint64(buf[:])
		if v < ModP {
			return Elem(v), nil
		}
	}
}

// Prove generates a transparent, zero-knowledge Goldilocks STARK proof for air and trace.
// trace has dimensions [TraceWidth][TraceHeight].
func Prove(air AIR, trace [][]Elem) (*Proof, error) {
	width := air.TraceWidth()
	n := air.TraceHeight()
	Log2Exact(n)
	if len(trace) != width {
		return nil, fmt.Errorf("trace width %d != AIR width %d", len(trace), width)
	}
	for c := 0; c < width; c++ {
		if len(trace[c]) != n {
			return nil, fmt.Errorf("trace column %d length %d != %d", c, len(trace[c]), n)
		}
	}

	blowup := DefaultBlowupFactor
	ldeSize := n * blowup
	rateInv := blowup / DefaultQuotientDegreeFactor // 16 / 4 = 4
	shift := Generator
	omega := RootOfUnity(Log2Exact(n))
	eta := RootOfUnity(Log2Exact(ldeSize))

	// 1. Interpolate each trace column over H and add ZK blinding: T_zk(x) = T(x) + (x^N - 1) * R(x).
	// Notice deg(T_zk) < N + DefaultZKBlindingDegree (well under ldeSize).
	zkPolyLen := n + DefaultZKBlindingDegree
	if zkPolyLen >= ldeSize {
		return nil, errors.New("trace height too small for ZK blinding")
	}
	tracePolys := make([][]Elem, width)
	traceLDE := make([][]Elem, width)

	for c := 0; c < width; c++ {
		coeffs := make([]Elem, n)
		copy(coeffs, trace[c])
		INTT(coeffs)

		zkCoeffs := make([]Elem, zkPolyLen)
		copy(zkCoeffs, coeffs)
		// Add (x^N - 1) * sum_{k=0}^{d-1} r_k x^k
		for k := 0; k < DefaultZKBlindingDegree; k++ {
			r, err := randomElem()
			if err != nil {
				return nil, fmt.Errorf("generate ZK blinding: %w", err)
			}
			zkCoeffs[k] = zkCoeffs[k].Sub(r)
			zkCoeffs[n+k] = zkCoeffs[n+k].Add(r)
		}
		tracePolys[c] = zkCoeffs
		traceLDE[c] = CosetEvaluate(zkCoeffs, shift, ldeSize)
	}

	// Interpolate and LDE-evaluate periodic public columns.
	periodicCols := air.PeriodicColumns()
	periodicPolys := make([][]Elem, len(periodicCols))
	periodicLDE := make([][]Elem, len(periodicCols))
	for pIdx, col := range periodicCols {
		if len(col) != n {
			return nil, fmt.Errorf("periodic column %d length %d != %d", pIdx, len(col), n)
		}
		pc := make([]Elem, n)
		copy(pc, col)
		INTT(pc)
		periodicPolys[pIdx] = pc
		periodicLDE[pIdx] = CosetEvaluate(pc, shift, ldeSize)
	}

	// 2. Commit to blinded trace LDE rows via SHA3-256 Merkle tree.
	tracePayloads := make([][]byte, ldeSize)
	rowScratch := make([]Elem, width)
	for i := 0; i < ldeSize; i++ {
		for c := 0; c < width; c++ {
			rowScratch[c] = traceLDE[c][i]
		}
		tracePayloads[i] = SerializeElemRow(rowScratch)
	}
	traceTree := BuildVecMerkleTree(tracePayloads)
	traceRoot := traceTree.Root()

	// 3. Initialize Fiat-Shamir transcript and bind public inputs + TraceRoot.
	tr := NewTranscript(air.Name())
	tr.Absorb("public.inputs", air.PublicInputsBytes())
	tr.AbsorbHash("trace.root", traceRoot)

	// Squeeze constraint composition randomness gamma in F_{p^2}.
	gamma := tr.SqueezeExt("constraint.gamma")
	numTrans := air.NumTransitionConstraints()
	boundaries := air.BoundaryConstraints()
	totalConstraints := numTrans + len(boundaries)
	gammaPows := make([]ExtElem, totalConstraints)
	gp := ExtOne
	for i := range gammaPows {
		gammaPows[i] = gp
		gp = gp.Mul(gamma)
	}

	// Precompute (x_i^N - 1)^(-1) on the shifted coset D (only blowup=16 unique periodic values!).
	// Because (shift * eta^i)^N = shift^N * (eta^N)^i and eta^N has order blowup=16.
	shiftN := shift.Pow(uint64(n))
	etaN := eta.Pow(uint64(n))
	zhVals := make([]Elem, blowup)
	pEtaN := One
	for b := 0; b < blowup; b++ {
		zhVals[b] = shiftN.Mul(pEtaN).Sub(One)
		pEtaN = pEtaN.Mul(etaN)
	}
	invZH := BatchInv(zhVals)

	// Precompute x_i = shift * eta^i and boundary point powers w^row.
	xs := make([]Elem, ldeSize)
	x := shift
	for i := 0; i < ldeSize; i++ {
		xs[i] = x
		x = x.Mul(eta)
	}
	boundPts := make([]Elem, len(boundaries))
	for bIdx, bc := range boundaries {
		boundPts[bIdx] = omega.Pow(uint64(bc.Row))
	}

	// 4. Evaluate quotient polynomial Q(x_i) in parallel across CPU cores!
	quotEvals := make([]ExtElem, ldeSize)
	workers := runtime.NumCPU()
	if workers > ldeSize/64 {
		workers = ldeSize / 64
	}
	if workers < 1 {
		workers = 1
	}

	var wg sync.WaitGroup
	chunk := (ldeSize + workers - 1) / workers
	for wIdx := 0; wIdx < workers; wIdx++ {
		start := wIdx * chunk
		end := start + chunk
		if end > ldeSize {
			end = ldeSize
		}
		if start >= end {
			break
		}
		wg.Add(1)
		go func(lo, hi int) {
			defer wg.Done()
			curr := make([]ExtElem, width)
			next := make([]ExtElem, width)
			per := make([]ExtElem, len(periodicLDE))
			bDenoms := make([]Elem, len(boundaries))

			for i := lo; i < hi; i++ {
				nextIdx := (i + blowup) % ldeSize
				for c := 0; c < width; c++ {
					curr[c] = FromBase(traceLDE[c][i])
					next[c] = FromBase(traceLDE[c][nextIdx])
				}
				for p := range periodicLDE {
					per[p] = FromBase(periodicLDE[p][i])
				}

				transVals := air.EvalTransitions(curr, next, per)
				transSum := ExtZero
				for m := 0; m < numTrans; m++ {
					transSum = transSum.Add(gammaPows[m].Mul(transVals[m]))
				}
				qVal := transSum.Scale(invZH[i%blowup])

				if len(boundaries) > 0 {
					xi := xs[i]
					for bIdx := range boundaries {
						bDenoms[bIdx] = xi.Sub(boundPts[bIdx])
					}
					invBDenoms := BatchInv(bDenoms)
					for bIdx, bc := range boundaries {
						num := curr[bc.Col].Sub(FromBase(bc.Value))
						term := num.Scale(invBDenoms[bIdx])
						qVal = qVal.Add(gammaPows[numTrans+bIdx].Mul(term))
					}
				}
				quotEvals[i] = qVal
			}
		}(start, end)
	}
	wg.Wait()

	// Verify quotient polynomial has degree < 4*N (exact divisibility self-check!).
	quotCoeffs := CosetInterpolateExt(quotEvals, shift)
	maxQuotDeg := DefaultQuotientDegreeFactor * n
	for i := maxQuotDeg; i < len(quotCoeffs); i++ {
		if !quotCoeffs[i].IsZero() {
			return nil, fmt.Errorf("AIR constraint violation: quotient polynomial did not divide cleanly (non-zero coeff at %d)", i)
		}
	}
	quotCoeffs = quotCoeffs[:maxQuotDeg]

	// 5. Commit to Q(x) evaluations on D.
	quotPayloads := make([][]byte, ldeSize)
	for i := 0; i < ldeSize; i++ {
		b := quotEvals[i].Bytes()
		cp := make([]byte, 16)
		copy(cp, b[:])
		quotPayloads[i] = cp
	}
	quotTree := BuildVecMerkleTree(quotPayloads)
	quotRoot := quotTree.Root()
	tr.AbsorbHash("quotient.root", quotRoot)

	// 6. DEEP-ALI Out-of-Domain (OOD) point sampling z in F_{p^2} \ (H U D).
	z := sampleOODPoint(tr)
	zNext := z.Scale(omega)

	oodCurr := make([]ExtElem, width)
	oodNext := make([]ExtElem, width)
	for c := 0; c < width; c++ {
		oodCurr[c] = EvalPolyAtExt(tracePolys[c], z)
		oodNext[c] = EvalPolyAtExt(tracePolys[c], zNext)
	}
	oodQuot := EvalExtPoly(quotCoeffs, z)

	tr.AbsorbExt("ood.curr", oodCurr)
	tr.AbsorbExt("ood.next", oodNext)
	tr.AbsorbExt("ood.quot", []ExtElem{oodQuot})

	// 7. Build DEEP composition polynomial F_deep(x) of degree < 4*N on D.
	delta := tr.SqueezeExt("deep.delta")
	deltaPows := make([]ExtElem, 2*width+1)
	dp := ExtOne
	for i := range deltaPows {
		deltaPows[i] = dp
		dp = dp.Mul(delta)
	}

	// Precompute (x_i - z)^(-1) and (x_i - z*omega)^(-1) in F_{p^2} via batch inversion.
	diffZ := make([]ExtElem, ldeSize)
	diffZNext := make([]ExtElem, ldeSize)
	for i := 0; i < ldeSize; i++ {
		xExt := FromBase(xs[i])
		diffZ[i] = xExt.Sub(z)
		diffZNext[i] = xExt.Sub(zNext)
	}
	invDiffZ := BatchInvExt(diffZ)
	invDiffZNext := BatchInvExt(diffZNext)

	deepEvals := make([]ExtElem, ldeSize)
	for i := 0; i < ldeSize; i++ {
		sumZ := ExtZero
		sumZNext := ExtZero
		for c := 0; c < width; c++ {
			tVal := FromBase(traceLDE[c][i])
			sumZ = sumZ.Add(deltaPows[c].Mul(tVal.Sub(oodCurr[c])))
			sumZNext = sumZNext.Add(deltaPows[width+c].Mul(tVal.Sub(oodNext[c])))
		}
		sumZ = sumZ.Add(deltaPows[2*width].Mul(quotEvals[i].Sub(oodQuot)))
		deepEvals[i] = sumZ.Mul(invDiffZ[i]).Add(sumZNext.Mul(invDiffZNext[i]))
	}

	// 8. Run FRI low-degree test on F_deep(x) at rate rho = 1/4!
	friProof, queryIndices, err := ProveFRI(deepEvals, shift, rateInv, DefaultNumQueries, tr)
	if err != nil {
		return nil, fmt.Errorf("ProveFRI: %w", err)
	}

	// 9. Attach trace + quotient Merkle openings for every sampled FRI query index.
	openings := make([]QueryOpening, len(queryIndices))
	for q, idx := range queryIndices {
		row := make([]Elem, width)
		for c := 0; c < width; c++ {
			row[c] = traceLDE[c][idx]
		}
		openings[q] = QueryOpening{
			TraceRow:   row,
			TraceProof: traceTree.Open(idx),
			QuotEval:   quotEvals[idx],
			QuotProof:  quotTree.Open(idx),
		}
	}

	return &Proof{
		TraceHeight:  n,
		TraceWidth:   width,
		TraceRoot:    traceRoot,
		QuotientRoot: quotRoot,
		OodCurr:      oodCurr,
		OodNext:      oodNext,
		OodQuot:      oodQuot,
		Openings:     openings,
		FRI:          friProof,
	}, nil
}

// Verify cryptographically verifies a transparent zk-STARK Proof against air.
func Verify(air AIR, proof *Proof) error {
	if proof == nil || proof.FRI == nil {
		return errors.New("nil STARK proof")
	}
	width := air.TraceWidth()
	n := air.TraceHeight()
	if proof.TraceWidth != width || proof.TraceHeight != n {
		return fmt.Errorf("proof dimensions (%dx%d) != AIR (%dx%d)", proof.TraceWidth, proof.TraceHeight, width, n)
	}
	if len(proof.OodCurr) != width || len(proof.OodNext) != width {
		return errors.New("invalid OOD evaluation vector lengths")
	}

	blowup := DefaultBlowupFactor
	ldeSize := n * blowup
	rateInv := blowup / DefaultQuotientDegreeFactor
	shift := Generator
	omega := RootOfUnity(Log2Exact(n))
	eta := RootOfUnity(Log2Exact(ldeSize))

	// 1. Replay Fiat-Shamir transcript identically.
	tr := NewTranscript(air.Name())
	tr.Absorb("public.inputs", air.PublicInputsBytes())
	tr.AbsorbHash("trace.root", proof.TraceRoot)

	gamma := tr.SqueezeExt("constraint.gamma")
	numTrans := air.NumTransitionConstraints()
	boundaries := air.BoundaryConstraints()
	gammaPows := make([]ExtElem, numTrans+len(boundaries))
	gp := ExtOne
	for i := range gammaPows {
		gammaPows[i] = gp
		gp = gp.Mul(gamma)
	}

	tr.AbsorbHash("quotient.root", proof.QuotientRoot)
	z := sampleOODPoint(tr)
	zNext := z.Scale(omega)

	// 2. Verify OOD algebraic identity Q(z) == combined_constraints(z) / Z_H(z) + boundaries(z).
	periodicCols := air.PeriodicColumns()
	perAtZ := make([]ExtElem, len(periodicCols))
	for pIdx, col := range periodicCols {
		pc := make([]Elem, n)
		copy(pc, col)
		INTT(pc)
		perAtZ[pIdx] = EvalPolyAtExt(pc, z)
	}

	transVals := air.EvalTransitions(proof.OodCurr, proof.OodNext, perAtZ)
	if len(transVals) != numTrans {
		return errors.New("AIR returned wrong number of transition constraint values")
	}
	transSum := ExtZero
	for m := 0; m < numTrans; m++ {
		transSum = transSum.Add(gammaPows[m].Mul(transVals[m]))
	}
	zhAtZ := z.Pow(uint64(n)).Sub(ExtOne)
	if zhAtZ.IsZero() {
		return errors.New("degenerate OOD point on trace subgroup")
	}
	expectedQuot := transSum.Div(zhAtZ)

	for bIdx, bc := range boundaries {
		pt := FromBase(omega.Pow(uint64(bc.Row)))
		denom := z.Sub(pt)
		if denom.IsZero() {
			return errors.New("degenerate OOD point on boundary row")
		}
		term := proof.OodCurr[bc.Col].Sub(FromBase(bc.Value)).Div(denom)
		expectedQuot = expectedQuot.Add(gammaPows[numTrans+bIdx].Mul(term))
	}
	if expectedQuot != proof.OodQuot {
		return errors.New("OOD algebraic constraint identity failed")
	}

	tr.AbsorbExt("ood.curr", proof.OodCurr)
	tr.AbsorbExt("ood.next", proof.OodNext)
	tr.AbsorbExt("ood.quot", []ExtElem{proof.OodQuot})

	delta := tr.SqueezeExt("deep.delta")
	deltaPows := make([]ExtElem, 2*width+1)
	dp := ExtOne
	for i := range deltaPows {
		deltaPows[i] = dp
		dp = dp.Mul(delta)
	}

	// 3. Verify FRI low-degree proof and recover queried indices & FRI layer-0 values.
	queryIndices, friInitEvals, err := VerifyFRI(proof.FRI, ldeSize, shift, rateInv, DefaultNumQueries, tr)
	if err != nil {
		return fmt.Errorf("VerifyFRI failed: %w", err)
	}
	if len(proof.Openings) != len(queryIndices) {
		return errors.New("query opening count mismatch")
	}

	// 4. Verify every trace & quotient Merkle opening and cross-check DEEP consistency with FRI layer 0.
	for q, idx := range queryIndices {
		op := proof.Openings[q]
		if len(op.TraceRow) != width {
			return fmt.Errorf("query %d trace row width mismatch", q)
		}
		if err := VerifyVecMerkleProof(proof.TraceRoot, ldeSize, idx, SerializeElemRow(op.TraceRow), op.TraceProof); err != nil {
			return fmt.Errorf("query %d trace merkle proof invalid: %w", q, err)
		}
		qb := op.QuotEval.Bytes()
		if err := VerifyVecMerkleProof(proof.QuotientRoot, ldeSize, idx, qb[:], op.QuotProof); err != nil {
			return fmt.Errorf("query %d quotient merkle proof invalid: %w", q, err)
		}

		x := FromBase(shift.Mul(eta.Pow(uint64(idx))))
		sumZ := ExtZero
		sumZNext := ExtZero
		for c := 0; c < width; c++ {
			tVal := FromBase(op.TraceRow[c])
			sumZ = sumZ.Add(deltaPows[c].Mul(tVal.Sub(proof.OodCurr[c])))
			sumZNext = sumZNext.Add(deltaPows[width+c].Mul(tVal.Sub(proof.OodNext[c])))
		}
		sumZ = sumZ.Add(deltaPows[2*width].Mul(op.QuotEval.Sub(proof.OodQuot)))

		expectedDeep := sumZ.Div(x.Sub(z)).Add(sumZNext.Div(x.Sub(zNext)))
		if expectedDeep != friInitEvals[q] {
			return fmt.Errorf("query %d DEEP composition mismatch with FRI layer 0", q)
		}
	}
	return nil
}

// sampleOODPoint draws z in F_{p^2} with non-zero imaginary part B != 0,
// which guarantees z cannot lie anywhere in the base-field domains H or D!
func sampleOODPoint(tr *Transcript) ExtElem {
	for {
		z := tr.SqueezeExt("ood.z")
		if z.B != 0 {
			return z
		}
	}
}

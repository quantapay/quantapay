package stark

import (
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"sync"
)

func sampleOODPointExt4(tr *Transcript) Ext4Elem {
	for {
		z := tr.SqueezeExt4("ood.z")
		if !z.Hi.IsZero() {
			return z
		}
	}
}

func proveV6(air AIR, trace [][]Elem) (*Proof, error) {
	e4Air, ok := air.(ext4AIR)
	if !ok {
		return nil, errors.New("AIR does not implement Ext4 transition constraints required for STARK v6")
	}

	width := air.TraceWidth()
	n := air.TraceHeight()
	blowup := V6BlowupFactor
	ldeSize := n * blowup
	rateInv := blowup / DefaultQuotientDegreeFactor // 64 / 4 = 16
	shift := Generator
	omega := RootOfUnity(Log2Exact(n))
	eta := RootOfUnity(Log2Exact(ldeSize))

	// Re-build trace polys, LDE, and tree (keep traceTree to open query paths).
	Log2Exact(n)
	if len(trace) != width {
		return nil, fmt.Errorf("trace width %d != AIR width %d", len(trace), width)
	}
	for c := 0; c < width; c++ {
		if len(trace[c]) != n {
			return nil, fmt.Errorf("trace column %d length %d != %d", c, len(trace[c]), n)
		}
	}
	blindingDeg := zkBlindingDegreeForHeight(n)
	zkPolyLen := n + blindingDeg
	if zkPolyLen >= ldeSize {
		return nil, errors.New("trace height too small for ZK blinding")
	}
	blinds := make([]Elem, width*blindingDeg)
	for i := range blinds {
		r, err := randomElem()
		if err != nil {
			return nil, fmt.Errorf("generate ZK blinding: %w", err)
		}
		blinds[i] = r
	}

	tracePolys := make([][]Elem, width)
	traceLDE := make([][]Elem, width)
	workers := runtime.NumCPU()
	if workers < 1 {
		workers = 1
	}
	buildTraceCol := func(c int) {
		coeffs := make([]Elem, n)
		copy(coeffs, trace[c])
		INTT(coeffs)
		zkCoeffs := make([]Elem, zkPolyLen)
		copy(zkCoeffs, coeffs)
		bOff := c * blindingDeg
		for k := 0; k < blindingDeg; k++ {
			r := blinds[bOff+k]
			zkCoeffs[k] = zkCoeffs[k].Sub(r)
			zkCoeffs[n+k] = zkCoeffs[n+k].Add(r)
		}
		tracePolys[c] = zkCoeffs
		traceLDE[c] = CosetEvaluate(zkCoeffs, shift, ldeSize)
	}
	if workers > 1 && width >= 4 {
		wCount := workers
		if wCount > width {
			wCount = width
		}
		jobs := make(chan int, width)
		for c := 0; c < width; c++ {
			jobs <- c
		}
		close(jobs)
		var ldeWG sync.WaitGroup
		for wi := 0; wi < wCount; wi++ {
			ldeWG.Add(1)
			go func() {
				defer ldeWG.Done()
				for c := range jobs {
					buildTraceCol(c)
				}
			}()
		}
		ldeWG.Wait()
	} else {
		for c := 0; c < width; c++ {
			buildTraceCol(c)
		}
	}

	periodicLDE, err := getPeriodicLDE(air, shift, ldeSize)
	if err != nil {
		return nil, err
	}

	traceTree := BuildVecMerkleTreeFunc(ldeSize, func(i int, h *sha3.SHA3) [32]byte {
		var stack [256]byte
		var buf []byte
		need := width * 8
		if need <= len(stack) {
			buf = stack[:need]
		} else {
			buf = make([]byte, need)
		}
		for c := 0; c < width; c++ {
			binary.LittleEndian.PutUint64(buf[c*8:(c+1)*8], uint64(traceLDE[c][i]))
		}
		return hashMerkleLeafReuse(h, buf)
	})
	traceRoot := traceTree.Root()

	tr := NewTranscript(air.Name())
	tr.Absorb("public.inputs", air.PublicInputsBytes())
	tr.AbsorbHash("trace.root", traceRoot)

	gamma := tr.SqueezeExt4("constraint.gamma")
	numTrans := air.NumTransitionConstraints()
	boundaries := air.BoundaryConstraints()
	totalConstraints := numTrans + len(boundaries)
	gammaPows := make([]Ext4Elem, totalConstraints)
	gp := Ext4One
	for i := range gammaPows {
		gammaPows[i] = gp
		gp = gp.Mul(gamma)
	}

	shiftN := shift.Pow(uint64(n))
	etaN := eta.Pow(uint64(n))
	zhVals := make([]Elem, blowup)
	pEtaN := One
	for b := 0; b < blowup; b++ {
		zhVals[b] = shiftN.Mul(pEtaN).Sub(One)
		pEtaN = pEtaN.Mul(etaN)
	}
	invZH := BatchInv(zhVals)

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

	quotEvals := make([]Ext4Elem, ldeSize)
	qWorkers := workers
	if qWorkers > ldeSize/64 {
		qWorkers = ldeSize / 64
	}
	if qWorkers < 1 {
		qWorkers = 1
	}
	bfAir, hasBaseField := air.(baseFieldAIR)

	evalQuotRange := func(lo, hi int) {
		bDenoms := make([]Elem, len(boundaries))
		bInvDenoms := make([]Elem, len(boundaries))
		bPrefix := make([]Elem, len(boundaries))
		if hasBaseField {
			currB := make([]Elem, width)
			nextB := make([]Elem, width)
			perB := make([]Elem, len(periodicLDE))
			transB := make([]Elem, numTrans)
			for i := lo; i < hi; i++ {
				nextIdx := (i + blowup) % ldeSize
				for c := 0; c < width; c++ {
					currB[c] = traceLDE[c][i]
					nextB[c] = traceLDE[c][nextIdx]
				}
				for p := range periodicLDE {
					perB[p] = periodicLDE[p][i]
				}
				bfAir.EvalTransitionsBase(currB, nextB, perB, transB)
				transSum := Ext4Zero
				for m := 0; m < numTrans; m++ {
					if transB[m] != 0 {
						transSum = transSum.Add(gammaPows[m].Scale(transB[m]))
					}
				}
				qVal := transSum.Scale(invZH[i%blowup])
				if len(boundaries) > 0 {
					xi := xs[i]
					for bIdx := range boundaries {
						bDenoms[bIdx] = xi.Sub(boundPts[bIdx])
					}
					BatchInvInto(bInvDenoms, bPrefix, bDenoms)
					for bIdx, bc := range boundaries {
						diff := currB[bc.Col].Sub(bc.Value)
						if diff != 0 {
							qVal = qVal.Add(gammaPows[numTrans+bIdx].Scale(diff.Mul(bInvDenoms[bIdx])))
						}
					}
				}
				quotEvals[i] = qVal
			}
			return
		}

		curr := make([]Ext4Elem, width)
		next := make([]Ext4Elem, width)
		per := make([]Ext4Elem, len(periodicLDE))
		for i := lo; i < hi; i++ {
			nextIdx := (i + blowup) % ldeSize
			for c := 0; c < width; c++ {
				curr[c] = FromBase4(traceLDE[c][i])
				next[c] = FromBase4(traceLDE[c][nextIdx])
			}
			for p := range periodicLDE {
				per[p] = FromBase4(periodicLDE[p][i])
			}
			transVals := e4Air.EvalTransitionsExt4(curr, next, per)
			transSum := Ext4Zero
			for m := 0; m < numTrans; m++ {
				transSum = transSum.Add(gammaPows[m].Mul(transVals[m]))
			}
			qVal := transSum.Scale(invZH[i%blowup])
			if len(boundaries) > 0 {
				xi := xs[i]
				for bIdx := range boundaries {
					bDenoms[bIdx] = xi.Sub(boundPts[bIdx])
				}
				BatchInvInto(bInvDenoms, bPrefix, bDenoms)
				for bIdx, bc := range boundaries {
					num := curr[bc.Col].Sub(FromBase4(bc.Value))
					term := num.Scale(bInvDenoms[bIdx])
					qVal = qVal.Add(gammaPows[numTrans+bIdx].Mul(term))
				}
			}
			quotEvals[i] = qVal
		}
	}

	if qWorkers == 1 {
		evalQuotRange(0, ldeSize)
	} else {
		var wg sync.WaitGroup
		chunk := (ldeSize + qWorkers - 1) / qWorkers
		for wIdx := 0; wIdx < qWorkers; wIdx++ {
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
				evalQuotRange(lo, hi)
			}(start, end)
		}
		wg.Wait()
	}

	quotCoeffs := CosetInterpolateExt4(quotEvals, shift)
	maxQuotDeg := DefaultQuotientDegreeFactor * n
	for i := maxQuotDeg; i < len(quotCoeffs); i++ {
		if !quotCoeffs[i].IsZero() {
			return nil, fmt.Errorf("AIR constraint violation: quotient polynomial did not divide cleanly (non-zero coeff at %d)", i)
		}
	}
	quotCoeffs = quotCoeffs[:maxQuotDeg]

	quotTree := BuildVecMerkleTreeFunc(ldeSize, func(i int, h *sha3.SHA3) [32]byte {
		b := quotEvals[i].Bytes()
		return hashMerkleLeafReuse(h, b[:])
	})
	quotRoot := quotTree.Root()
	tr.AbsorbHash("quotient.root", quotRoot)

	z := sampleOODPointExt4(tr)
	zNext := z.Scale(omega)

	oodCurr := make([]Ext4Elem, width)
	oodNext := make([]Ext4Elem, width)
	for c := 0; c < width; c++ {
		oodCurr[c] = EvalPolyAtExt4(tracePolys[c], z)
		oodNext[c] = EvalPolyAtExt4(tracePolys[c], zNext)
	}
	oodQuot := EvalExt4Poly(quotCoeffs, z)

	tr.AbsorbExt4("ood.curr", oodCurr)
	tr.AbsorbExt4("ood.next", oodNext)
	tr.AbsorbExt4("ood.quot", []Ext4Elem{oodQuot})

	delta := tr.SqueezeExt4("deep.delta")
	deltaPows := make([]Ext4Elem, 2*width+1)
	dp := Ext4One
	for i := range deltaPows {
		deltaPows[i] = dp
		dp = dp.Mul(delta)
	}
	oodConstZ := Ext4Zero
	oodConstZNext := Ext4Zero
	for c := 0; c < width; c++ {
		oodConstZ = oodConstZ.Add(deltaPows[c].Mul(oodCurr[c]))
		oodConstZNext = oodConstZNext.Add(deltaPows[width+c].Mul(oodNext[c]))
	}
	oodConstZ = oodConstZ.Add(deltaPows[2*width].Mul(oodQuot))

	deepEvals := make([]Ext4Elem, ldeSize)
	evalDeepRange := func(lo, hi int) {
		cnt := hi - lo
		diffZ := make([]Ext4Elem, cnt)
		diffZNext := make([]Ext4Elem, cnt)
		for k := 0; k < cnt; k++ {
			xExt := FromBase4(xs[lo+k])
			diffZ[k] = xExt.Sub(z)
			diffZNext[k] = xExt.Sub(zNext)
		}
		invDiffZ := BatchInvExt4(diffZ)
		invDiffZNext := BatchInvExt4(diffZNext)

		for k := 0; k < cnt; k++ {
			i := lo + k
			sumZ := Ext4Zero
			sumZNext := Ext4Zero
			for c := 0; c < width; c++ {
				tVal := traceLDE[c][i]
				sumZ = sumZ.Add(deltaPows[c].Scale(tVal))
				sumZNext = sumZNext.Add(deltaPows[width+c].Scale(tVal))
			}
			sumZ = sumZ.Add(deltaPows[2*width].Mul(quotEvals[i])).Sub(oodConstZ)
			sumZNext = sumZNext.Sub(oodConstZNext)
			deepEvals[i] = sumZ.Mul(invDiffZ[k]).Add(sumZNext.Mul(invDiffZNext[k]))
		}
	}
	if qWorkers == 1 {
		evalDeepRange(0, ldeSize)
	} else {
		var dwg sync.WaitGroup
		chunk := (ldeSize + qWorkers - 1) / qWorkers
		for wIdx := 0; wIdx < qWorkers; wIdx++ {
			start := wIdx * chunk
			end := start + chunk
			if end > ldeSize {
				end = ldeSize
			}
			if start >= end {
				break
			}
			dwg.Add(1)
			go func(lo, hi int) {
				defer dwg.Done()
				evalDeepRange(lo, hi)
			}(start, end)
		}
		dwg.Wait()
	}

	friProof, queryIndices, err := ProveFRIv6(deepEvals, shift, rateInv, V6NumQueries, tr)
	if err != nil {
		return nil, fmt.Errorf("ProveFRIv6: %w", err)
	}
	uniqueIdxs := UniqueSortedInts(queryIndices)
	uniqueRows := make([][]Elem, len(uniqueIdxs))
	uniqueQuots := make([]Ext4Elem, len(uniqueIdxs))
	for u, idx := range uniqueIdxs {
		row := make([]Elem, width)
		for c := 0; c < width; c++ {
			row[c] = traceLDE[c][idx]
		}
		uniqueRows[u] = row
		uniqueQuots[u] = quotEvals[idx]
	}

	return &Proof{
		Version:          STARKProofVersionV6,
		TraceHeight:      n,
		TraceWidth:       width,
		TraceRoot:        traceRoot,
		QuotientRoot:     quotRoot,
		OodCurr4:         oodCurr,
		OodNext4:         oodNext,
		OodQuot4:         oodQuot,
		UniqueTraceRows:  uniqueRows,
		TraceBatchProof:  traceTree.OpenBatch(uniqueIdxs),
		UniqueQuotEvals4: uniqueQuots,
		QuotBatchProof:   quotTree.OpenBatch(uniqueIdxs),
		FRI:              friProof,
	}, nil
}

func verifyV6(air AIR, proof *Proof) error {
	e4Air, ok := air.(ext4AIR)
	if !ok {
		return errors.New("AIR does not implement Ext4 transition constraints required for STARK v6")
	}
	width := air.TraceWidth()
	n := air.TraceHeight()
	if proof.TraceWidth != width || proof.TraceHeight != n {
		return fmt.Errorf("proof dimensions (%dx%d) != AIR (%dx%d)", proof.TraceWidth, proof.TraceHeight, width, n)
	}
	if len(proof.OodCurr4) != width || len(proof.OodNext4) != width {
		return errors.New("invalid v6 OOD evaluation vector lengths")
	}
	if proof.FRI == nil {
		return errors.New("nil FRI proof")
	}
	if proof.Version != proof.FRI.Version {
		return fmt.Errorf("STARK v6 proof version mismatch: proof=%d fri=%d", proof.Version, proof.FRI.Version)
	}

	blowup := V6BlowupFactor
	ldeSize := n * blowup
	rateInv := blowup / DefaultQuotientDegreeFactor
	shift := Generator
	omega := RootOfUnity(Log2Exact(n))
	eta := RootOfUnity(Log2Exact(ldeSize))

	tr := NewTranscript(air.Name())
	tr.Absorb("public.inputs", air.PublicInputsBytes())
	tr.AbsorbHash("trace.root", proof.TraceRoot)

	gamma := tr.SqueezeExt4("constraint.gamma")
	numTrans := air.NumTransitionConstraints()
	boundaries := air.BoundaryConstraints()
	gammaPows := make([]Ext4Elem, numTrans+len(boundaries))
	gp := Ext4One
	for i := range gammaPows {
		gammaPows[i] = gp
		gp = gp.Mul(gamma)
	}

	tr.AbsorbHash("quotient.root", proof.QuotientRoot)
	z := sampleOODPointExt4(tr)
	zNext := z.Scale(omega)

	periodicPolys, err := getPeriodicPolys(air)
	if err != nil {
		return err
	}
	perAtZ := make([]Ext4Elem, len(periodicPolys))
	for pIdx, pc := range periodicPolys {
		perAtZ[pIdx] = EvalPolyAtExt4(pc, z)
	}

	transVals := e4Air.EvalTransitionsExt4(proof.OodCurr4, proof.OodNext4, perAtZ)
	if len(transVals) != numTrans {
		return errors.New("AIR returned wrong number of Ext4 transition constraint values")
	}
	transSum := Ext4Zero
	for m := 0; m < numTrans; m++ {
		transSum = transSum.Add(gammaPows[m].Mul(transVals[m]))
	}
	zhAtZ := z.Pow(uint64(n)).Sub(Ext4One)
	if zhAtZ.IsZero() {
		return errors.New("degenerate OOD point on trace subgroup")
	}
	expectedQuot := transSum.Div(zhAtZ)

	for bIdx, bc := range boundaries {
		pt := FromBase4(omega.Pow(uint64(bc.Row)))
		denom := z.Sub(pt)
		if denom.IsZero() {
			return errors.New("degenerate OOD point on boundary row")
		}
		term := proof.OodCurr4[bc.Col].Sub(FromBase4(bc.Value)).Div(denom)
		expectedQuot = expectedQuot.Add(gammaPows[numTrans+bIdx].Mul(term))
	}
	if expectedQuot != proof.OodQuot4 {
		return errors.New("OOD algebraic constraint identity failed")
	}

	tr.AbsorbExt4("ood.curr", proof.OodCurr4)
	tr.AbsorbExt4("ood.next", proof.OodNext4)
	tr.AbsorbExt4("ood.quot", []Ext4Elem{proof.OodQuot4})

	delta := tr.SqueezeExt4("deep.delta")
	deltaPows := make([]Ext4Elem, 2*width+1)
	dp := Ext4One
	for i := range deltaPows {
		deltaPows[i] = dp
		dp = dp.Mul(delta)
	}

	queryIndices, friInitEvals, err := VerifyFRIv6(proof.FRI, ldeSize, shift, rateInv, V6NumQueries, tr)
	if err != nil {
		return fmt.Errorf("VerifyFRIv6 failed: %w", err)
	}
	uniqueIdxs := UniqueSortedInts(queryIndices)
	if len(proof.UniqueTraceRows) != len(uniqueIdxs) || len(proof.UniqueQuotEvals4) != len(uniqueIdxs) {
		return errors.New("v6 unique query opening count mismatch")
	}

	h := sha3.New256()
	var scratch [256]byte
	traceLeafHashes := make([][32]byte, len(uniqueIdxs))
	quotLeafHashes := make([][32]byte, len(uniqueIdxs))
	diffZ := make([]Ext4Elem, len(uniqueIdxs))
	diffZNext := make([]Ext4Elem, len(uniqueIdxs))
	idxToUnique := make(map[int]int, len(uniqueIdxs))

	for u, idx := range uniqueIdxs {
		row := proof.UniqueTraceRows[u]
		if len(row) != width {
			return fmt.Errorf("v6 unique query %d trace row width mismatch", u)
		}
		traceLeafHashes[u] = HashElemRowReuse(h, row, scratch[:])
		qb := proof.UniqueQuotEvals4[u].Bytes()
		quotLeafHashes[u] = hashMerkleLeafReuse(h, qb[:])
		x := FromBase4(shift.Mul(eta.Pow(uint64(idx))))
		diffZ[u] = x.Sub(z)
		diffZNext[u] = x.Sub(zNext)
		idxToUnique[idx] = u
	}
	if err := VerifyVecMerkleBatchProof(proof.TraceRoot, ldeSize, uniqueIdxs, traceLeafHashes, proof.TraceBatchProof); err != nil {
		return fmt.Errorf("v6 trace batch merkle proof invalid: %w", err)
	}
	if err := VerifyVecMerkleBatchProof(proof.QuotientRoot, ldeSize, uniqueIdxs, quotLeafHashes, proof.QuotBatchProof); err != nil {
		return fmt.Errorf("v6 quotient batch merkle proof invalid: %w", err)
	}

	invDiffZ := BatchInvExt4(diffZ)
	invDiffZNext := BatchInvExt4(diffZNext)
	expectedDeepByUnique := make([]Ext4Elem, len(uniqueIdxs))
	for u := range uniqueIdxs {
		row := proof.UniqueTraceRows[u]
		sumZ := Ext4Zero
		sumZNext := Ext4Zero
		for c := 0; c < width; c++ {
			tVal := FromBase4(row[c])
			sumZ = sumZ.Add(deltaPows[c].Mul(tVal.Sub(proof.OodCurr4[c])))
			sumZNext = sumZNext.Add(deltaPows[width+c].Mul(tVal.Sub(proof.OodNext4[c])))
		}
		sumZ = sumZ.Add(deltaPows[2*width].Mul(proof.UniqueQuotEvals4[u].Sub(proof.OodQuot4)))
		expectedDeepByUnique[u] = sumZ.Mul(invDiffZ[u]).Add(sumZNext.Mul(invDiffZNext[u]))
	}
	for q, idx := range queryIndices {
		if expectedDeepByUnique[idxToUnique[idx]] != friInitEvals[q] {
			return fmt.Errorf("v6 query %d DEEP composition mismatch with FRI layer 0", q)
		}
	}
	return nil
}

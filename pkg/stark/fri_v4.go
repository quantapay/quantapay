package stark

import (
	"crypto/sha3"
	"errors"
	"fmt"
	"runtime"
	"sync"
)

const (
	// STARKProofVersionV4 identifies Phase 10.2 compact STARK proofs:
	// FRI 4-to-1 folding + deduplicated batch Merkle multi-proofs (56 FRI queries + 16-bit PoW).
	STARKProofVersionV4 uint8 = 4

	// STARKProofVersionV5 hardens compact STARK v4 proofs against Grover quadratic PoW speedup:
	// 64 FRI queries at rho=1/4 (128-bit pure query soundness + 16-bit PoW = 136-bit PQ / 144-bit classical)
	// plus expanded ZK trace blinding headroom across all FRI/quotient/OOD evaluations.
	STARKProofVersionV5 uint8 = 5
)

// foldFRICoset4 folds 4 coset evaluations f(x), f(w4*x), f(-x), f(-w4*x) with challenge alpha
// into f'(x^4) = f_0(x^4) + alpha*f_1(x^4) + alpha^2*f_2(x^4) + alpha^3*f_3(x^4),
// algebraically equivalent to two consecutive 2-to-1 folds with (alpha, alpha^2).
func foldFRICoset4(
	c0, c1, c2, c3 ExtElem,
	invX Elem,
	alpha, alpha2 ExtElem,
	invTwo, invTwoInvW4 Elem,
) ExtElem {
	// Step 1a: fold (x, -x) -> g(x^2)
	even0 := c0.Add(c2).Scale(invTwo)
	odd0 := c0.Sub(c2).Scale(invTwo.Mul(invX))
	gPos := even0.Add(alpha.Mul(odd0))

	// Step 1b: fold (w4*x, -w4*x) -> g(-x^2), where (w4*x)^(-1) = invW4 * invX
	even1 := c1.Add(c3).Scale(invTwo)
	odd1 := c1.Sub(c3).Scale(invTwoInvW4.Mul(invX))
	gNeg := even1.Add(alpha.Mul(odd1))

	// Step 2: fold (x^2, -x^2) with alpha^2 -> h(x^4)
	invX2 := invX.Square()
	evenF := gPos.Add(gNeg).Scale(invTwo)
	oddF := gPos.Sub(gNeg).Scale(invTwo.Mul(invX2))
	return evenF.Add(alpha2.Mul(oddF))
}

func foldFRICoset2(c0, c1 ExtElem, invX Elem, alpha ExtElem, invTwo Elem) ExtElem {
	even := c0.Add(c1).Scale(invTwo)
	odd := c0.Sub(c1).Scale(invTwo.Mul(invX))
	return even.Add(alpha.Mul(odd))
}

// ProveFRIv4 commits to evals on {shift * w^i} using compact FRI 4-to-1 folding
// (halving FRI rounds & cutting Merkle leaves by ~3x) and deduplicated batch Merkle
// multi-proofs at the caller-specified query count + 16-bit PoW.
func ProveFRIv4(
	evals []ExtElem,
	shift Elem,
	rateInv int,
	numQueries int,
	tr *Transcript,
) (*FRIProof, []int, error) {
	domainSize := len(evals)
	Log2Exact(domainSize)
	minDomain := FRIFinalPolyLen * rateInv
	if rateInv < 2 || domainSize < minDomain {
		return nil, nil, errors.New("invalid FRI domain size or rate")
	}

	var (
		layerEvals   [][]ExtElem
		layerTrees   []*VecMerkleTree
		layerRoots   [][32]byte
		layerArities []int
	)

	curEvals := make([]ExtElem, domainSize)
	copy(curEvals, evals)
	curShift := shift
	curSize := domainSize

	invTwo := Elem(2).Inv()
	omega4 := RootOfUnity(2)
	invTwoInvW4 := invTwo.Mul(omega4.Inv())
	workers := runtime.NumCPU()
	if workers < 1 {
		workers = 1
	}

	for curSize > minDomain {
		arity := 2
		if curSize >= minDomain*4 {
			arity = 4
		}
		nextSize := curSize / arity

		// Commit to arity-grouped coset tuples using parallel zero-alloc SHA3-256 Merkle builder.
		evalsSnap := curEvals
		tree := BuildVecMerkleTreeFunc(nextSize, func(j int, h *sha3.SHA3) [32]byte {
			if arity == 4 {
				var tup [4]ExtElem
				tup[0] = evalsSnap[j]
				tup[1] = evalsSnap[j+nextSize]
				tup[2] = evalsSnap[j+2*nextSize]
				tup[3] = evalsSnap[j+3*nextSize]
				return HashExtTupleReuse(h, tup[:])
			}
			var tup [2]ExtElem
			tup[0] = evalsSnap[j]
			tup[1] = evalsSnap[j+nextSize]
			return HashExtTupleReuse(h, tup[:])
		})
		root := tree.Root()

		layerEvals = append(layerEvals, curEvals)
		layerTrees = append(layerTrees, tree)
		layerRoots = append(layerRoots, root)
		layerArities = append(layerArities, arity)

		tr.AbsorbHash("fri.v4.layer.root", root)
		alpha := tr.SqueezeExt("fri.v4.fold.alpha")
		alpha2 := alpha.Mul(alpha)

		// Precompute x_j = curShift * w^j for j in [0, nextSize) and batch-invert once!
		w := RootOfUnity(Log2Exact(curSize))
		xs := make([]Elem, nextSize)
		x := curShift
		for j := 0; j < nextSize; j++ {
			xs[j] = x
			x = x.Mul(w)
		}
		invXs := BatchInv(xs)

		nextEvals := make([]ExtElem, nextSize)
		foldRange := func(lo, hi int) {
			if arity == 4 {
				for j := lo; j < hi; j++ {
					nextEvals[j] = foldFRICoset4(
						curEvals[j], curEvals[j+nextSize], curEvals[j+2*nextSize], curEvals[j+3*nextSize],
						invXs[j], alpha, alpha2, invTwo, invTwoInvW4,
					)
				}
			} else {
				for j := lo; j < hi; j++ {
					nextEvals[j] = foldFRICoset2(curEvals[j], curEvals[j+nextSize], invXs[j], alpha, invTwo)
				}
			}
		}

		if workers > 1 && nextSize >= 1024 {
			wCount := workers
			if wCount > nextSize/256 {
				wCount = nextSize / 256
			}
			var wg sync.WaitGroup
			chunk := (nextSize + wCount - 1) / wCount
			for wi := 0; wi < wCount; wi++ {
				lo := wi * chunk
				hi := lo + chunk
				if hi > nextSize {
					hi = nextSize
				}
				if lo >= hi {
					break
				}
				wg.Add(1)
				go func(start, end int) {
					defer wg.Done()
					foldRange(start, end)
				}(lo, hi)
			}
			wg.Wait()
		} else {
			foldRange(0, nextSize)
		}

		curEvals = nextEvals
		if arity == 4 {
			curShift = curShift.Square().Square()
		} else {
			curShift = curShift.Square()
		}
		curSize = nextSize
	}

	// Interpolate final small domain to recover explicit low-degree remainder polynomial.
	remCoeffs := CosetInterpolateExt(curEvals, curShift)
	for i := FRIFinalPolyLen; i < len(remCoeffs); i++ {
		if !remCoeffs[i].IsZero() {
			return nil, nil, fmt.Errorf("FRI v4 remainder exceeded degree bound at coeff %d (non-zero)", i)
		}
	}
	remainder := remCoeffs[:FRIFinalPolyLen]
	tr.AbsorbExt("fri.remainder", remainder)

	// Perform 16-bit Fiat-Shamir PoW grinding before squeezing query indices (112 + 16 = 128-bit soundness).
	powNonce := tr.GrindPoW(DefaultFRIPoWBits)

	// Sample 56 query indices in [0, domainSize).
	queryIndices := tr.SqueezeQueryIndices("fri.queries", numQueries, domainSize)

	// Build ONE deduplicated coset-value + batch multi-proof per FRI folding layer!
	positions := make([]int, numQueries)
	copy(positions, queryIndices)
	cosetIdxs := make([]int, numQueries)
	batches := make([]FRILayerBatch, len(layerTrees))

	for r, tree := range layerTrees {
		arity := layerArities[r]
		nextSize := len(layerEvals[r]) / arity
		for q := 0; q < numQueries; q++ {
			cIdx := positions[q] % nextSize
			cosetIdxs[q] = cIdx
			positions[q] = cIdx
		}
		uniqueCosets := UniqueSortedInts(cosetIdxs)
		cosetVals := make([][]ExtElem, len(uniqueCosets))
		for u, cIdx := range uniqueCosets {
			tup := make([]ExtElem, arity)
			for k := 0; k < arity; k++ {
				tup[k] = layerEvals[r][cIdx+k*nextSize]
			}
			cosetVals[u] = tup
		}
		batches[r] = FRILayerBatch{
			Arity:      uint8(arity),
			CosetVals:  cosetVals,
			BatchProof: tree.OpenBatch(uniqueCosets),
		}
	}

	return &FRIProof{
		Version:       STARKProofVersionV4,
		LayerRoots:    layerRoots,
		RemainderPoly: remainder,
		PoWNonce:      powNonce,
		LayerBatches:  batches,
	}, queryIndices, nil
}

// VerifyFRIv4 verifies a compact 4-to-1 FRI proof with batch Merkle multi-proofs
// against the version-specific FRI query count + 16-bit SHA3-256 PoW.
func VerifyFRIv4(
	proof *FRIProof,
	domainSize int,
	shift Elem,
	rateInv int,
	numQueries int,
	tr *Transcript,
) (queryIndices []int, initEvals []ExtElem, err error) {
	if proof == nil {
		return nil, nil, errors.New("nil FRI v4 proof")
	}
	Log2Exact(domainSize)
	minDomain := FRIFinalPolyLen * rateInv
	if rateInv < 2 || domainSize < minDomain {
		return nil, nil, errors.New("invalid FRI v4 domain size or rate")
	}
	if len(proof.RemainderPoly) != FRIFinalPolyLen {
		return nil, nil, fmt.Errorf("invalid FRI v4 remainder length %d", len(proof.RemainderPoly))
	}

	// Derive exact deterministic folding schedule from (domainSize, minDomain) alone.
	var expectedArities []int
	var expectedSizes []int
	s := domainSize
	for s > minDomain {
		arity := 2
		if s >= minDomain*4 {
			arity = 4
		}
		expectedArities = append(expectedArities, arity)
		expectedSizes = append(expectedSizes, s)
		s /= arity
	}
	expectedRounds := len(expectedArities)
	if len(proof.LayerRoots) != expectedRounds {
		return nil, nil, fmt.Errorf("FRI v4 layer root count mismatch: got %d, want %d", len(proof.LayerRoots), expectedRounds)
	}
	if len(proof.LayerBatches) != expectedRounds {
		return nil, nil, fmt.Errorf("FRI v4 layer batch count mismatch: got %d, want %d", len(proof.LayerBatches), expectedRounds)
	}

	// Replay folding challenges from transcript.
	alphas := make([]ExtElem, expectedRounds)
	for r := 0; r < expectedRounds; r++ {
		tr.AbsorbHash("fri.v4.layer.root", proof.LayerRoots[r])
		alphas[r] = tr.SqueezeExt("fri.v4.fold.alpha")
	}
	tr.AbsorbExt("fri.remainder", proof.RemainderPoly)
	if err := tr.VerifyPoW(proof.PoWNonce, DefaultFRIPoWBits); err != nil {
		return nil, nil, err
	}

	queryIndices = tr.SqueezeQueryIndices("fri.queries", numQueries, domainSize)
	initEvals = make([]ExtElem, numQueries)

	positions := make([]int, numQueries)
	copy(positions, queryIndices)
	expectedNext := make([]ExtElem, numQueries)

	invTwo := Elem(2).Inv()
	omega4 := RootOfUnity(2)
	invTwoInvW4 := invTwo.Mul(omega4.Inv())
	curShift := shift
	h := sha3.New256()

	for r := 0; r < expectedRounds; r++ {
		arity := expectedArities[r]
		curSize := expectedSizes[r]
		nextSize := curSize / arity
		batch := proof.LayerBatches[r]
		if int(batch.Arity) != arity {
			return nil, nil, fmt.Errorf("FRI v4 round %d arity mismatch: got %d, want %d", r, batch.Arity, arity)
		}

		cosetIdxs := make([]int, numQueries)
		for q := 0; q < numQueries; q++ {
			cosetIdxs[q] = positions[q] % nextSize
		}
		uniqueCosets := UniqueSortedInts(cosetIdxs)
		if len(batch.CosetVals) != len(uniqueCosets) {
			return nil, nil, fmt.Errorf("FRI v4 round %d coset count mismatch: got %d, want %d",
				r, len(batch.CosetVals), len(uniqueCosets))
		}

		// Verify ALL queried cosets for round r in ONE deduplicated batch Merkle multi-proof!
		leafHashes := make([][32]byte, len(uniqueCosets))
		xs := make([]Elem, len(uniqueCosets))
		w := RootOfUnity(Log2Exact(curSize))
		cosetPosMap := make(map[int]int, len(uniqueCosets))
		for u, cIdx := range uniqueCosets {
			tup := batch.CosetVals[u]
			if len(tup) != arity {
				return nil, nil, fmt.Errorf("FRI v4 round %d coset %d tuple length %d != %d", r, u, len(tup), arity)
			}
			leafHashes[u] = HashExtTupleReuse(h, tup)
			xs[u] = curShift.Mul(w.Pow(uint64(cIdx)))
			cosetPosMap[cIdx] = u
		}
		if err := VerifyVecMerkleBatchProof(proof.LayerRoots[r], nextSize, uniqueCosets, leafHashes, batch.BatchProof); err != nil {
			return nil, nil, fmt.Errorf("FRI v4 round %d batch merkle verification failed: %w", r, err)
		}

		// Batch-invert all unique coset x coordinates once and compute each unique coset's folded value once!
		invXs := BatchInv(xs)
		alpha := alphas[r]
		alpha2 := alpha.Mul(alpha)
		folded := make([]ExtElem, len(uniqueCosets))
		for u := range uniqueCosets {
			tup := batch.CosetVals[u]
			if arity == 4 {
				folded[u] = foldFRICoset4(tup[0], tup[1], tup[2], tup[3], invXs[u], alpha, alpha2, invTwo, invTwoInvW4)
			} else {
				folded[u] = foldFRICoset2(tup[0], tup[1], invXs[u], alpha, invTwo)
			}
		}

		// Cross-check folding consistency for every query q and advance position.
		for q := 0; q < numQueries; q++ {
			cIdx := cosetIdxs[q]
			slot := positions[q] / nextSize
			u := cosetPosMap[cIdx]
			openedVal := batch.CosetVals[u][slot]
			if r == 0 {
				initEvals[q] = openedVal
			} else if openedVal != expectedNext[q] {
				return nil, nil, fmt.Errorf("FRI v4 query %d round %d folding mismatch", q, r)
			}
			expectedNext[q] = folded[u]
			positions[q] = cIdx
		}

		if arity == 4 {
			curShift = curShift.Square().Square()
		} else {
			curShift = curShift.Square()
		}
	}

	// Final check against explicit low-degree RemainderPoly on final domain of size s.
	wFinal := RootOfUnity(Log2Exact(s))
	for q := 0; q < numQueries; q++ {
		xFinal := curShift.Mul(wFinal.Pow(uint64(positions[q])))
		wantFinal := EvalExtPoly(proof.RemainderPoly, FromBase(xFinal))
		if expectedRounds == 0 {
			initEvals[q] = wantFinal
		} else if expectedNext[q] != wantFinal {
			return nil, nil, fmt.Errorf("FRI v4 query %d failed final remainder evaluation", q)
		}
	}
	return queryIndices, initEvals, nil
}

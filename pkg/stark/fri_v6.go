package stark

import (
	"crypto/sha3"
	"errors"
	"fmt"
	"runtime"
	"sync"
)

const (
	// STARKProofVersionV6 hardens QuantaPay zk-STARKs against late-2025 proven Johnson
	// list-decoding bounds and quadratic-extension DEEP-ALI/commit ceilings:
	//   - Extension field: subfield-compatible quartic tower F_{p^4} = F_{p^2}[w]/(w^2 - u)
	//   - Blowup 64 / deg(Q)<4N => FRI rate rho = 1/16 (1.91254 bits/query @ GS m=8)
	//   - 68 deduplicated FRI queries + 16-bit SHA3-256 PoW => ~130.05b pure query,
	//     ~146.05b proven classical Johnson-bound soundness (~73b unconditional QROM Grover query-grinding,
	//     plus 128b Grover preimage / 85.3b BHT quantum collision on SHA3-256), and >160b commit/ALI!
	STARKProofVersionV6 uint8 = 6

	V6BlowupFactor = 64
	V6NumQueries   = 68
)

func foldFRICoset4Ext4(
	c0, c1, c2, c3 Ext4Elem,
	invX Elem,
	alpha, alpha2 Ext4Elem,
	invTwo, invTwoInvW4 Elem,
) Ext4Elem {
	even0 := c0.Add(c2).Scale(invTwo)
	odd0 := c0.Sub(c2).Scale(invTwo.Mul(invX))
	gPos := even0.Add(alpha.Mul(odd0))

	even1 := c1.Add(c3).Scale(invTwo)
	odd1 := c1.Sub(c3).Scale(invTwoInvW4.Mul(invX))
	gNeg := even1.Add(alpha.Mul(odd1))

	invX2 := invX.Square()
	evenF := gPos.Add(gNeg).Scale(invTwo)
	oddF := gPos.Sub(gNeg).Scale(invTwo.Mul(invX2))
	return evenF.Add(alpha2.Mul(oddF))
}

func foldFRICoset2Ext4(c0, c1 Ext4Elem, invX Elem, alpha Ext4Elem, invTwo Elem) Ext4Elem {
	even := c0.Add(c1).Scale(invTwo)
	odd := c0.Sub(c1).Scale(invTwo.Mul(invX))
	return even.Add(alpha.Mul(odd))
}

// ProveFRIv6 commits to F_{p^4} evaluations on {shift * w^i} using 4-to-1 / 2-to-1 FRI folding
// at rate rho = 1/rateInv (1/16 for v6) and deduplicated batch Merkle multi-proofs.
func ProveFRIv6(
	evals []Ext4Elem,
	shift Elem,
	rateInv int,
	numQueries int,
	tr *Transcript,
) (*FRIProof, []int, error) {
	domainSize := len(evals)
	Log2Exact(domainSize)
	minDomain := FRIFinalPolyLen * rateInv
	if rateInv < 2 || domainSize < minDomain {
		return nil, nil, errors.New("invalid FRI v6 domain size or rate")
	}

	var (
		layerEvals   [][]Ext4Elem
		layerTrees   []*VecMerkleTree
		layerRoots   [][32]byte
		layerArities []int
	)

	curEvals := make([]Ext4Elem, domainSize)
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

		evalsSnap := curEvals
		tree := BuildVecMerkleTreeFunc(nextSize, func(j int, h *sha3.SHA3) [32]byte {
			if arity == 4 {
				var tup [4]Ext4Elem
				tup[0] = evalsSnap[j]
				tup[1] = evalsSnap[j+nextSize]
				tup[2] = evalsSnap[j+2*nextSize]
				tup[3] = evalsSnap[j+3*nextSize]
				return HashExt4TupleReuse(h, tup[:])
			}
			var tup [2]Ext4Elem
			tup[0] = evalsSnap[j]
			tup[1] = evalsSnap[j+nextSize]
			return HashExt4TupleReuse(h, tup[:])
		})
		root := tree.Root()

		layerEvals = append(layerEvals, curEvals)
		layerTrees = append(layerTrees, tree)
		layerRoots = append(layerRoots, root)
		layerArities = append(layerArities, arity)

		tr.AbsorbHash("fri.v6.layer.root", root)
		alpha := tr.SqueezeExt4("fri.v6.fold.alpha")
		alpha2 := alpha.Mul(alpha)

		w := RootOfUnity(Log2Exact(curSize))
		xs := make([]Elem, nextSize)
		x := curShift
		for j := 0; j < nextSize; j++ {
			xs[j] = x
			x = x.Mul(w)
		}
		invXs := BatchInv(xs)

		nextEvals := make([]Ext4Elem, nextSize)
		foldRange := func(lo, hi int) {
			if arity == 4 {
				for j := lo; j < hi; j++ {
					nextEvals[j] = foldFRICoset4Ext4(
						curEvals[j], curEvals[j+nextSize], curEvals[j+2*nextSize], curEvals[j+3*nextSize],
						invXs[j], alpha, alpha2, invTwo, invTwoInvW4,
					)
				}
			} else {
				for j := lo; j < hi; j++ {
					nextEvals[j] = foldFRICoset2Ext4(curEvals[j], curEvals[j+nextSize], invXs[j], alpha, invTwo)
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

	remCoeffs := CosetInterpolateExt4(curEvals, curShift)
	for i := FRIFinalPolyLen; i < len(remCoeffs); i++ {
		if !remCoeffs[i].IsZero() {
			return nil, nil, fmt.Errorf("FRI v6 remainder exceeded degree bound at coeff %d (non-zero)", i)
		}
	}
	remainder := remCoeffs[:FRIFinalPolyLen]
	tr.AbsorbExt4("fri.v6.remainder", remainder)

	powNonce := tr.GrindPoW(DefaultFRIPoWBits)
	queryIndices := tr.SqueezeQueryIndices("fri.queries", numQueries, domainSize)

	positions := make([]int, numQueries)
	copy(positions, queryIndices)
	cosetIdxs := make([]int, numQueries)
	batches := make([]FRILayerBatch4, len(layerTrees))

	for r, tree := range layerTrees {
		arity := layerArities[r]
		nextSize := len(layerEvals[r]) / arity
		for q := 0; q < numQueries; q++ {
			cIdx := positions[q] % nextSize
			cosetIdxs[q] = cIdx
			positions[q] = cIdx
		}
		uniqueCosets := UniqueSortedInts(cosetIdxs)
		cosetVals := make([][]Ext4Elem, len(uniqueCosets))
		for u, cIdx := range uniqueCosets {
			tup := make([]Ext4Elem, arity)
			for k := 0; k < arity; k++ {
				tup[k] = layerEvals[r][cIdx+k*nextSize]
			}
			cosetVals[u] = tup
		}
		batches[r] = FRILayerBatch4{
			Arity:      uint8(arity),
			CosetVals:  cosetVals,
			BatchProof: tree.OpenBatch(uniqueCosets),
		}
	}

	return &FRIProof{
		Version:        STARKProofVersionV6,
		LayerRoots:     layerRoots,
		RemainderPoly4: remainder,
		PoWNonce:       powNonce,
		LayerBatches4:  batches,
	}, queryIndices, nil
}

// VerifyFRIv6 verifies a STARK v6 F_{p^4} FRI proof with 16-bit PoW grinding and deduplicated batch multi-proofs.
func VerifyFRIv6(
	proof *FRIProof,
	domainSize int,
	shift Elem,
	rateInv int,
	numQueries int,
	tr *Transcript,
) (queryIndices []int, initEvals []Ext4Elem, err error) {
	if proof == nil {
		return nil, nil, errors.New("nil FRI v6 proof")
	}
	Log2Exact(domainSize)
	minDomain := FRIFinalPolyLen * rateInv
	if rateInv < 2 || domainSize < minDomain {
		return nil, nil, errors.New("invalid FRI v6 domain size or rate")
	}
	if len(proof.RemainderPoly4) != FRIFinalPolyLen {
		return nil, nil, fmt.Errorf("invalid FRI v6 remainder length %d", len(proof.RemainderPoly4))
	}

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
		return nil, nil, fmt.Errorf("FRI v6 layer root count mismatch: got %d, want %d", len(proof.LayerRoots), expectedRounds)
	}
	if len(proof.LayerBatches4) != expectedRounds {
		return nil, nil, fmt.Errorf("FRI v6 layer batch count mismatch: got %d, want %d", len(proof.LayerBatches4), expectedRounds)
	}

	alphas := make([]Ext4Elem, expectedRounds)
	for r := 0; r < expectedRounds; r++ {
		tr.AbsorbHash("fri.v6.layer.root", proof.LayerRoots[r])
		alphas[r] = tr.SqueezeExt4("fri.v6.fold.alpha")
	}
	tr.AbsorbExt4("fri.v6.remainder", proof.RemainderPoly4)
	if err := tr.VerifyPoW(proof.PoWNonce, DefaultFRIPoWBits); err != nil {
		return nil, nil, err
	}

	queryIndices = tr.SqueezeQueryIndices("fri.queries", numQueries, domainSize)
	initEvals = make([]Ext4Elem, numQueries)

	positions := make([]int, numQueries)
	copy(positions, queryIndices)
	expectedNext := make([]Ext4Elem, numQueries)

	invTwo := Elem(2).Inv()
	omega4 := RootOfUnity(2)
	invTwoInvW4 := invTwo.Mul(omega4.Inv())
	curShift := shift
	h := sha3.New256()

	for r := 0; r < expectedRounds; r++ {
		arity := expectedArities[r]
		curSize := expectedSizes[r]
		nextSize := curSize / arity
		batch := proof.LayerBatches4[r]
		if int(batch.Arity) != arity {
			return nil, nil, fmt.Errorf("FRI v6 round %d arity mismatch: got %d, want %d", r, batch.Arity, arity)
		}

		cosetIdxs := make([]int, numQueries)
		for q := 0; q < numQueries; q++ {
			cosetIdxs[q] = positions[q] % nextSize
		}
		uniqueCosets := UniqueSortedInts(cosetIdxs)
		if len(batch.CosetVals) != len(uniqueCosets) {
			return nil, nil, fmt.Errorf("FRI v6 round %d coset count mismatch: got %d, want %d",
				r, len(batch.CosetVals), len(uniqueCosets))
		}

		leafHashes := make([][32]byte, len(uniqueCosets))
		xs := make([]Elem, len(uniqueCosets))
		w := RootOfUnity(Log2Exact(curSize))
		cosetPosMap := make(map[int]int, len(uniqueCosets))
		for u, cIdx := range uniqueCosets {
			tup := batch.CosetVals[u]
			if len(tup) != arity {
				return nil, nil, fmt.Errorf("FRI v6 round %d coset %d tuple length %d != %d", r, u, len(tup), arity)
			}
			leafHashes[u] = HashExt4TupleReuse(h, tup)
			xs[u] = curShift.Mul(w.Pow(uint64(cIdx)))
			cosetPosMap[cIdx] = u
		}
		if err := VerifyVecMerkleBatchProof(proof.LayerRoots[r], nextSize, uniqueCosets, leafHashes, batch.BatchProof); err != nil {
			return nil, nil, fmt.Errorf("FRI v6 round %d batch merkle verification failed: %w", r, err)
		}

		invXs := BatchInv(xs)
		alpha := alphas[r]
		alpha2 := alpha.Mul(alpha)
		folded := make([]Ext4Elem, len(uniqueCosets))
		for u := range uniqueCosets {
			tup := batch.CosetVals[u]
			if arity == 4 {
				folded[u] = foldFRICoset4Ext4(tup[0], tup[1], tup[2], tup[3], invXs[u], alpha, alpha2, invTwo, invTwoInvW4)
			} else {
				folded[u] = foldFRICoset2Ext4(tup[0], tup[1], invXs[u], alpha, invTwo)
			}
		}

		for q := 0; q < numQueries; q++ {
			cIdx := cosetIdxs[q]
			slot := positions[q] / nextSize
			u := cosetPosMap[cIdx]
			openedVal := batch.CosetVals[u][slot]
			if r == 0 {
				initEvals[q] = openedVal
			} else if openedVal != expectedNext[q] {
				return nil, nil, fmt.Errorf("FRI v6 query %d round %d folding mismatch", q, r)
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

	wFinal := RootOfUnity(Log2Exact(s))
	for q := 0; q < numQueries; q++ {
		xFinal := curShift.Mul(wFinal.Pow(uint64(positions[q])))
		wantFinal := EvalExt4Poly(proof.RemainderPoly4, FromBase4(xFinal))
		if expectedRounds == 0 {
			initEvals[q] = wantFinal
		} else if expectedNext[q] != wantFinal {
			return nil, nil, fmt.Errorf("FRI v6 query %d failed final remainder evaluation", q)
		}
	}
	return queryIndices, initEvals, nil
}

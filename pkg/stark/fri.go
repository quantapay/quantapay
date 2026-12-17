package stark

import (
	"errors"
	"fmt"
)

const (
	// FRIFinalPolyMaxDeg caps the degree of the final explicit FRI remainder polynomial.
	// With blowup factor 4 (rate rho = 1/4), final domain size is 4 * 8 = 32.
	FRIFinalPolyLen = 8
)

// FRILayerOpening reveals the paired evaluations (f_r(x), f_r(-x)) and Merkle path at one round.
type FRILayerOpening struct {
	Left  ExtElem        `json:"left"`
	Right ExtElem        `json:"right"`
	Proof VecMerkleProof `json:"proof"`
}

// FRIQueryProof authenticates a single query chain across all FRI folding rounds.
type FRIQueryProof struct {
	Layers []FRILayerOpening `json:"layers"`
}

// FRILayerBatch stores deduplicated coset openings and ONE canonical batch Merkle
// multi-proof covering all queried cosets at a single Phase 10.2 4-to-1 (or final 2-to-1) round.
type FRILayerBatch struct {
	Arity      uint8               `json:"arity"`       // 4 (4-to-1 folding) or 2 (odd-log fallback)
	CosetVals  [][]ExtElem         `json:"coset_vals"`  // len == unique sorted cosets; each has len == Arity
	BatchProof VecMerkleBatchProof `json:"batch_proof"` // single deduplicated multi-proof for all queries
}

// FRILayerBatch4 stores deduplicated F_{p^4} coset openings and ONE canonical batch Merkle
// multi-proof covering all queried cosets at a single STARK v6 round.
type FRILayerBatch4 struct {
	Arity      uint8               `json:"arity"`
	CosetVals  [][]Ext4Elem        `json:"coset_vals"`
	BatchProof VecMerkleBatchProof `json:"batch_proof"`
}

// FRIProof is a complete transparent low-degree proof with SHA3-256 PoW grinding.
// Supports legacy v3 (Version=0), compact v4/v5 (F_{p^2}, rho=1/4), and hardened v6 (F_{p^4}, rho=1/16).
type FRIProof struct {
	Version        uint8            `json:"version,omitempty"`
	LayerRoots     [][32]byte       `json:"layer_roots"`
	RemainderPoly  []ExtElem        `json:"remainder_poly,omitempty"`
	RemainderPoly4 []Ext4Elem       `json:"remainder_poly_4,omitempty"`
	PoWNonce       uint64           `json:"pow_nonce"`
	Queries        []FRIQueryProof  `json:"queries,omitempty"`         // legacy v3 only
	LayerBatches   []FRILayerBatch  `json:"layer_batches,omitempty"`   // v4 / v5 (F_{p^2})
	LayerBatches4  []FRILayerBatch4 `json:"layer_batches_4,omitempty"` // v6 (F_{p^4})
}

// ProveFRI commits to evals (a polynomial of degree < domainSize / rateInv on {shift * w^i})
// and proves proximity to low-degree polynomials via interactive folding made non-interactive
// through transcript tr. Returns the FRIProof and the sampled initial query indices.
func ProveFRI(
	evals []ExtElem,
	shift Elem,
	rateInv int,
	numQueries int,
	tr *Transcript,
) (*FRIProof, []int, error) {
	domainSize := len(evals)
	Log2Exact(domainSize)
	if rateInv < 2 || domainSize < FRIFinalPolyLen*rateInv {
		return nil, nil, errors.New("invalid FRI domain size or rate")
	}

	var (
		layerEvals [][]ExtElem
		layerTrees []*VecMerkleTree
		layerRoots [][32]byte
	)

	curEvals := make([]ExtElem, domainSize)
	copy(curEvals, evals)
	curShift := shift
	curSize := domainSize
	invTwo := Elem(2).Inv()

	for curSize > FRIFinalPolyLen*rateInv {
		half := curSize / 2
		leafPayloads := make([][]byte, half)
		for i := 0; i < half; i++ {
			leafPayloads[i] = SerializeExtPair(curEvals[i], curEvals[i+half])
		}
		tree := BuildVecMerkleTree(leafPayloads)
		root := tree.Root()

		layerEvals = append(layerEvals, curEvals)
		layerTrees = append(layerTrees, tree)
		layerRoots = append(layerRoots, root)

		tr.AbsorbHash("fri.layer.root", root)
		alpha := tr.SqueezeExt("fri.fold.alpha")

		// Fold f(x), f(-x) -> f'(x^2) = (f(x)+f(-x))/2 + alpha * (f(x)-f(-x))/(2*x).
		w := RootOfUnity(Log2Exact(curSize))
		// Precompute x_i = curShift * w^i for i in [0, half) and invert in one batch!
		xs := make([]Elem, half)
		x := curShift
		for i := 0; i < half; i++ {
			xs[i] = x
			x = x.Mul(w)
		}
		invXs := BatchInv(xs)

		nextEvals := make([]ExtElem, half)
		for i := 0; i < half; i++ {
			fx := curEvals[i]
			fNegX := curEvals[i+half]
			even := fx.Add(fNegX).Scale(invTwo)
			odd := fx.Sub(fNegX).Scale(invTwo.Mul(invXs[i]))
			nextEvals[i] = even.Add(alpha.Mul(odd))
		}

		curEvals = nextEvals
		curShift = curShift.Square()
		curSize = half
	}

	// Interpolate final small domain to recover explicit low-degree remainder polynomial.
	remCoeffs := CosetInterpolateExt(curEvals, curShift)
	for i := FRIFinalPolyLen; i < len(remCoeffs); i++ {
		if !remCoeffs[i].IsZero() {
			return nil, nil, fmt.Errorf("FRI remainder exceeded degree bound at coeff %d (non-zero)", i)
		}
	}
	remainder := remCoeffs[:FRIFinalPolyLen]
	tr.AbsorbExt("fri.remainder", remainder)

	// Perform Fiat-Shamir PoW grinding before squeezing query indices (adds DefaultFRIPoWBits soundness).
	powNonce := tr.GrindPoW(DefaultFRIPoWBits)

	// Sample query indices in [0, domainSize).
	queryIndices := tr.SqueezeQueryIndices("fri.queries", numQueries, domainSize)
	queries := make([]FRIQueryProof, numQueries)

	for q, idx := range queryIndices {
		pos := idx
		size := domainSize
		openings := make([]FRILayerOpening, len(layerTrees))
		for r := range layerTrees {
			half := size / 2
			pairIdx := pos % half
			openings[r] = FRILayerOpening{
				Left:  layerEvals[r][pairIdx],
				Right: layerEvals[r][pairIdx+half],
				Proof: layerTrees[r].Open(pairIdx),
			}
			pos = pairIdx
			size = half
		}
		queries[q] = FRIQueryProof{Layers: openings}
	}

	return &FRIProof{
		LayerRoots:    layerRoots,
		RemainderPoly: remainder,
		PoWNonce:      powNonce,
		Queries:       queries,
	}, queryIndices, nil
}

// VerifyFRI replays Fiat-Shamir challenges, validates every Merkle opening and
// folding consistency equation, checks expectedInitVals[q] matches layer 0 at
// queryIndices[q], and verifies agreement with the low-degree RemainderPoly.
func VerifyFRI(
	proof *FRIProof,
	domainSize int,
	shift Elem,
	rateInv int,
	numQueries int,
	tr *Transcript,
) (queryIndices []int, initEvals []ExtElem, err error) {
	if proof == nil {
		return nil, nil, errors.New("nil FRI proof")
	}
	Log2Exact(domainSize)
	if len(proof.RemainderPoly) != FRIFinalPolyLen {
		return nil, nil, fmt.Errorf("invalid FRI remainder length %d", len(proof.RemainderPoly))
	}

	// Count expected folding rounds.
	expectedRounds := 0
	s := domainSize
	for s > FRIFinalPolyLen*rateInv {
		expectedRounds++
		s /= 2
	}
	if len(proof.LayerRoots) != expectedRounds {
		return nil, nil, fmt.Errorf("FRI round count mismatch: got %d, want %d", len(proof.LayerRoots), expectedRounds)
	}

	// Replay folding alphas from transcript.
	alphas := make([]ExtElem, expectedRounds)
	for r := 0; r < expectedRounds; r++ {
		tr.AbsorbHash("fri.layer.root", proof.LayerRoots[r])
		alphas[r] = tr.SqueezeExt("fri.fold.alpha")
	}
	tr.AbsorbExt("fri.remainder", proof.RemainderPoly)
	if err := tr.VerifyPoW(proof.PoWNonce, DefaultFRIPoWBits); err != nil {
		return nil, nil, err
	}

	queryIndices = tr.SqueezeQueryIndices("fri.queries", numQueries, domainSize)
	if len(proof.Queries) != numQueries {
		return nil, nil, fmt.Errorf("FRI query count mismatch: got %d, want %d", len(proof.Queries), numQueries)
	}

	invTwo := Elem(2).Inv()
	initEvals = make([]ExtElem, numQueries)

	for q, idx := range queryIndices {
		qp := proof.Queries[q]
		if len(qp.Layers) != expectedRounds {
			return nil, nil, fmt.Errorf("query %d layer count mismatch", q)
		}

		pos := idx
		curSize := domainSize
		curShift := shift
		var expectedNext ExtElem

		for r := 0; r < expectedRounds; r++ {
			half := curSize / 2
			pairIdx := pos % half
			isRight := pos >= half
			opening := qp.Layers[r]

			payload := SerializeExtPair(opening.Left, opening.Right)
			if err := VerifyVecMerkleProof(proof.LayerRoots[r], half, pairIdx, payload, opening.Proof); err != nil {
				return nil, nil, fmt.Errorf("query %d round %d merkle check failed: %w", q, r, err)
			}

			openedVal := opening.Left
			if isRight {
				openedVal = opening.Right
			}
			if r == 0 {
				initEvals[q] = openedVal
			} else if openedVal != expectedNext {
				return nil, nil, fmt.Errorf("query %d round %d FRI folding mismatch", q, r)
			}

			// Compute folded value for next layer at x = curShift * w^pairIdx.
			w := RootOfUnity(Log2Exact(curSize))
			x := curShift.Mul(w.Pow(uint64(pairIdx)))
			even := opening.Left.Add(opening.Right).Scale(invTwo)
			odd := opening.Left.Sub(opening.Right).Scale(invTwo.Mul(x.Inv()))
			expectedNext = even.Add(alphas[r].Mul(odd))

			pos = pairIdx
			curSize = half
			curShift = curShift.Square()
		}

		// Final check against explicit low-degree RemainderPoly at curShift * w_final^pos.
		wFinal := RootOfUnity(Log2Exact(curSize))
		xFinal := curShift.Mul(wFinal.Pow(uint64(pos)))
		wantFinal := EvalExtPoly(proof.RemainderPoly, FromBase(xFinal))
		if expectedRounds == 0 {
			initEvals[q] = wantFinal
		} else if expectedNext != wantFinal {
			return nil, nil, fmt.Errorf("query %d failed final FRI remainder evaluation", q)
		}
	}
	return queryIndices, initEvals, nil
}

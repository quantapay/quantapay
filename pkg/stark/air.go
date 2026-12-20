package stark

import (
	"crypto/rand"
	"crypto/sha3"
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

	// LegacyV4NumQueries preserves backward verification compatibility with STARK v4/v3 proofs.
	LegacyV4NumQueries = 56

	// DefaultNumQueries = 64 gives 4^(-64) = 2^(-128) legacy conjectured FRI query soundness
	// (superseded by STARK v6 rho=1/16, q=68 over F_{p^4} for proven classical Johnson soundness).
	DefaultNumQueries = 64

	// DefaultFRIPoWBits = 16 adds 16-bit classical (8-bit Grover quantum) SHA3-256 Fiat-Shamir PoW grinding.
	DefaultFRIPoWBits = 16

	// DefaultZKBlindingDegree (80) keeps deg(Q) < 4*n for compact 256-row traces (BlockAggAIR small blocks)
	// while providing headroom above DefaultNumQueries (64) + 2 F_{p^2} OOD evaluation vectors (68 < 80).
	DefaultZKBlindingDegree = 80

	// HighZKBlindingDegree (160) is used for all privacy-critical traces with n >= 1024
	// (ShieldedAIR, VoteAIR), exceeding 2*DefaultNumQueries + 4 = 132 so simultaneous (x, w*x)
	// quotient-assisted trace openings still leave 28 random F_p degrees of freedom.
	HighZKBlindingDegree = 160
)

func zkBlindingDegreeForHeight(n int) int {
	if n >= 1024 {
		return HighZKBlindingDegree
	}
	return DefaultZKBlindingDegree
}

// SoundnessBits returns the active Johnson-bound Grover-PoW-adjusted FRI + PoW
// soundness level in bits for STARK v6 (rho=1/16, q=68, GS m=8 -> 130 + 8 = 138 bits;
// note that unconditional QROM Grover query-grinding halves the full query+PoW term to ~73 bits,
// while SHA3-256 provides 128b Grover preimage / 85.3b BHT quantum collision security).
func SoundnessBits() int {
	return 138
}

// ClassicalSoundnessBits returns the active Johnson-bound classical FRI + PoW
// soundness level in bits for STARK v6 (130 + 16 = 146 bits).
func ClassicalSoundnessBits() int {
	return 146
}

// LegacyV5SoundnessBits returns the v5 conjectured capacity Grover-adjusted bits (136).
func LegacyV5SoundnessBits() int {
	rateInv := DefaultBlowupFactor / DefaultQuotientDegreeFactor
	return DefaultNumQueries*Log2Exact(rateInv) + DefaultFRIPoWBits/2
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

// baseFieldAIR is an optional high-performance interface implemented by AIRs whose
// transition constraints evaluate directly in F_p on the LDE coset without heap allocation.
type baseFieldAIR interface {
	EvalTransitionsBase(curr, next, periodic, out []Elem)
}

// ext4AIR is implemented by all production AIRs supporting STARK v6 verification over F_{p^4}.
type ext4AIR interface {
	EvalTransitionsExt4(curr, next, periodic []Ext4Elem) []Ext4Elem
}

// periodicCacheAIR is an optional interface allowing AIRs with static public selector
// geometry (such as ShieldedAIR) to reuse interpolated periodic polynomials & LDEs.
type periodicCacheAIR interface {
	PeriodicCacheKey() string
}

type cachedPeriodicEntry struct {
	polys     [][]Elem
	ldeBySize map[int][][]Elem
}

const (
	maxPeriodicCacheEntries = 16
	// maxCachedPeriodicHeight caps periodic polynomial caching to standard tx heights
	// (<= 16,384 rows, covering up to 13 inputs/tx) so attacker-crafted giant-input txs
	// cannot pin large periodic tables in validator RAM.
	maxCachedPeriodicHeight = 16384
)

var (
	periodicCacheMu sync.RWMutex
	periodicCache   = make(map[string]*cachedPeriodicEntry)
)

func getPeriodicPolys(air AIR) ([][]Elem, error) {
	n := air.TraceHeight()
	var cacheKey string
	if n <= maxCachedPeriodicHeight {
		if pcAir, ok := air.(periodicCacheAIR); ok {
			cacheKey = pcAir.PeriodicCacheKey()
			periodicCacheMu.RLock()
			entry := periodicCache[cacheKey]
			periodicCacheMu.RUnlock()
			if entry != nil && entry.polys != nil {
				return entry.polys, nil
			}
		}
	}

	periodicCols := air.PeriodicColumns()
	polys := make([][]Elem, len(periodicCols))
	for pIdx, col := range periodicCols {
		if len(col) != n {
			return nil, fmt.Errorf("periodic column %d length %d != %d", pIdx, len(col), n)
		}
	}
	workers := runtime.NumCPU()
	if workers > 1 && len(periodicCols) >= 4 {
		if workers > len(periodicCols) {
			workers = len(periodicCols)
		}
		jobs := make(chan int, len(periodicCols))
		for i := range periodicCols {
			jobs <- i
		}
		close(jobs)
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for pIdx := range jobs {
					pc := make([]Elem, n)
					copy(pc, periodicCols[pIdx])
					INTT(pc)
					polys[pIdx] = pc
				}
			}()
		}
		wg.Wait()
	} else {
		for pIdx, col := range periodicCols {
			pc := make([]Elem, n)
			copy(pc, col)
			INTT(pc)
			polys[pIdx] = pc
		}
	}

	if cacheKey != "" {
		periodicCacheMu.Lock()
		if len(periodicCache) >= maxPeriodicCacheEntries {
			periodicCache = make(map[string]*cachedPeriodicEntry)
		}
		if entry := periodicCache[cacheKey]; entry != nil {
			if entry.polys == nil {
				entry.polys = polys
			}
			polys = entry.polys
		} else {
			periodicCache[cacheKey] = &cachedPeriodicEntry{polys: polys, ldeBySize: make(map[int][][]Elem)}
		}
		periodicCacheMu.Unlock()
	}
	return polys, nil
}

func getPeriodicLDE(air AIR, shift Elem, ldeSize int) ([][]Elem, error) {
	var cacheKey string
	if air.TraceHeight() <= maxCachedPeriodicHeight {
		if pcAir, ok := air.(periodicCacheAIR); ok {
			cacheKey = pcAir.PeriodicCacheKey()
			periodicCacheMu.RLock()
			entry := periodicCache[cacheKey]
			var cachedLDE [][]Elem
			if entry != nil && entry.ldeBySize != nil {
				cachedLDE = entry.ldeBySize[ldeSize]
			}
			periodicCacheMu.RUnlock()
			if cachedLDE != nil {
				return cachedLDE, nil
			}
		}
	}

	polys, err := getPeriodicPolys(air)
	if err != nil {
		return nil, err
	}
	lde := make([][]Elem, len(polys))
	workers := runtime.NumCPU()
	if workers > 1 && len(polys) >= 4 {
		if workers > len(polys) {
			workers = len(polys)
		}
		jobs := make(chan int, len(polys))
		for i := range polys {
			jobs <- i
		}
		close(jobs)
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for pIdx := range jobs {
					lde[pIdx] = CosetEvaluate(polys[pIdx], shift, ldeSize)
				}
			}()
		}
		wg.Wait()
	} else {
		for pIdx, pc := range polys {
			lde[pIdx] = CosetEvaluate(pc, shift, ldeSize)
		}
	}

	if cacheKey != "" && ldeSize <= maxCachedPeriodicHeight*V6BlowupFactor {
		periodicCacheMu.Lock()
		if entry := periodicCache[cacheKey]; entry != nil {
			if entry.ldeBySize == nil {
				entry.ldeBySize = make(map[int][][]Elem)
			}
			if existing := entry.ldeBySize[ldeSize]; existing != nil {
				lde = existing
			} else {
				entry.ldeBySize[ldeSize] = lde
			}
		} else {
			if len(periodicCache) >= maxPeriodicCacheEntries {
				periodicCache = make(map[string]*cachedPeriodicEntry)
			}
			periodicCache[cacheKey] = &cachedPeriodicEntry{
				polys:     polys,
				ldeBySize: map[int][][]Elem{ldeSize: lde},
			}
		}
		periodicCacheMu.Unlock()
	}
	return lde, nil
}

// QueryOpening pairs one trace row opening and quotient opening at a queried LDE index (legacy v3).
type QueryOpening struct {
	TraceRow   []Elem         `json:"trace_row"`
	TraceProof VecMerkleProof `json:"trace_proof"`
	QuotEval   ExtElem        `json:"quot_eval"`
	QuotProof  VecMerkleProof `json:"quot_proof"`
}

// Proof is a self-contained, transparent, zero-knowledge post-quantum STARK proof.
// Supports legacy v3 (Version=0), compact v4/v5 (F_{p^2}, rho=1/4), and hardened v6 (Version=6, F_{p^4}, rho=1/16).
type Proof struct {
	Version          uint8               `json:"version,omitempty"`
	TraceHeight      int                 `json:"trace_height"`
	TraceWidth       int                 `json:"trace_width"`
	TraceRoot        [32]byte            `json:"trace_root"`
	QuotientRoot     [32]byte            `json:"quotient_root"`
	OodCurr          []ExtElem           `json:"ood_curr,omitempty"`
	OodNext          []ExtElem           `json:"ood_next,omitempty"`
	OodQuot          ExtElem             `json:"ood_quot,omitempty"`
	OodCurr4         []Ext4Elem          `json:"ood_curr_4,omitempty"`
	OodNext4         []Ext4Elem          `json:"ood_next_4,omitempty"`
	OodQuot4         Ext4Elem            `json:"ood_quot_4,omitempty"`
	Openings         []QueryOpening      `json:"openings,omitempty"`            // legacy v3 only
	UniqueTraceRows  [][]Elem            `json:"unique_trace_rows,omitempty"`   // v4 / v5 / v6
	TraceBatchProof  VecMerkleBatchProof `json:"trace_batch_proof,omitempty"`   // v4 / v5 / v6
	UniqueQuotEvals  []ExtElem           `json:"unique_quot_evals,omitempty"`   // v4 / v5
	UniqueQuotEvals4 []Ext4Elem          `json:"unique_quot_evals_4,omitempty"` // v6 (F_{p^4})
	QuotBatchProof   VecMerkleBatchProof `json:"quot_batch_proof,omitempty"`    // v4 / v5 / v6
	FRI              *FRIProof           `json:"fri"`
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

// Prove generates a transparent zk-STARK v6 proof over F_{p^4} at rho=1/16
// (68 FRI queries + 16-bit PoW = ~130b pure query / ~146b proven classical Johnson / ~73b QROM query-grinding, >160b commit/ALI) for air and trace.
func Prove(air AIR, trace [][]Elem) (*Proof, error) {
	return proveV6(air, trace)
}

// ProveLegacyV5 generates a legacy v5 64-query F_{p^2} zk-STARK proof ("STK\x05")
// retained for rolling-upgrade & cross-version backward-compatibility verification tests.
func ProveLegacyV5(air AIR, trace [][]Elem) (*Proof, error) {
	return proveWithVersion(air, trace, STARKProofVersionV5)
}

// ProveLegacyV4 generates a legacy v4 56-query compact zk-STARK proof ("STK\x04")
// retained for rolling-upgrade & cross-version backward-compatibility verification tests.
func ProveLegacyV4(air AIR, trace [][]Elem) (*Proof, error) {
	return proveWithVersion(air, trace, STARKProofVersionV4)
}

// ProveLegacyV3 generates a legacy v3 128-bit zk-STARK proof (2-to-1 FRI + per-query paths)
// retained for cross-version backward-compatibility verification tests.
func ProveLegacyV3(air AIR, trace [][]Elem) (*Proof, error) {
	return proveWithVersion(air, trace, 0)
}

func proveWithVersion(air AIR, trace [][]Elem, version uint8) (*Proof, error) {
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
	blindingDeg := zkBlindingDegreeForHeight(n)
	zkPolyLen := n + blindingDeg
	if zkPolyLen >= ldeSize {
		return nil, errors.New("trace height too small for ZK blinding")
	}
	// Pre-draw ZK blinding randomness upfront so parallel LDE workers have zero CSPRNG contention.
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

	// Fetch (or compute once & cache) LDE-evaluated periodic public columns.
	periodicLDE, err := getPeriodicLDE(air, shift, ldeSize)
	if err != nil {
		return nil, err
	}

	// 2. Commit to blinded trace LDE rows via parallel zero-alloc SHA3-256 Merkle tree.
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

	// 4. Evaluate quotient polynomial Q(x_i) in parallel using zero-alloc base-field fast path when available!
	quotEvals := make([]ExtElem, ldeSize)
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
				transSum := ExtZero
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
					invBDenoms := BatchInv(bDenoms)
					for bIdx, bc := range boundaries {
						diff := currB[bc.Col].Sub(bc.Value)
						if diff != 0 {
							qVal = qVal.Add(gammaPows[numTrans+bIdx].Scale(diff.Mul(invBDenoms[bIdx])))
						}
					}
				}
				quotEvals[i] = qVal
			}
			return
		}

		curr := make([]ExtElem, width)
		next := make([]ExtElem, width)
		per := make([]ExtElem, len(periodicLDE))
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

	// Verify quotient polynomial has degree < 4*N (exact divisibility self-check!).
	quotCoeffs := CosetInterpolateExt(quotEvals, shift)
	maxQuotDeg := DefaultQuotientDegreeFactor * n
	for i := maxQuotDeg; i < len(quotCoeffs); i++ {
		if !quotCoeffs[i].IsZero() {
			return nil, fmt.Errorf("AIR constraint violation: quotient polynomial did not divide cleanly (non-zero coeff at %d)", i)
		}
	}
	quotCoeffs = quotCoeffs[:maxQuotDeg]

	// 5. Commit to Q(x) evaluations on D via parallel zero-alloc Merkle builder.
	quotTree := BuildVecMerkleTreeFunc(ldeSize, func(i int, h *sha3.SHA3) [32]byte {
		b := quotEvals[i].Bytes()
		return hashMerkleLeafReuse(h, b[:])
	})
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

	// 7. Build DEEP composition polynomial F_deep(x) of degree < 4*N on D (parallelized!).
	delta := tr.SqueezeExt("deep.delta")
	deltaPows := make([]ExtElem, 2*width+1)
	dp := ExtOne
	for i := range deltaPows {
		deltaPows[i] = dp
		dp = dp.Mul(delta)
	}
	// Precompute constant OOD terms so inner loop only uses 2 base muls (Scale) per column!
	oodConstZ := ExtZero
	oodConstZNext := ExtZero
	for c := 0; c < width; c++ {
		oodConstZ = oodConstZ.Add(deltaPows[c].Mul(oodCurr[c]))
		oodConstZNext = oodConstZNext.Add(deltaPows[width+c].Mul(oodNext[c]))
	}
	oodConstZ = oodConstZ.Add(deltaPows[2*width].Mul(oodQuot))

	deepEvals := make([]ExtElem, ldeSize)
	evalDeepRange := func(lo, hi int) {
		cnt := hi - lo
		diffZ := make([]ExtElem, cnt)
		diffZNext := make([]ExtElem, cnt)
		for k := 0; k < cnt; k++ {
			xExt := FromBase(xs[lo+k])
			diffZ[k] = xExt.Sub(z)
			diffZNext[k] = xExt.Sub(zNext)
		}
		invDiffZ := BatchInvExt(diffZ)
		invDiffZNext := BatchInvExt(diffZNext)

		for k := 0; k < cnt; k++ {
			i := lo + k
			sumZ := ExtZero
			sumZNext := ExtZero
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

	// 8 & 9. Run FRI + attach Merkle openings (compact v4 vs legacy v3).
	if version == STARKProofVersionV5 || version == STARKProofVersionV4 {
		numQueries := DefaultNumQueries
		if version == STARKProofVersionV4 {
			numQueries = LegacyV4NumQueries
		}
		friProof, queryIndices, err := ProveFRIv4(deepEvals, shift, rateInv, numQueries, tr)
		if err != nil {
			return nil, fmt.Errorf("ProveFRIv4: %w", err)
		}
		friProof.Version = version
		uniqueIdxs := UniqueSortedInts(queryIndices)
		uniqueRows := make([][]Elem, len(uniqueIdxs))
		uniqueQuots := make([]ExtElem, len(uniqueIdxs))
		for u, idx := range uniqueIdxs {
			row := make([]Elem, width)
			for c := 0; c < width; c++ {
				row[c] = traceLDE[c][idx]
			}
			uniqueRows[u] = row
			uniqueQuots[u] = quotEvals[idx]
		}
		return &Proof{
			Version:         version,
			TraceHeight:     n,
			TraceWidth:      width,
			TraceRoot:       traceRoot,
			QuotientRoot:    quotRoot,
			OodCurr:         oodCurr,
			OodNext:         oodNext,
			OodQuot:         oodQuot,
			UniqueTraceRows: uniqueRows,
			TraceBatchProof: traceTree.OpenBatch(uniqueIdxs),
			UniqueQuotEvals: uniqueQuots,
			QuotBatchProof:  quotTree.OpenBatch(uniqueIdxs),
			FRI:             friProof,
		}, nil
	}

	friProof, queryIndices, err := ProveFRI(deepEvals, shift, rateInv, LegacyV4NumQueries, tr)
	if err != nil {
		return nil, fmt.Errorf("ProveFRI: %w", err)
	}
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
	if proof.Version == STARKProofVersionV6 {
		return verifyV6(air, proof)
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
	periodicPolys, err := getPeriodicPolys(air)
	if err != nil {
		return err
	}
	perAtZ := make([]ExtElem, len(periodicPolys))
	for pIdx, pc := range periodicPolys {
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

	// 3 & 4. Verify FRI + Merkle openings & DEEP consistency (v5 / v4 compact OR legacy v3).
	if proof.Version != proof.FRI.Version {
		return fmt.Errorf("STARK proof version mismatch: proof=%d fri=%d", proof.Version, proof.FRI.Version)
	}
	if proof.Version == STARKProofVersionV5 || proof.Version == STARKProofVersionV4 {
		numQueries := DefaultNumQueries
		if proof.Version == STARKProofVersionV4 {
			numQueries = LegacyV4NumQueries
		}
		queryIndices, friInitEvals, err := VerifyFRIv4(proof.FRI, ldeSize, shift, rateInv, numQueries, tr)
		if err != nil {
			return fmt.Errorf("VerifyFRIv4 failed: %w", err)
		}
		uniqueIdxs := UniqueSortedInts(queryIndices)
		if len(proof.UniqueTraceRows) != len(uniqueIdxs) || len(proof.UniqueQuotEvals) != len(uniqueIdxs) {
			return errors.New("v4 unique query opening count mismatch")
		}

		h := sha3.New256()
		var scratch [256]byte
		traceLeafHashes := make([][32]byte, len(uniqueIdxs))
		quotLeafHashes := make([][32]byte, len(uniqueIdxs))
		diffZ := make([]ExtElem, len(uniqueIdxs))
		diffZNext := make([]ExtElem, len(uniqueIdxs))
		idxToUnique := make(map[int]int, len(uniqueIdxs))

		for u, idx := range uniqueIdxs {
			row := proof.UniqueTraceRows[u]
			if len(row) != width {
				return fmt.Errorf("v4 unique query %d trace row width mismatch", u)
			}
			traceLeafHashes[u] = HashElemRowReuse(h, row, scratch[:])
			qb := proof.UniqueQuotEvals[u].Bytes()
			quotLeafHashes[u] = hashMerkleLeafReuse(h, qb[:])
			x := FromBase(shift.Mul(eta.Pow(uint64(idx))))
			diffZ[u] = x.Sub(z)
			diffZNext[u] = x.Sub(zNext)
			idxToUnique[idx] = u
		}
		if err := VerifyVecMerkleBatchProof(proof.TraceRoot, ldeSize, uniqueIdxs, traceLeafHashes, proof.TraceBatchProof); err != nil {
			return fmt.Errorf("v4 trace batch merkle proof invalid: %w", err)
		}
		if err := VerifyVecMerkleBatchProof(proof.QuotientRoot, ldeSize, uniqueIdxs, quotLeafHashes, proof.QuotBatchProof); err != nil {
			return fmt.Errorf("v4 quotient batch merkle proof invalid: %w", err)
		}

		invDiffZ := BatchInvExt(diffZ)
		invDiffZNext := BatchInvExt(diffZNext)
		expectedDeepByUnique := make([]ExtElem, len(uniqueIdxs))
		for u := range uniqueIdxs {
			row := proof.UniqueTraceRows[u]
			sumZ := ExtZero
			sumZNext := ExtZero
			for c := 0; c < width; c++ {
				tVal := FromBase(row[c])
				sumZ = sumZ.Add(deltaPows[c].Mul(tVal.Sub(proof.OodCurr[c])))
				sumZNext = sumZNext.Add(deltaPows[width+c].Mul(tVal.Sub(proof.OodNext[c])))
			}
			sumZ = sumZ.Add(deltaPows[2*width].Mul(proof.UniqueQuotEvals[u].Sub(proof.OodQuot)))
			expectedDeepByUnique[u] = sumZ.Mul(invDiffZ[u]).Add(sumZNext.Mul(invDiffZNext[u]))
		}
		for q, idx := range queryIndices {
			if expectedDeepByUnique[idxToUnique[idx]] != friInitEvals[q] {
				return fmt.Errorf("v4 query %d DEEP composition mismatch with FRI layer 0", q)
			}
		}
		return nil
	}
	if proof.Version != 0 {
		return fmt.Errorf("unsupported STARK proof version: %d", proof.Version)
	}

	// Legacy v3 verification path (100% backward compatible with existing on-chain blocks).
	queryIndices, friInitEvals, err := VerifyFRI(proof.FRI, ldeSize, shift, rateInv, LegacyV4NumQueries, tr)
	if err != nil {
		return fmt.Errorf("VerifyFRI failed: %w", err)
	}
	if len(proof.Openings) != len(queryIndices) {
		return errors.New("query opening count mismatch")
	}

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

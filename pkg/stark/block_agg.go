package stark

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// MaxBlockAggTxs caps transactions folded by a single BlockAggAIR STARK proof
	// so verifier memory & CPU stay strictly bounded against crafted block headers.
	MaxBlockAggTxs = 1024

	// MaxBlockAggV1Txs preserves 100% wire compatibility with BlockAggAIR v1 (56-bit
	// 28-step fee range proofs) up to 255 transactions per block, where the worst-case
	// field sum 255*(2^56-1) = 1.837e19 < 1.844e19 = ModP cannot wrap Goldilocks F_p.
	MaxBlockAggV1Txs = 255

	// MaxBlockAggFeeBits / MaxBlockAggFee cap individual transaction fees and aggregated block TotalFees
	// at < 2^52 for large blocks (256..1024 txs, BlockAggAIR v2) so even MaxBlockAggTxs (1024) txs
	// summing fees in F_p can reach at most 1024*(2^52-1) < 2^62 << ModP, mathematically preventing wraparound!
	MaxBlockAggFeeBits = 52
	MaxBlockAggFee     uint64 = (1 << MaxBlockAggFeeBits) - 1

	// Each aggregated transaction occupies exactly 32 trace rows:
	//   row base+0             : Absorb colFee into S[0] & txCore[0..3] into S[4..7]; reset fee Acc.
	//   row base+0..+(steps-1) : 28 steps (v1 <=255 txs: 56-bit) or 26 steps (v2 >=256 txs: 52-bit) range proof.
	//   row base+1..+30        : 30-round Poseidon-Goldilocks hash-chain permutation -> accStmt_{i+1} at base+31.
	//   row base+steps         : Bind colFee == colAcc & add colFee to colFeeSum.
	//   row base+31            : Copy S[0..3] -> next tx's row base+32 (or pin BlockStmtRoot on last tx).
	blockAggTxRows      = 32
	blockAggV1FeeSteps  = 28 // 28 * 2 bits = 56 bits (MaxShieldedValueBits)
	blockAggV2FeeSteps  = 26 // 26 * 2 bits = 52 bits (MaxBlockAggFeeBits)

	// BlockAggAIR trace columns (21 columns total).
	baColS0     = 0  // S[0..7] : Poseidon state (cols 0..7)
	baColY0     = 8  // Y[0..7] : S-box aux cubes (cols 8..15)
	baColBit0   = 16 // Low binary bit of 2-bit limb
	baColBit1   = 17 // High binary bit of 2-bit limb
	baColAcc    = 18 // 56-bit (v1) or 52-bit (v2) fee reconstruction accumulator
	baColFee    = 19 // Held per-tx fee (absorbed at base+0, range-bound at base+steps)
	baColFeeSum = 20 // Running block fee sum (0 -> TotalFees)
	baColCount  = 21

	// BlockAggAIR periodic selector columns (18 columns total).
	baPerIsFull     = 0
	baPerIsPartial  = 1
	baPerRC0        = 2 // RC[0..7] (cols 2..9)
	baPerAbsorb     = 10
	baPerHoldS03    = 11
	baPerResetAcc   = 12
	baPerFeeStep    = 13
	baPerHoldFee    = 14
	baPerBindFee    = 15
	baPerHoldFeeSum = 16
	baPerAddFee     = 17
	baPerCount      = 18

	// Number of algebraic transition constraints in BlockAggAIR.
	baNumTransitions = 25
)

// BlockAggSeedDigest is the canonical domain-separated initial state for the
// Phase 10.3 block-level Poseidon statement folding chain.
var BlockAggSeedDigest = DigestFromBytes("pqpay.block.agg.seed.v1")

// BlockAggPublicInputs contains the constant-size O(1) public header commitment
// attested by a Phase 10.3 128-bit Goldilocks BlockAggAIR zk-STARK proof.
type BlockAggPublicInputs struct {
	BlockHeight   uint64   `json:"block_height"`
	TxCount       uint32   `json:"tx_count"`
	TotalFees     uint64   `json:"total_fees"`
	ParentRoot    Digest   `json:"parent_root"`
	NewRoot       Digest   `json:"new_root"`
	WitnessRoot   [32]byte `json:"witness_root"`
	BlockStmtRoot Digest   `json:"block_stmt_root"`
}

func blockAggFeeBounds(txCount int) (steps int, bits int, maxFee uint64, airName string, cachePrefix string) {
	if txCount <= MaxBlockAggV1Txs {
		return blockAggV1FeeSteps, MaxShieldedValueBits, MaxShieldedValue, "pqpay.block.agg.stark.v1", "block.agg.v1"
	}
	return blockAggV2FeeSteps, MaxBlockAggFeeBits, MaxBlockAggFee, "pqpay.block.agg.stark.v2", "block.agg.v2"
}

// ComputeBlockStmtRoot deterministically computes the canonical Poseidon folding root
// over an ordered block of transaction statement digests and fees.
func ComputeBlockStmtRoot(txStatements []Digest, txFees []uint64) (Digest, uint64, error) {
	if len(txStatements) == 0 || len(txStatements) != len(txFees) {
		return Digest{}, 0, errors.New("tx statements and fees must be non-empty and equal length")
	}
	if len(txStatements) > MaxBlockAggTxs {
		return Digest{}, 0, fmt.Errorf("tx count %d exceeds MaxBlockAggTxs (%d)", len(txStatements), MaxBlockAggTxs)
	}
	_, feeBits, maxFee, _, _ := blockAggFeeBounds(len(txStatements))
	acc := BlockAggSeedDigest
	var totalFees uint64
	for i, stmt := range txStatements {
		fee := txFees[i]
		if fee > maxFee {
			return Digest{}, 0, fmt.Errorf("tx %d fee %d exceeds %d-bit BlockAgg range bound", i, fee, feeBits)
		}
		if totalFees+fee < totalFees || totalFees+fee > maxFee {
			return Digest{}, 0, fmt.Errorf("block total fees exceed %d-bit BlockAgg range bound at tx %d", feeBits, i)
		}
		totalFees += fee

		var state [PoseidonWidth]Elem
		state[0] = acc[0].Add(NewElem(fee))
		state[1] = acc[1]
		state[2] = acc[2]
		state[3] = acc[3]
		state[4] = stmt[0]
		state[5] = stmt[1]
		state[6] = stmt[2]
		state[7] = stmt[3]
		state = PoseidonPermute(state)
		acc = Digest{state[0], state[1], state[2], state[3]}
	}
	return acc, totalFees, nil
}

// BlockAggAIR implements stark.AIR for Phase 10.3 constant-size block-level aggregation:
// proves exact Poseidon statement-chain folding into BlockStmtRoot, non-negative per-tx
// fee range bounds (56-bit v1 for <=255 txs, 52-bit v2 for 256..1024 txs), exact TotalFees
// conservation, and Fiat-Shamir binding to (BlockHeight, ParentRoot, NewRoot, WitnessRoot)
// at exact 128-bit PQ soundness.
type BlockAggAIR struct {
	Public      BlockAggPublicInputs
	height      int
	feeSteps    int
	feeBits     int
	airName     string
	cachePrefix string
}

// NewBlockAggAIR constructs the BlockAggAIR geometry from constant-size public inputs.
func NewBlockAggAIR(pub BlockAggPublicInputs) (*BlockAggAIR, error) {
	if pub.TxCount == 0 || pub.TxCount > MaxBlockAggTxs {
		return nil, fmt.Errorf("invalid BlockAgg TxCount %d (must be 1..%d)", pub.TxCount, MaxBlockAggTxs)
	}
	feeSteps, feeBits, maxFee, airName, cachePrefix := blockAggFeeBounds(int(pub.TxCount))
	if pub.TotalFees > maxFee {
		return nil, fmt.Errorf("BlockAgg TotalFees exceeds %d-bit range bound", feeBits)
	}
	usedRows := int(pub.TxCount) * blockAggTxRows
	height := 256
	for height < usedRows {
		height <<= 1
	}
	return &BlockAggAIR{
		Public:      pub,
		height:      height,
		feeSteps:    feeSteps,
		feeBits:     feeBits,
		airName:     airName,
		cachePrefix: cachePrefix,
	}, nil
}

func (a *BlockAggAIR) Name() string                  { return a.airName }
func (a *BlockAggAIR) TraceWidth() int               { return baColCount }
func (a *BlockAggAIR) TraceHeight() int              { return a.height }
func (a *BlockAggAIR) NumTransitionConstraints() int { return baNumTransitions }
func (a *BlockAggAIR) PeriodicCacheKey() string {
	return fmt.Sprintf("%s:%d:%d", a.cachePrefix, a.height, a.Public.TxCount)
}

func (a *BlockAggAIR) PublicInputsBytes() []byte {
	buf := make([]byte, 0, 8+4+8+32*4)
	var tmp [8]byte
	binary.LittleEndian.PutUint64(tmp[:], a.Public.BlockHeight)
	buf = append(buf, tmp[:]...)
	binary.LittleEndian.PutUint32(tmp[:4], a.Public.TxCount)
	buf = append(buf, tmp[:4]...)
	binary.LittleEndian.PutUint64(tmp[:], a.Public.TotalFees)
	buf = append(buf, tmp[:]...)
	pr := a.Public.ParentRoot.Bytes()
	nr := a.Public.NewRoot.Bytes()
	sr := a.Public.BlockStmtRoot.Bytes()
	buf = append(buf, pr[:]...)
	buf = append(buf, nr[:]...)
	buf = append(buf, a.Public.WitnessRoot[:]...)
	buf = append(buf, sr[:]...)
	return buf
}

func (a *BlockAggAIR) BoundaryConstraints() []BoundaryConstraint {
	lastStmtRow := int(a.Public.TxCount)*blockAggTxRows - 1
	bcs := make([]BoundaryConstraint, 0, 10)
	// Row 0: seed Poseidon accumulator & zero fee sum.
	for j := 0; j < 4; j++ {
		bcs = append(bcs, BoundaryConstraint{Col: baColS0 + j, Row: 0, Value: BlockAggSeedDigest[j]})
	}
	bcs = append(bcs, BoundaryConstraint{Col: baColFeeSum, Row: 0, Value: Zero})
	// Final tx output row: folded Poseidon accumulator == BlockStmtRoot.
	for j := 0; j < 4; j++ {
		bcs = append(bcs, BoundaryConstraint{Col: baColS0 + j, Row: lastStmtRow, Value: a.Public.BlockStmtRoot[j]})
	}
	// Final trace row: accumulated block fee sum == TotalFees.
	bcs = append(bcs, BoundaryConstraint{Col: baColFeeSum, Row: a.height - 1, Value: NewElem(a.Public.TotalFees)})
	return bcs
}

func (a *BlockAggAIR) PeriodicColumns() [][]Elem {
	n := a.height
	cols := make([][]Elem, baPerCount)
	for i := range cols {
		cols[i] = make([]Elem, n)
	}
	for r := 0; r < n-1; r++ {
		cols[baPerHoldFeeSum][r] = One
	}

	txCount := int(a.Public.TxCount)
	for t := 0; t < txCount; t++ {
		base := t * blockAggTxRows
		cols[baPerAbsorb][base] = One
		cols[baPerResetAcc][base] = One

		for r := 0; r < a.feeSteps; r++ {
			cols[baPerFeeStep][base+r] = One
			cols[baPerHoldFee][base+r] = One
		}
		cols[baPerBindFee][base+a.feeSteps] = One
		cols[baPerAddFee][base+a.feeSteps] = One
		cols[baPerHoldFeeSum][base+a.feeSteps] = Zero

		// 30-round Poseidon block occupies rows [base+1 .. base+30] -> output at base+31.
		for r := 0; r < PoseidonTotalRounds; r++ {
			row := base + 1 + r
			isFull := r < PoseidonHalfFullRounds || r >= PoseidonHalfFullRounds+PoseidonPartialRounds
			if isFull {
				cols[baPerIsFull][row] = One
			} else {
				cols[baPerIsPartial][row] = One
			}
			for j := 0; j < PoseidonWidth; j++ {
				cols[baPerRC0+j][row] = PoseidonRC[r][j]
			}
		}

		// Carry folded digest S[0..3] from base+31 to next tx's base+32.
		if t+1 < txCount {
			cols[baPerHoldS03][base+31] = One
		}
	}
	return cols
}

func (a *BlockAggAIR) EvalTransitions(curr, next, p []ExtElem) []ExtElem {
	out := make([]ExtElem, baNumTransitions)
	idx := 0

	isFull := p[baPerIsFull]
	isPartial := p[baPerIsPartial]
	activePoseidon := isFull.Add(isPartial)

	// 1. Binary bit constraints for 2-bit/row fee decomposition (indices 0..1).
	b0 := curr[baColBit0]
	b1 := curr[baColBit1]
	out[idx] = b0.Mul(b0.Sub(ExtOne))
	idx++
	out[idx] = b1.Mul(b1.Sub(ExtOne))
	idx++

	// 2. Poseidon S-box auxiliary cube constraints: Y[j] == (S[j] + RC[j])^3 (indices 2..9).
	var x [PoseidonWidth]ExtElem
	for j := 0; j < PoseidonWidth; j++ {
		x[j] = curr[baColS0+j].Add(p[baPerRC0+j])
	}
	x0Cube := x[0].Square().Mul(x[0])
	out[idx] = activePoseidon.Mul(curr[baColY0].Sub(x0Cube))
	idx++
	for j := 1; j < PoseidonWidth; j++ {
		xjCube := x[j].Square().Mul(x[j])
		out[idx] = isFull.Mul(curr[baColY0+j].Sub(xjCube))
		idx++
	}

	// 3. Poseidon MDS state transition constraints (indices 10..17).
	var sbFull [PoseidonWidth]ExtElem
	for c := 0; c < PoseidonWidth; c++ {
		sbFull[c] = curr[baColY0+c].Square().Mul(x[c])
	}
	for r := 0; r < PoseidonWidth; r++ {
		fullSum := ExtZero
		partSum := sbFull[0].Scale(PoseidonMDS[r][0])
		for c := 0; c < PoseidonWidth; c++ {
			fullSum = fullSum.Add(sbFull[c].Scale(PoseidonMDS[r][c]))
			if c > 0 {
				partSum = partSum.Add(x[c].Scale(PoseidonMDS[r][c]))
			}
		}
		out[idx] = isFull.Mul(next[baColS0+r].Sub(fullSum)).Add(isPartial.Mul(next[baColS0+r].Sub(partSum)))
		idx++
	}

	// 4. Fee accumulator: reset at base+0, Acc' = 4*Acc + 2*Bit1 + Bit0 on base+0..+(feeSteps-1) (index 18).
	two := FromBase(Elem(2))
	four := FromBase(Elem(4))
	accCurr := curr[baColAcc]
	accNext := next[baColAcc]
	out[idx] = p[baPerResetAcc].Mul(accCurr).
		Add(p[baPerFeeStep].Mul(accNext.Sub(accCurr.Mul(four)).Sub(b1.Mul(two)).Sub(b0)))
	idx++

	// 5. Held per-tx fee binding: Fee' == Fee on base+0..+(feeSteps-1), Fee == Acc at base+feeSteps (index 19).
	feeCurr := curr[baColFee]
	feeNext := next[baColFee]
	out[idx] = p[baPerHoldFee].Mul(feeNext.Sub(feeCurr)).
		Add(p[baPerBindFee].Mul(feeCurr.Sub(accCurr)))
	idx++

	// 6. Running block fee sum conservation: FeeSum' == FeeSum (+ Fee at base+feeSteps) (index 20).
	feeSumDiff := next[baColFeeSum].Sub(curr[baColFeeSum])
	out[idx] = p[baPerHoldFeeSum].Mul(feeSumDiff).
		Add(p[baPerAddFee].Mul(feeSumDiff.Sub(feeCurr)))
	idx++

	// 7. Sponge absorb & carry wiring on S[0..3] (indices 21..24).
	for j := 0; j < 4; j++ {
		sDiff := next[baColS0+j].Sub(curr[baColS0+j])
		if j == 0 {
			out[idx] = p[baPerAbsorb].Mul(sDiff.Sub(feeCurr)).Add(p[baPerHoldS03].Mul(sDiff))
		} else {
			out[idx] = p[baPerAbsorb].Add(p[baPerHoldS03]).Mul(sDiff)
		}
		idx++
	}

	return out
}

// EvalTransitionsBase evaluates all 25 BlockAggAIR transition constraints directly in F_p
// with zero heap allocations for fast multi-core quotient construction.
func (a *BlockAggAIR) EvalTransitionsBase(curr, next, p, out []Elem) {
	isFull := p[baPerIsFull]
	isPartial := p[baPerIsPartial]
	activePoseidon := isFull.Add(isPartial)

	b0 := curr[baColBit0]
	b1 := curr[baColBit1]
	out[0] = b0.Mul(b0.Sub(One))
	out[1] = b1.Mul(b1.Sub(One))

	var x [PoseidonWidth]Elem
	for j := 0; j < PoseidonWidth; j++ {
		x[j] = curr[baColS0+j].Add(p[baPerRC0+j])
	}
	x0Cube := x[0].Square().Mul(x[0])
	out[2] = activePoseidon.Mul(curr[baColY0].Sub(x0Cube))
	for j := 1; j < PoseidonWidth; j++ {
		xjCube := x[j].Square().Mul(x[j])
		out[2+j] = isFull.Mul(curr[baColY0+j].Sub(xjCube))
	}

	var sbFull [PoseidonWidth]Elem
	for c := 0; c < PoseidonWidth; c++ {
		sbFull[c] = curr[baColY0+c].Square().Mul(x[c])
	}
	for r := 0; r < PoseidonWidth; r++ {
		fullSum := Zero
		partSum := sbFull[0].Mul(PoseidonMDS[r][0])
		for c := 0; c < PoseidonWidth; c++ {
			fullSum = fullSum.Add(sbFull[c].Mul(PoseidonMDS[r][c]))
			if c > 0 {
				partSum = partSum.Add(x[c].Mul(PoseidonMDS[r][c]))
			}
		}
		out[10+r] = isFull.Mul(next[baColS0+r].Sub(fullSum)).Add(isPartial.Mul(next[baColS0+r].Sub(partSum)))
	}

	accCurr := curr[baColAcc]
	accNext := next[baColAcc]
	out[18] = p[baPerResetAcc].Mul(accCurr).
		Add(p[baPerFeeStep].Mul(accNext.Sub(accCurr.Mul(Elem(4))).Sub(b1.Mul(Elem(2))).Sub(b0)))

	feeCurr := curr[baColFee]
	feeNext := next[baColFee]
	out[19] = p[baPerHoldFee].Mul(feeNext.Sub(feeCurr)).
		Add(p[baPerBindFee].Mul(feeCurr.Sub(accCurr)))

	feeSumDiff := next[baColFeeSum].Sub(curr[baColFeeSum])
	out[20] = p[baPerHoldFeeSum].Mul(feeSumDiff).
		Add(p[baPerAddFee].Mul(feeSumDiff.Sub(feeCurr)))

	for j := 0; j < 4; j++ {
		sDiff := next[baColS0+j].Sub(curr[baColS0+j])
		if j == 0 {
			out[21+j] = p[baPerAbsorb].Mul(sDiff.Sub(feeCurr)).Add(p[baPerHoldS03].Mul(sDiff))
		} else {
			out[21+j] = p[baPerAbsorb].Add(p[baPerHoldS03]).Mul(sDiff)
		}
	}
}

// EvalTransitionsExt4 evaluates all 25 BlockAggAIR transition constraints over F_{p^4}
// for STARK v6 out-of-domain verification.
func (a *BlockAggAIR) EvalTransitionsExt4(curr, next, p []Ext4Elem) []Ext4Elem {
	out := make([]Ext4Elem, baNumTransitions)
	idx := 0

	isFull := p[baPerIsFull]
	isPartial := p[baPerIsPartial]
	activePoseidon := isFull.Add(isPartial)

	b0 := curr[baColBit0]
	b1 := curr[baColBit1]
	out[idx] = b0.Mul(b0.Sub(Ext4One))
	idx++
	out[idx] = b1.Mul(b1.Sub(Ext4One))
	idx++

	var x [PoseidonWidth]Ext4Elem
	for j := 0; j < PoseidonWidth; j++ {
		x[j] = curr[baColS0+j].Add(p[baPerRC0+j])
	}
	x0Cube := x[0].Square().Mul(x[0])
	out[idx] = activePoseidon.Mul(curr[baColY0].Sub(x0Cube))
	idx++
	for j := 1; j < PoseidonWidth; j++ {
		xjCube := x[j].Square().Mul(x[j])
		out[idx] = isFull.Mul(curr[baColY0+j].Sub(xjCube))
		idx++
	}

	var sbFull [PoseidonWidth]Ext4Elem
	for c := 0; c < PoseidonWidth; c++ {
		sbFull[c] = curr[baColY0+c].Square().Mul(x[c])
	}
	for r := 0; r < PoseidonWidth; r++ {
		fullSum := Ext4Zero
		partSum := sbFull[0].Scale(PoseidonMDS[r][0])
		for c := 0; c < PoseidonWidth; c++ {
			fullSum = fullSum.Add(sbFull[c].Scale(PoseidonMDS[r][c]))
			if c > 0 {
				partSum = partSum.Add(x[c].Scale(PoseidonMDS[r][c]))
			}
		}
		out[idx] = isFull.Mul(next[baColS0+r].Sub(fullSum)).Add(isPartial.Mul(next[baColS0+r].Sub(partSum)))
		idx++
	}

	two := FromBase4(Elem(2))
	four := FromBase4(Elem(4))
	accCurr := curr[baColAcc]
	accNext := next[baColAcc]
	out[idx] = p[baPerResetAcc].Mul(accCurr).
		Add(p[baPerFeeStep].Mul(accNext.Sub(accCurr.Mul(four)).Sub(b1.Mul(two)).Sub(b0)))
	idx++

	feeCurr := curr[baColFee]
	feeNext := next[baColFee]
	out[idx] = p[baPerHoldFee].Mul(feeNext.Sub(feeCurr)).
		Add(p[baPerBindFee].Mul(feeCurr.Sub(accCurr)))
	idx++

	feeSumDiff := next[baColFeeSum].Sub(curr[baColFeeSum])
	out[idx] = p[baPerHoldFeeSum].Mul(feeSumDiff).
		Add(p[baPerAddFee].Mul(feeSumDiff.Sub(feeCurr)))
	idx++

	for j := 0; j < 4; j++ {
		sDiff := next[baColS0+j].Sub(curr[baColS0+j])
		if j == 0 {
			out[idx] = p[baPerAbsorb].Mul(sDiff.Sub(feeCurr)).Add(p[baPerHoldS03].Mul(sDiff))
		} else {
			out[idx] = p[baPerAbsorb].Add(p[baPerHoldS03]).Mul(sDiff)
		}
		idx++
	}
	return out
}

func fillBlockAggPoseidon(trace [][]Elem, startRow int, init [PoseidonWidth]Elem) [PoseidonWidth]Elem {
	state := init
	for r := 0; r < PoseidonTotalRounds; r++ {
		row := startRow + r
		isFull := r < PoseidonHalfFullRounds || r >= PoseidonHalfFullRounds+PoseidonPartialRounds
		for j := 0; j < PoseidonWidth; j++ {
			trace[baColS0+j][row] = state[j]
		}
		var x [PoseidonWidth]Elem
		var y [PoseidonWidth]Elem
		for j := 0; j < PoseidonWidth; j++ {
			x[j] = state[j].Add(PoseidonRC[r][j])
			y[j] = x[j].Square().Mul(x[j])
			if isFull || j == 0 {
				trace[baColY0+j][row] = y[j]
			}
		}
		var sb [PoseidonWidth]Elem
		sb[0] = y[0].Square().Mul(x[0])
		if isFull {
			for j := 1; j < PoseidonWidth; j++ {
				sb[j] = y[j].Square().Mul(x[j])
			}
		} else {
			for j := 1; j < PoseidonWidth; j++ {
				sb[j] = x[j]
			}
		}
		var next [PoseidonWidth]Elem
		for mr := 0; mr < PoseidonWidth; mr++ {
			acc := Zero
			for mc := 0; mc < PoseidonWidth; mc++ {
				acc = acc.Add(PoseidonMDS[mr][mc].Mul(sb[mc]))
			}
			next[mr] = acc
		}
		state = next
	}
	endRow := startRow + PoseidonTotalRounds
	for j := 0; j < PoseidonWidth; j++ {
		trace[baColS0+j][endRow] = state[j]
	}
	return state
}

func buildBlockAggTrace(pub BlockAggPublicInputs, txStatements []Digest, txFees []uint64) (*BlockAggAIR, [][]Elem, error) {
	stmtRoot, totalFees, err := ComputeBlockStmtRoot(txStatements, txFees)
	if err != nil {
		return nil, nil, err
	}
	if int(pub.TxCount) != len(txStatements) {
		return nil, nil, fmt.Errorf("BlockAgg TxCount mismatch: pub=%d, stmts=%d", pub.TxCount, len(txStatements))
	}
	if pub.BlockStmtRoot != stmtRoot {
		return nil, nil, errors.New("BlockAgg BlockStmtRoot does not match tx statements")
	}
	if pub.TotalFees != totalFees {
		return nil, nil, errors.New("BlockAgg TotalFees does not match tx fee sum")
	}

	air, err := NewBlockAggAIR(pub)
	if err != nil {
		return nil, nil, err
	}
	n := air.TraceHeight()
	trace := make([][]Elem, baColCount)
	for c := range trace {
		trace[c] = make([]Elem, n)
	}

	accStmt := BlockAggSeedDigest
	var runningFee Elem

	for t, stmt := range txStatements {
		base := t * blockAggTxRows
		fee := txFees[t]
		feeElem := NewElem(fee)

		// Row base+0: place current accumulator digest in S[0..3] and fee in colFee.
		for j := 0; j < 4; j++ {
			trace[baColS0+j][base] = accStmt[j]
		}

		// Fill 2-bit/row fee decomposition (56-bit v1 or 52-bit v2) + held colFee.
		acc := Zero
		for r := 0; r < air.feeSteps; r++ {
			shift := uint(air.feeBits - 2*(r+1))
			limb := (fee >> shift) & 3
			b1 := Elem((limb >> 1) & 1)
			b0 := Elem(limb & 1)
			trace[baColBit0][base+r] = b0
			trace[baColBit1][base+r] = b1
			trace[baColAcc][base+r] = acc
			trace[baColFee][base+r] = feeElem
			acc = acc.Mul(Elem(4)).Add(b1.Mul(Elem(2))).Add(b0)
		}
		trace[baColAcc][base+air.feeSteps] = acc
		trace[baColFee][base+air.feeSteps] = feeElem

		// Fill running fee sum (constant until base+feeSteps, incremented at base+feeSteps+1..+31).
		for r := 0; r <= air.feeSteps; r++ {
			trace[baColFeeSum][base+r] = runningFee
		}
		runningFee = runningFee.Add(feeElem)
		for r := air.feeSteps + 1; r < blockAggTxRows; r++ {
			trace[baColFeeSum][base+r] = runningFee
		}

		// Row base+1..+31: Poseidon permutation over (accStmt[0]+fee, accStmt[1..3], stmt[0..3]).
		initState := [PoseidonWidth]Elem{
			accStmt[0].Add(feeElem), accStmt[1], accStmt[2], accStmt[3],
			stmt[0], stmt[1], stmt[2], stmt[3],
		}
		outState := fillBlockAggPoseidon(trace, base+1, initState)
		accStmt = Digest{outState[0], outState[1], outState[2], outState[3]}
	}

	// Hold final TotalFees across any trailing power-of-2 padding rows.
	for r := len(txStatements) * blockAggTxRows; r < n; r++ {
		trace[baColFeeSum][r] = runningFee
	}
	return air, trace, nil
}

// ProveBlockAgg generates a compact Grover-hardened PQ STARK v5 binary proof attesting that
// all txStatements & txFees in a finalized block fold faithfully to BlockStmtRoot and
// sum cleanly to TotalFees without ModP wraparound, bound cryptographically to
// (BlockHeight, ParentRoot, NewRoot, WitnessRoot).
func ProveBlockAgg(pub BlockAggPublicInputs, txStatements []Digest, txFees []uint64) ([]byte, error) {
	air, trace, err := buildBlockAggTrace(pub, txStatements, txFees)
	if err != nil {
		return nil, err
	}
	proof, err := Prove(air, trace)
	if err != nil {
		return nil, fmt.Errorf("STARK ProveBlockAgg: %w", err)
	}
	return proof.MarshalBinary()
}

// VerifyBlockAgg cryptographically verifies a compact 128-bit PQ STARK v4 block
// aggregation proof against constant-size BlockAggPublicInputs in O(log^2 N) time.
func VerifyBlockAgg(pub BlockAggPublicInputs, proofBytes []byte) error {
	if len(proofBytes) == 0 {
		return errors.New("empty block aggregation STARK proof")
	}
	air, err := NewBlockAggAIR(pub)
	if err != nil {
		return err
	}
	proof, err := UnmarshalProofBinary(proofBytes)
	if err != nil {
		return fmt.Errorf("decode block aggregation STARK: %w", err)
	}
	return Verify(air, proof)
}

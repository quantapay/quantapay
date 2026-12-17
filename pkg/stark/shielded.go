package stark

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// MaxShieldedValueBits restricts every hidden input/output amount to [0, 2^56),
	// making prime-field wraparound inflation mathematically impossible (2^56 << ModP).
	MaxShieldedValueBits = 56

	// MaxShieldedValue = 2^56 - 1 (~720 million PQP in atomic units, >34x the 21M cap).
	MaxShieldedValue uint64 = (1 << MaxShieldedValueBits) - 1

	// MaxShieldedSpends and MaxShieldedOutputs cap spends/outputs per transaction proof so that
	// sum(inputs) <= 64*(2^56-1) < 2^62 << ModP and sum(outputs)+TotalFee <= 65*(2^56-1) < 2^63 << ModP,
	// mathematically preventing Goldilocks ModP wraparound inflation across all valid STARKs.
	MaxShieldedSpends  = 64
	MaxShieldedOutputs = 64

	// Row geometry per spend & output gadget (aligned to clean 32-row Poseidon blocks,
	// parameterized dynamically by ZKTreeDepth = 32):
	// Spend gadget:
	//   [0..63]         : 56-bit value range proof + StealthOwner = Poseidon(SpendKey, SharedSecret)
	//   [64..95]        : NoteCommitment = Poseidon(v, 0, Blinding, StealthOwner) -> saved to Carry
	//   [95..1119]      : ZKTreeDepth (32) Merkle levels * 32 rows/level (each: 1 swap + 30 Poseidon + 1 copy)
	//   [1120..1183]    : 2-block Poseidon sponge Nullifier(SpendKey, NoteCommitment, leafIndex) -> out at 1181
	merkleStartOffset = 95
	merkleRootOffset  = merkleStartOffset + ZKTreeDepth*32 // 1119 at depth 32 (607 at depth 16)
	nfBlock1Start     = merkleRootOffset + 1               // 1120
	nfBlock2Wire      = merkleRootOffset + 31              // 1150
	nfBlock2Start     = merkleRootOffset + 32              // 1151
	nfOutOffset       = merkleRootOffset + 62              // 1181
	spendRows         = merkleRootOffset + 65              // 1184 (37 * 32)
	outputRows        = 96

	// Trace column layout (27 columns total).
	colS0    = 0  // S[0..7]   : Poseidon state (cols 0..7)
	colY0    = 8  // Y[0..7]   : S-box aux cubes (cols 8..15)
	colKey0  = 16 // Key[0..3] : Secret SpendKey (cols 16..19)
	colCar0  = 20 // Carry[0..3]: Saved NoteCommitment (cols 20..23)
	colBit   = 24 // Binary bit (value range bit or Merkle dir bit)
	colAcc   = 25 // 56-bit value accumulator or 32-bit leafIndex accumulator
	colBal   = 26 // Running shielded balance accumulator (0 -> PublicFee)
	colCount = 27

	// Periodic public selector column indices (26 periodic columns).
	perIsFull       = 0
	perIsPartial    = 1
	perRC0          = 2  // RC[0..7] (cols 2..9)
	perResetAcc     = 10
	perValStep      = 11
	perHoldAcc      = 12
	perMerkleSwap   = 13
	perMerklePow2   = 14 // merkleSwap * 2^lvl (pre-multiplied to keep degree <= 2!)
	perHoldBal      = 15
	perHoldKey      = 16
	perHoldCarry    = 17
	perCopyCmCarry  = 18
	perLoadKeyS03   = 19
	perHoldS03      = 20
	perWireSpendCm  = 21
	perWireOutCm    = 22
	perWireNf1      = 23
	perWireNf2      = 24
	perAssetTagZero = 25
	perCount        = 26
)

// ShieldedSpendWitness is the private prover input for one spent shielded note.
// NONE of these fields ever appear on-chain in Phase 2!
type ShieldedSpendWitness struct {
	SpendKey     Digest
	SharedSecret Digest
	Value        uint64
	Blinding     [2]Elem
	MerklePath   *PoseidonMerklePath
}

// ShieldedOutputWitness is the private prover input for one newly created shielded note.
// NONE of these fields ever appear on-chain in Phase 2!
type ShieldedOutputWitness struct {
	Value        uint64
	Blinding     [2]Elem
	StealthOwner Digest
}

// ShieldedPublicInputs contains ONLY what is publicly visible on-chain in Phase 2:
// NO amounts, NO blinding factors, NO SpendKeys, and NO spent Merkle leaf indices!
type ShieldedPublicInputs struct {
	AnchorRoots    []Digest `json:"anchor_roots"`    // One recent Merkle root per spend
	Nullifiers     []Digest `json:"nullifiers"`      // One deterministic nullifier per spend
	OutCommitments []Digest `json:"out_commitments"` // One Poseidon note commitment per output
	TotalFee       uint64   `json:"total_fee"`       // Public validator fee (sum of fees for batches)
	BindingDigest  [32]byte `json:"binding_digest"`  // Tx SigHash (binds STARK as Signature of Knowledge!)
}

// ShieldedAIR implements stark.AIR for full zero-knowledge shielded transactions
// and multi-tx aggregated block proofs.
type ShieldedAIR struct {
	Public ShieldedPublicInputs
	height int
}

// NewShieldedAIR constructs the AIR geometry from public inputs alone (used by both prover & verifier).
func NewShieldedAIR(pub ShieldedPublicInputs) (*ShieldedAIR, error) {
	if len(pub.AnchorRoots) == 0 || len(pub.AnchorRoots) != len(pub.Nullifiers) {
		return nil, errors.New("spends must be non-empty with matching anchor roots and nullifiers")
	}
	if len(pub.AnchorRoots) > MaxShieldedSpends {
		return nil, fmt.Errorf("spend count %d exceeds MaxShieldedSpends (%d)", len(pub.AnchorRoots), MaxShieldedSpends)
	}
	if len(pub.OutCommitments) == 0 {
		return nil, errors.New("outputs must be non-empty")
	}
	if len(pub.OutCommitments) > MaxShieldedOutputs {
		return nil, fmt.Errorf("output count %d exceeds MaxShieldedOutputs (%d)", len(pub.OutCommitments), MaxShieldedOutputs)
	}
	if pub.TotalFee > MaxShieldedValue {
		return nil, errors.New("fee exceeds 56-bit range bound")
	}
	usedRows := len(pub.AnchorRoots)*spendRows + len(pub.OutCommitments)*outputRows + 1
	height := 1
	for height < usedRows {
		height <<= 1
	}
	if height < 256 {
		height = 256
	}
	return &ShieldedAIR{Public: pub, height: height}, nil
}

func (a *ShieldedAIR) Name() string                  { return "pqpay.shielded.stark.v2" }
func (a *ShieldedAIR) TraceWidth() int               { return colCount }
func (a *ShieldedAIR) TraceHeight() int              { return a.height }
func (a *ShieldedAIR) NumTransitionConstraints() int { return 35 }
func (a *ShieldedAIR) PeriodicCacheKey() string {
	return fmt.Sprintf("shielded.v2:%d:%d:%d", a.height, len(a.Public.AnchorRoots), len(a.Public.OutCommitments))
}

func (a *ShieldedAIR) PublicInputsBytes() []byte {
	buf := make([]byte, 0, 32+8+4+4+(len(a.Public.AnchorRoots)+len(a.Public.Nullifiers)+len(a.Public.OutCommitments))*32)
	buf = append(buf, a.Public.BindingDigest[:]...)
	var tmp [8]byte
	binary.LittleEndian.PutUint64(tmp[:], a.Public.TotalFee)
	buf = append(buf, tmp[:]...)
	binary.LittleEndian.PutUint32(tmp[:4], uint32(len(a.Public.AnchorRoots)))
	buf = append(buf, tmp[:4]...)
	binary.LittleEndian.PutUint32(tmp[:4], uint32(len(a.Public.OutCommitments)))
	buf = append(buf, tmp[:4]...)
	for _, r := range a.Public.AnchorRoots {
		b := r.Bytes()
		buf = append(buf, b[:]...)
	}
	for _, nf := range a.Public.Nullifiers {
		b := nf.Bytes()
		buf = append(buf, b[:]...)
	}
	for _, cm := range a.Public.OutCommitments {
		b := cm.Bytes()
		buf = append(buf, b[:]...)
	}
	return buf
}

func (a *ShieldedAIR) BoundaryConstraints() []BoundaryConstraint {
	numSpends := len(a.Public.AnchorRoots)
	numOuts := len(a.Public.OutCommitments)
	bcs := make([]BoundaryConstraint, 0, 2+numSpends*8+numOuts*4)

	// Running balance starts at 0 and must end at exact public TotalFee.
	bcs = append(bcs,
		BoundaryConstraint{Col: colBal, Row: 0, Value: Zero},
		BoundaryConstraint{Col: colBal, Row: a.height - 1, Value: NewElem(a.Public.TotalFee)},
	)

	// Each spend pins:
	//   - S[4..7] at row base                    == DomainPKDigest (canonical OwnerPK = Poseidon(SpendKey, DomainPK))
	//   - S[0..3] at row base+merkleRootOffset   == AnchorRoots[s]
	//   - S[0..3] at row base+nfOutOffset        == Nullifiers[s]
	for s := 0; s < numSpends; s++ {
		base := s * spendRows
		rootRow := base + merkleRootOffset
		nfRow := base + nfOutOffset
		for j := 0; j < 4; j++ {
			bcs = append(bcs,
				BoundaryConstraint{Col: colS0 + 4 + j, Row: base, Value: DomainPKDigest[j]},
				BoundaryConstraint{Col: colS0 + j, Row: rootRow, Value: a.Public.AnchorRoots[s][j]},
				BoundaryConstraint{Col: colS0 + j, Row: nfRow, Value: a.Public.Nullifiers[s][j]},
			)
		}
	}

	// Each output pins computed NoteCommitment (row base+94) == OutCommitments[o].
	outStart := numSpends * spendRows
	for o := 0; o < numOuts; o++ {
		base := outStart + o*outputRows
		cmRow := base + 94
		for j := 0; j < 4; j++ {
			bcs = append(bcs, BoundaryConstraint{Col: colS0 + j, Row: cmRow, Value: a.Public.OutCommitments[o][j]})
		}
	}
	return bcs
}

func markPoseidonBlock(cols [][]Elem, startRow int) {
	for r := 0; r < PoseidonTotalRounds; r++ {
		row := startRow + r
		isFull := r < PoseidonHalfFullRounds || r >= PoseidonHalfFullRounds+PoseidonPartialRounds
		if isFull {
			cols[perIsFull][row] = One
		} else {
			cols[perIsPartial][row] = One
		}
		for j := 0; j < PoseidonWidth; j++ {
			cols[perRC0+j][row] = PoseidonRC[r][j]
		}
	}
}

func (a *ShieldedAIR) PeriodicColumns() [][]Elem {
	n := a.height
	cols := make([][]Elem, perCount)
	for i := range cols {
		cols[i] = make([]Elem, n)
	}

	// Default holdBal = 1 on every row 0..n-2; cleared selectively on wireSpendCm & wireOutCm.
	for r := 0; r < n-1; r++ {
		cols[perHoldBal][r] = One
	}

	numSpends := len(a.Public.AnchorRoots)
	for s := 0; s < numSpends; s++ {
		base := s * spendRows

		// [base+0 .. base+63]: 56-bit value range proof + StealthOwner Poseidon hash.
		cols[perResetAcc][base] = One
		for r := 0; r < MaxShieldedValueBits; r++ {
			cols[perValStep][base+r] = One
		}
		for r := MaxShieldedValueBits; r < 63; r++ {
			cols[perHoldAcc][base+r] = One
		}
		cols[perLoadKeyS03][base] = One
		markPoseidonBlock(cols, base) // rows base..base+29 -> output at base+30
		for r := 30; r < 63; r++ {
			cols[perHoldS03][base+r] = One
		}

		// Row base+63 -> base+64: wire NoteCommitment inputs & add v_s to Bal.
		cols[perWireSpendCm][base+63] = One
		cols[perAssetTagZero][base+63] = One
		cols[perHoldBal][base+63] = Zero

		// [base+64 .. base+95]: NoteCommitment Poseidon hash -> output at base+94.
		markPoseidonBlock(cols, base+64)
		// Row base+94 -> base+95: copy NoteCommitment to Carry[0..3] & keep in S[0..3], reset Acc at base+95.
		cols[perCopyCmCarry][base+94] = One
		cols[perHoldS03][base+94] = One
		cols[perResetAcc][base+95] = One

		// Keep SpendKey constant from base+0 through base+merkleRootOffset, and Carry constant from base+95 through base+merkleRootOffset.
		for r := 0; r < merkleRootOffset; r++ {
			cols[perHoldKey][base+r] = One
		}
		for r := merkleStartOffset; r < merkleRootOffset; r++ {
			cols[perHoldCarry][base+r] = One
		}

		// [base+merkleStartOffset .. base+merkleRootOffset]: ZKTreeDepth (32) Merkle levels
		// (each 32 rows: swap at lvlBase, Poseidon at lvlBase+1..+30, copy parent at lvlBase+31 -> lvlBase+32).
		for lvl := 0; lvl < ZKTreeDepth; lvl++ {
			lvlBase := base + merkleStartOffset + lvl*32
			cols[perMerkleSwap][lvlBase] = One
			cols[perMerklePow2][lvlBase] = NewElem(uint64(1) << lvl)
			markPoseidonBlock(cols, lvlBase+1) // rows lvlBase+1..lvlBase+30 -> parent at lvlBase+31
			for r := 1; r <= 30; r++ {
				cols[perHoldAcc][lvlBase+r] = One
			}
			// Copy parent from lvlBase+31 -> lvlBase+32 (next lvlBase, or base+merkleRootOffset for last level).
			cols[perHoldS03][lvlBase+31] = One
			cols[perHoldAcc][lvlBase+31] = One
		}
		// Row base+merkleRootOffset holds AnchorRoot in S[0..3] and exact ZKTreeDepth-bit leafIndex in Acc.

		// Row base+merkleRootOffset -> base+nfBlock1Start: wire Nullifier sponge block 1 (Key -> S'[0..3], Carry -> S'[4..7], hold Acc).
		cols[perWireNf1][base+merkleRootOffset] = One
		cols[perHoldAcc][base+merkleRootOffset] = One

		// [base+nfBlock1Start .. base+nfBlock2Wire-1]: Nullifier sponge block 1 (30 rounds -> mid at base+nfBlock2Wire).
		markPoseidonBlock(cols, base+nfBlock1Start)
		for r := nfBlock1Start; r < nfBlock2Wire; r++ {
			cols[perHoldAcc][base+r] = One
		}

		// Row base+nfBlock2Wire -> base+nfBlock2Start: absorb leafIndex & NullifierDomainTag into S[0..1].
		cols[perWireNf2][base+nfBlock2Wire] = One

		// [base+nfBlock2Start .. base+nfOutOffset-1]: Nullifier sponge block 2 (30 rounds -> final Nullifier at base+nfOutOffset).
		markPoseidonBlock(cols, base+nfBlock2Start)
	}

	outStart := numSpends * spendRows
	for o := 0; o < len(a.Public.OutCommitments); o++ {
		base := outStart + o*outputRows

		// [base+0 .. base+63]: 56-bit hidden output value range proof.
		cols[perResetAcc][base] = One
		for r := 0; r < MaxShieldedValueBits; r++ {
			cols[perValStep][base+r] = One
		}
		for r := MaxShieldedValueBits; r < 63; r++ {
			cols[perHoldAcc][base+r] = One
		}

		// Row base+63 -> base+64: bind Acc -> S'[0], AssetTag=0 -> S'[1], subtract Acc from Bal.
		cols[perWireOutCm][base+63] = One
		cols[perAssetTagZero][base+63] = One
		cols[perHoldBal][base+63] = Zero

		// [base+64 .. base+93]: OutCommitment Poseidon hash -> output at base+94.
		markPoseidonBlock(cols, base+64)
	}

	return cols
}

func (a *ShieldedAIR) EvalTransitions(curr, next, p []ExtElem) []ExtElem {
	out := make([]ExtElem, 35)
	idx := 0

	isFull := p[perIsFull]
	isPartial := p[perIsPartial]
	activePoseidon := isFull.Add(isPartial)

	// 1. Global binary bit constraint: Bit * (Bit - 1) == 0 (index 0).
	bit := curr[colBit]
	out[idx] = bit.Mul(bit.Sub(ExtOne))
	idx++

	// 2. Poseidon S-box auxiliary cube constraints: Y[j] == (S[j] + RC[j])^3 (indices 1..8).
	var x [PoseidonWidth]ExtElem
	for j := 0; j < PoseidonWidth; j++ {
		x[j] = curr[colS0+j].Add(p[perRC0+j])
	}
	// j == 0 is S-boxed on both full and partial rounds.
	x0Cube := x[0].Square().Mul(x[0])
	out[idx] = activePoseidon.Mul(curr[colY0].Sub(x0Cube))
	idx++
	for j := 1; j < PoseidonWidth; j++ {
		xjCube := x[j].Square().Mul(x[j])
		out[idx] = isFull.Mul(curr[colY0+j].Sub(xjCube))
		idx++
	}

	// 3. Poseidon MDS state transition constraints (indices 9..16).
	// Full rounds apply S-box (Y[c]^2 * x[c]) to all 8 lanes; partial rounds apply it to lane 0 only.
	var sbFull [PoseidonWidth]ExtElem
	for c := 0; c < PoseidonWidth; c++ {
		sbFull[c] = curr[colY0+c].Square().Mul(x[c])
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
		fullErr := next[colS0+r].Sub(fullSum)
		partErr := next[colS0+r].Sub(partSum)
		out[idx] = isFull.Mul(fullErr).Add(isPartial.Mul(partErr))
		idx++
	}

	// 4. Value & LeafIndex Accumulator Acc (index 17).
	two := FromBase(Elem(2))
	accCurr := curr[colAcc]
	accNext := next[colAcc]
	accErr := p[perResetAcc].Mul(accCurr).
		Add(p[perValStep].Mul(accNext.Sub(accCurr.Mul(two)).Sub(bit))).
		Add(p[perHoldAcc].Mul(accNext.Sub(accCurr))).
		Add(p[perMerkleSwap].Mul(accNext.Sub(accCurr)).Sub(p[perMerklePow2].Mul(bit)))
	out[idx] = accErr
	idx++

	// 5. Running Balance Conservation Accumulator Bal (index 18).
	balDiff := next[colBal].Sub(curr[colBal])
	out[idx] = p[perHoldBal].Mul(balDiff).
		Add(p[perWireSpendCm].Mul(balDiff.Sub(accCurr))).
		Add(p[perWireOutCm].Mul(balDiff.Add(accCurr)))
	idx++

	// 6. SpendKey persistence across spend segment (indices 19..22).
	for j := 0; j < 4; j++ {
		out[idx] = p[perHoldKey].Mul(next[colKey0+j].Sub(curr[colKey0+j]))
		idx++
	}

	// 7. NoteCommitment Carry persistence & capture (indices 23..26).
	for j := 0; j < 4; j++ {
		out[idx] = p[perHoldCarry].Mul(next[colCar0+j].Sub(curr[colCar0+j])).
			Add(p[perCopyCmCarry].Mul(next[colCar0+j].Sub(curr[colS0+j])))
		idx++
	}

	// 8. State lane wiring across gadgets (indices 27..36: 10 constraints).
	oneMinusBit := ExtOne.Sub(bit)
	// Load SpendKey into S[0..3] at start of StealthOwner hash + Hold S[0..3] + Merkle Left + WireNf1 Left (indices 27..30).
	for j := 0; j < 4; j++ {
		swapLeft := oneMinusBit.Mul(curr[colS0+j]).Add(bit.Mul(curr[colS0+4+j]))
		wire := p[perLoadKeyS03].Mul(curr[colS0+j].Sub(curr[colKey0+j])).
			Add(p[perHoldS03].Mul(next[colS0+j].Sub(curr[colS0+j]))).
			Add(p[perWireNf1].Mul(next[colS0+j].Sub(curr[colKey0+j]))).
			Add(p[perMerkleSwap].Mul(next[colS0+j].Sub(swapLeft)))
		switch j {
		case 0:
			wire = wire.
				Add(p[perWireSpendCm].Mul(next[colS0].Sub(accCurr))).
				Add(p[perWireOutCm].Mul(next[colS0].Sub(accCurr))).
				Add(p[perWireNf2].Mul(next[colS0].Sub(curr[colS0]).Sub(accCurr)))
		case 1:
			wire = wire.
				Add(p[perAssetTagZero].Mul(next[colS0+1])).
				Add(p[perWireNf2].Mul(next[colS0+1].Sub(curr[colS0+1]).Sub(FromBase(NullifierDomainTag))))
		default:
			wire = wire.Add(p[perWireNf2].Mul(next[colS0+j].Sub(curr[colS0+j])))
		}
		out[idx] = wire
		idx++
	}

	// Right-half state wiring S[4..7]: StealthOwner -> NoteCm, Carry -> Nf1, Merkle Right, Nf2 passthrough (indices 31..34).
	for j := 0; j < 4; j++ {
		swapRight := bit.Mul(curr[colS0+j]).Add(oneMinusBit.Mul(curr[colS0+4+j]))
		out[idx] = p[perWireSpendCm].Mul(next[colS0+4+j].Sub(curr[colS0+j])).
			Add(p[perWireNf1].Mul(next[colS0+4+j].Sub(curr[colCar0+j]))).
			Add(p[perMerkleSwap].Mul(next[colS0+4+j].Sub(swapRight))).
			Add(p[perWireNf2].Mul(next[colS0+4+j].Sub(curr[colS0+4+j])))
		idx++
	}

	// Explicit two extra safety zero checks? Reserve indices 35..36 as zero (wait: exact count is 35!).
	// Let's keep NumTransitionConstraints == 35 cleanly!
	return out[:idx]
}

// EvalTransitionsBase evaluates the exact same 35 algebraic transition constraints directly
// in the Goldilocks base field F_p with zero heap allocations (4x fewer muls than F_{p^2} on LDE cosets).
func (a *ShieldedAIR) EvalTransitionsBase(curr, next, p, out []Elem) {
	idx := 0

	isFull := p[perIsFull]
	isPartial := p[perIsPartial]
	activePoseidon := isFull.Add(isPartial)

	// 1. Global binary bit constraint: Bit * (Bit - 1) == 0 (index 0).
	bit := curr[colBit]
	out[idx] = bit.Mul(bit.Sub(One))
	idx++

	// 2. Poseidon S-box auxiliary cube constraints: Y[j] == (S[j] + RC[j])^3 (indices 1..8).
	var x [PoseidonWidth]Elem
	for j := 0; j < PoseidonWidth; j++ {
		x[j] = curr[colS0+j].Add(p[perRC0+j])
	}
	x0Cube := x[0].Square().Mul(x[0])
	out[idx] = activePoseidon.Mul(curr[colY0].Sub(x0Cube))
	idx++
	for j := 1; j < PoseidonWidth; j++ {
		xjCube := x[j].Square().Mul(x[j])
		out[idx] = isFull.Mul(curr[colY0+j].Sub(xjCube))
		idx++
	}

	// 3. Poseidon MDS state transition constraints (indices 9..16).
	var sbFull [PoseidonWidth]Elem
	for c := 0; c < PoseidonWidth; c++ {
		sbFull[c] = curr[colY0+c].Square().Mul(x[c])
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
		fullErr := next[colS0+r].Sub(fullSum)
		partErr := next[colS0+r].Sub(partSum)
		out[idx] = isFull.Mul(fullErr).Add(isPartial.Mul(partErr))
		idx++
	}

	// 4. Value & LeafIndex Accumulator Acc (index 17).
	two := Elem(2)
	accCurr := curr[colAcc]
	accNext := next[colAcc]
	out[idx] = p[perResetAcc].Mul(accCurr).
		Add(p[perValStep].Mul(accNext.Sub(accCurr.Mul(two)).Sub(bit))).
		Add(p[perHoldAcc].Mul(accNext.Sub(accCurr))).
		Add(p[perMerkleSwap].Mul(accNext.Sub(accCurr)).Sub(p[perMerklePow2].Mul(bit)))
	idx++

	// 5. Running Balance Conservation Accumulator Bal (index 18).
	balDiff := next[colBal].Sub(curr[colBal])
	out[idx] = p[perHoldBal].Mul(balDiff).
		Add(p[perWireSpendCm].Mul(balDiff.Sub(accCurr))).
		Add(p[perWireOutCm].Mul(balDiff.Add(accCurr)))
	idx++

	// 6. SpendKey persistence across spend segment (indices 19..22).
	for j := 0; j < 4; j++ {
		out[idx] = p[perHoldKey].Mul(next[colKey0+j].Sub(curr[colKey0+j]))
		idx++
	}

	// 7. NoteCommitment Carry persistence & capture (indices 23..26).
	for j := 0; j < 4; j++ {
		out[idx] = p[perHoldCarry].Mul(next[colCar0+j].Sub(curr[colCar0+j])).
			Add(p[perCopyCmCarry].Mul(next[colCar0+j].Sub(curr[colS0+j])))
		idx++
	}

	// 8. State lane wiring across gadgets (indices 27..30).
	oneMinusBit := One.Sub(bit)
	for j := 0; j < 4; j++ {
		swapLeft := oneMinusBit.Mul(curr[colS0+j]).Add(bit.Mul(curr[colS0+4+j]))
		wire := p[perLoadKeyS03].Mul(curr[colS0+j].Sub(curr[colKey0+j])).
			Add(p[perHoldS03].Mul(next[colS0+j].Sub(curr[colS0+j]))).
			Add(p[perWireNf1].Mul(next[colS0+j].Sub(curr[colKey0+j]))).
			Add(p[perMerkleSwap].Mul(next[colS0+j].Sub(swapLeft)))
		switch j {
		case 0:
			wire = wire.
				Add(p[perWireSpendCm].Mul(next[colS0].Sub(accCurr))).
				Add(p[perWireOutCm].Mul(next[colS0].Sub(accCurr))).
				Add(p[perWireNf2].Mul(next[colS0].Sub(curr[colS0]).Sub(accCurr)))
		case 1:
			wire = wire.
				Add(p[perAssetTagZero].Mul(next[colS0+1])).
				Add(p[perWireNf2].Mul(next[colS0+1].Sub(curr[colS0+1]).Sub(NullifierDomainTag)))
		default:
			wire = wire.Add(p[perWireNf2].Mul(next[colS0+j].Sub(curr[colS0+j])))
		}
		out[idx] = wire
		idx++
	}

	// Right-half state wiring S[4..7] (indices 31..34).
	for j := 0; j < 4; j++ {
		swapRight := bit.Mul(curr[colS0+j]).Add(oneMinusBit.Mul(curr[colS0+4+j]))
		out[idx] = p[perWireSpendCm].Mul(next[colS0+4+j].Sub(curr[colS0+j])).
			Add(p[perWireNf1].Mul(next[colS0+4+j].Sub(curr[colCar0+j]))).
			Add(p[perMerkleSwap].Mul(next[colS0+4+j].Sub(swapRight))).
			Add(p[perWireNf2].Mul(next[colS0+4+j].Sub(curr[colS0+4+j])))
		idx++
	}
}

// EvalTransitionsExt4 evaluates all 35 ShieldedAIR transition constraints over F_{p^4}
// for STARK v6 out-of-domain verification.
func (a *ShieldedAIR) EvalTransitionsExt4(curr, next, p []Ext4Elem) []Ext4Elem {
	out := make([]Ext4Elem, 35)
	idx := 0

	isFull := p[perIsFull]
	isPartial := p[perIsPartial]
	activePoseidon := isFull.Add(isPartial)

	bit := curr[colBit]
	out[idx] = bit.Mul(bit.Sub(Ext4One))
	idx++

	var x [PoseidonWidth]Ext4Elem
	for j := 0; j < PoseidonWidth; j++ {
		x[j] = curr[colS0+j].Add(p[perRC0+j])
	}
	x0Cube := x[0].Square().Mul(x[0])
	out[idx] = activePoseidon.Mul(curr[colY0].Sub(x0Cube))
	idx++
	for j := 1; j < PoseidonWidth; j++ {
		xjCube := x[j].Square().Mul(x[j])
		out[idx] = isFull.Mul(curr[colY0+j].Sub(xjCube))
		idx++
	}

	var sbFull [PoseidonWidth]Ext4Elem
	for c := 0; c < PoseidonWidth; c++ {
		sbFull[c] = curr[colY0+c].Square().Mul(x[c])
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
		fullErr := next[colS0+r].Sub(fullSum)
		partErr := next[colS0+r].Sub(partSum)
		out[idx] = isFull.Mul(fullErr).Add(isPartial.Mul(partErr))
		idx++
	}

	two := FromBase4(Elem(2))
	accCurr := curr[colAcc]
	accNext := next[colAcc]
	out[idx] = p[perResetAcc].Mul(accCurr).
		Add(p[perValStep].Mul(accNext.Sub(accCurr.Mul(two)).Sub(bit))).
		Add(p[perHoldAcc].Mul(accNext.Sub(accCurr))).
		Add(p[perMerkleSwap].Mul(accNext.Sub(accCurr)).Sub(p[perMerklePow2].Mul(bit)))
	idx++

	balDiff := next[colBal].Sub(curr[colBal])
	out[idx] = p[perHoldBal].Mul(balDiff).
		Add(p[perWireSpendCm].Mul(balDiff.Sub(accCurr))).
		Add(p[perWireOutCm].Mul(balDiff.Add(accCurr)))
	idx++

	for j := 0; j < 4; j++ {
		out[idx] = p[perHoldKey].Mul(next[colKey0+j].Sub(curr[colKey0+j]))
		idx++
	}

	for j := 0; j < 4; j++ {
		out[idx] = p[perHoldCarry].Mul(next[colCar0+j].Sub(curr[colCar0+j])).
			Add(p[perCopyCmCarry].Mul(next[colCar0+j].Sub(curr[colS0+j])))
		idx++
	}

	oneMinusBit := Ext4One.Sub(bit)
	for j := 0; j < 4; j++ {
		swapLeft := oneMinusBit.Mul(curr[colS0+j]).Add(bit.Mul(curr[colS0+4+j]))
		wire := p[perLoadKeyS03].Mul(curr[colS0+j].Sub(curr[colKey0+j])).
			Add(p[perHoldS03].Mul(next[colS0+j].Sub(curr[colS0+j]))).
			Add(p[perWireNf1].Mul(next[colS0+j].Sub(curr[colKey0+j]))).
			Add(p[perMerkleSwap].Mul(next[colS0+j].Sub(swapLeft)))
		switch j {
		case 0:
			wire = wire.
				Add(p[perWireSpendCm].Mul(next[colS0].Sub(accCurr))).
				Add(p[perWireOutCm].Mul(next[colS0].Sub(accCurr))).
				Add(p[perWireNf2].Mul(next[colS0].Sub(curr[colS0]).Sub(accCurr)))
		case 1:
			wire = wire.
				Add(p[perAssetTagZero].Mul(next[colS0+1])).
				Add(p[perWireNf2].Mul(next[colS0+1].Sub(curr[colS0+1]).Sub(FromBase4(NullifierDomainTag))))
		default:
			wire = wire.Add(p[perWireNf2].Mul(next[colS0+j].Sub(curr[colS0+j])))
		}
		out[idx] = wire
		idx++
	}

	for j := 0; j < 4; j++ {
		swapRight := bit.Mul(curr[colS0+j]).Add(oneMinusBit.Mul(curr[colS0+4+j]))
		out[idx] = p[perWireSpendCm].Mul(next[colS0+4+j].Sub(curr[colS0+j])).
			Add(p[perWireNf1].Mul(next[colS0+4+j].Sub(curr[colCar0+j]))).
			Add(p[perMerkleSwap].Mul(next[colS0+4+j].Sub(swapRight))).
			Add(p[perWireNf2].Mul(next[colS0+4+j].Sub(curr[colS0+4+j])))
		idx++
	}

	return out[:idx]
}

// ShieldedProof bundles a transparent zk-STARK with its public shielded statement.
type ShieldedProof struct {
	Public ShieldedPublicInputs `json:"public"`
	STARK  *Proof               `json:"stark"`
}

func fillPoseidonTrace(trace [][]Elem, startRow int, initState [PoseidonWidth]Elem) [PoseidonWidth]Elem {
	st := initState
	for r := 0; r < PoseidonTotalRounds; r++ {
		row := startRow + r
		for j := 0; j < PoseidonWidth; j++ {
			trace[colS0+j][row] = st[j]
			x := st[j].Add(PoseidonRC[r][j])
			trace[colY0+j][row] = x.Square().Mul(x)
		}
		st = PoseidonRound(st, r)
	}
	endRow := startRow + PoseidonTotalRounds
	for j := 0; j < PoseidonWidth; j++ {
		trace[colS0+j][endRow] = st[j]
	}
	return st
}

// ProveShielded generates a full zero-knowledge post-quantum STARK proof for one
// shielded transaction OR an entire block-level batch of shielded transactions!
// Every input value, output value, blinding factor, SpendKey, and Merkle leaf path
// stays 100% private inside the zero-knowledge blinded trace.
func ProveShielded(
	spends []ShieldedSpendWitness,
	outputs []ShieldedOutputWitness,
	totalFee uint64,
	bindingDigest [32]byte,
) (*ShieldedProof, error) {
	if len(spends) == 0 || len(outputs) == 0 {
		return nil, errors.New("spends and outputs must be non-empty")
	}
	if len(spends) > MaxShieldedSpends {
		return nil, fmt.Errorf("spend count %d exceeds MaxShieldedSpends (%d)", len(spends), MaxShieldedSpends)
	}
	if len(outputs) > MaxShieldedOutputs {
		return nil, fmt.Errorf("output count %d exceeds MaxShieldedOutputs (%d)", len(outputs), MaxShieldedOutputs)
	}
	if totalFee > MaxShieldedValue {
		return nil, errors.New("totalFee exceeds 56-bit range bound")
	}

	// Compute public inputs & check witness sanity before building trace.
	pub := ShieldedPublicInputs{
		AnchorRoots:    make([]Digest, len(spends)),
		Nullifiers:     make([]Digest, len(spends)),
		OutCommitments: make([]Digest, len(outputs)),
		TotalFee:       totalFee,
		BindingDigest:  bindingDigest,
	}

	var sumIn, sumOut uint64
	for i, sp := range spends {
		if sp.Value > MaxShieldedValue {
			return nil, fmt.Errorf("spend %d value exceeds 56-bit bound", i)
		}
		if sp.MerklePath == nil || !sp.MerklePath.Verify() {
			return nil, fmt.Errorf("spend %d invalid Merkle witness path", i)
		}
		stealthOwner := PoseidonStealthOwner(sp.SpendKey, sp.SharedSecret)
		cm := PoseidonNoteCommitment(NewElem(sp.Value), Zero, sp.Blinding, stealthOwner)
		if cm != sp.MerklePath.Leaf {
			return nil, fmt.Errorf("spend %d note commitment does not match Merkle leaf", i)
		}
		pub.AnchorRoots[i] = sp.MerklePath.Root
		pub.Nullifiers[i] = PoseidonNullifier(sp.SpendKey, cm, sp.MerklePath.LeafIndex)
		sumIn += sp.Value
	}
	for i, o := range outputs {
		if o.Value > MaxShieldedValue {
			return nil, fmt.Errorf("output %d value exceeds 56-bit bound", i)
		}
		pub.OutCommitments[i] = PoseidonNoteCommitment(NewElem(o.Value), Zero, o.Blinding, o.StealthOwner)
		sumOut += o.Value
	}
	if sumIn != sumOut+totalFee {
		return nil, fmt.Errorf("witness balance mismatch: in=%d != out(%d)+fee(%d)", sumIn, sumOut, totalFee)
	}

	air, err := NewShieldedAIR(pub)
	if err != nil {
		return nil, err
	}
	n := air.TraceHeight()
	trace := make([][]Elem, colCount)
	for c := 0; c < colCount; c++ {
		trace[c] = make([]Elem, n)
	}

	curBal := Zero
	for s, sp := range spends {
		base := s * spendRows

		// Fill constant SpendKey[0..3] across base..base+merkleRootOffset.
		for r := 0; r <= merkleRootOffset; r++ {
			for j := 0; j < 4; j++ {
				trace[colKey0+j][base+r] = sp.SpendKey[j]
			}
		}

		// Fill 56-bit MSB-first range proof for sp.Value in base..base+63.
		acc := Zero
		for r := 0; r < MaxShieldedValueBits; r++ {
			shift := uint(MaxShieldedValueBits - 1 - r)
			b := Elem((sp.Value >> shift) & 1)
			trace[colBit][base+r] = b
			trace[colAcc][base+r] = acc
			acc = acc.Add(acc).Add(b)
		}
		for r := MaxShieldedValueBits; r <= 63; r++ {
			trace[colAcc][base+r] = acc
		}

		// Fill StealthOwner = Poseidon(SpendKey, SharedSecret) in base..base+30, hold to base+63.
		var initSO [PoseidonWidth]Elem
		copy(initSO[0:4], sp.SpendKey[:])
		copy(initSO[4:8], sp.SharedSecret[:])
		soState := fillPoseidonTrace(trace, base, initSO)
		for r := 31; r <= 63; r++ {
			for j := 0; j < 4; j++ {
				trace[colS0+j][base+r] = soState[j]
			}
		}

		// Maintain Bal = curBal through base+63, then add sp.Value at base+64.
		for r := 0; r <= 63; r++ {
			trace[colBal][base+r] = curBal
		}
		curBal = curBal.Add(NewElem(sp.Value))
		for r := 64; r < spendRows; r++ {
			trace[colBal][base+r] = curBal
		}

		// Fill NoteCommitment = Poseidon(v, 0, Blinding, StealthOwner) in base+64..base+94.
		initCm := [PoseidonWidth]Elem{
			NewElem(sp.Value), Zero, sp.Blinding[0], sp.Blinding[1],
			soState[0], soState[1], soState[2], soState[3],
		}
		cmState := fillPoseidonTrace(trace, base+64, initCm)
		cmDigest := Digest{cmState[0], cmState[1], cmState[2], cmState[3]}

		// Save NoteCommitment to Carry[0..3] across base+merkleStartOffset..base+merkleRootOffset and place leaf in S[0..3].
		for r := merkleStartOffset; r <= merkleRootOffset; r++ {
			for j := 0; j < 4; j++ {
				trace[colCar0+j][base+r] = cmDigest[j]
			}
		}
		for j := 0; j < 4; j++ {
			trace[colS0+j][base+merkleStartOffset] = cmDigest[j]
		}

		// Fill ZKTreeDepth Merkle levels from base+merkleStartOffset to base+merkleRootOffset.
		curHash := cmDigest
		idxAcc := Zero
		for lvl := 0; lvl < ZKTreeDepth; lvl++ {
			lvlBase := base + merkleStartOffset + lvl*32
			dirBit := Elem((sp.MerklePath.LeafIndex >> uint(lvl)) & 1)
			sib := sp.MerklePath.Siblings[lvl]

			trace[colBit][lvlBase] = dirBit
			trace[colAcc][lvlBase] = idxAcc
			for j := 0; j < 4; j++ {
				trace[colS0+j][lvlBase] = curHash[j]
				trace[colS0+4+j][lvlBase] = sib[j]
			}

			var pairIn [PoseidonWidth]Elem
			if dirBit == Zero {
				copy(pairIn[0:4], curHash[:])
				copy(pairIn[4:8], sib[:])
			} else {
				copy(pairIn[0:4], sib[:])
				copy(pairIn[4:8], curHash[:])
			}
			idxAcc = idxAcc.Add(dirBit.Mul(NewElem(uint64(1) << lvl)))

			parentState := fillPoseidonTrace(trace, lvlBase+1, pairIn)
			curHash = Digest{parentState[0], parentState[1], parentState[2], parentState[3]}
			for r := 1; r <= 31; r++ {
				trace[colAcc][lvlBase+r] = idxAcc
			}
			// Copy parent to lvlBase+32 (next level swap row, or final AnchorRoot row base+merkleRootOffset).
			for j := 0; j < 4; j++ {
				trace[colS0+j][lvlBase+32] = curHash[j]
			}
		}
		trace[colAcc][base+merkleRootOffset] = idxAcc

		// Fill 2-block Poseidon sponge Nullifier in base+nfBlock1Start..base+nfOutOffset.
		var nf1In [PoseidonWidth]Elem
		copy(nf1In[0:4], sp.SpendKey[:])
		copy(nf1In[4:8], cmDigest[:])
		nfMid := fillPoseidonTrace(trace, base+nfBlock1Start, nf1In)
		for r := nfBlock1Start; r <= nfBlock2Wire; r++ {
			trace[colAcc][base+r] = idxAcc
		}

		nf2In := nfMid
		nf2In[0] = nf2In[0].Add(idxAcc)
		nf2In[1] = nf2In[1].Add(NullifierDomainTag)
		_ = fillPoseidonTrace(trace, base+nfBlock2Start, nf2In)
	}

	outStart := len(spends) * spendRows
	for o, outW := range outputs {
		base := outStart + o*outputRows

		// 56-bit range proof for hidden output value outW.Value.
		acc := Zero
		for r := 0; r < MaxShieldedValueBits; r++ {
			shift := uint(MaxShieldedValueBits - 1 - r)
			b := Elem((outW.Value >> shift) & 1)
			trace[colBit][base+r] = b
			trace[colAcc][base+r] = acc
			acc = acc.Add(acc).Add(b)
		}
		for r := MaxShieldedValueBits; r <= 63; r++ {
			trace[colAcc][base+r] = acc
		}

		for r := 0; r <= 63; r++ {
			trace[colBal][base+r] = curBal
		}
		curBal = curBal.Sub(NewElem(outW.Value))
		for r := 64; r < outputRows; r++ {
			trace[colBal][base+r] = curBal
		}

		initOutCm := [PoseidonWidth]Elem{
			NewElem(outW.Value), Zero, outW.Blinding[0], outW.Blinding[1],
			outW.StealthOwner[0], outW.StealthOwner[1], outW.StealthOwner[2], outW.StealthOwner[3],
		}
		_ = fillPoseidonTrace(trace, base+64, initOutCm)
	}

	// Hold final balance across padding rows to row n-1.
	padStart := outStart + len(outputs)*outputRows
	for r := padStart; r < n; r++ {
		trace[colBal][r] = curBal
	}

	proof, err := Prove(air, trace)
	if err != nil {
		return nil, fmt.Errorf("STARK ProveShielded: %w", err)
	}
	return &ShieldedProof{
		Public: pub,
		STARK:  proof,
	}, nil
}

// VerifyShielded cryptographically verifies a transparent post-quantum ShieldedProof
// without learning ANY amounts, blinding factors, SpendKeys, or Merkle leaf indices.
func VerifyShielded(sp *ShieldedProof) error {
	if sp == nil || sp.STARK == nil {
		return errors.New("nil shielded STARK proof")
	}
	air, err := NewShieldedAIR(sp.Public)
	if err != nil {
		return err
	}
	return Verify(air, sp.STARK)
}

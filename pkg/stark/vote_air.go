package stark

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

const (
	// VoteNullifierDomainTag separates governance vote nullifiers from spend nullifiers
	// so voting never spends a coin and cannot be linked to future coin spends.
	VoteNullifierDomainTag Elem = 0x50515654 // "PQVT"

	// MaxQuadraticVoteWeight = 2^28 - 1 so w^2 < 2^56 << ModP (impossible to wrap).
	MaxQuadraticVoteWeight uint64 = (1 << 28) - 1

	voteRemStart    = spendRows         // 1184 at depth 32 (672 at depth 16)
	voteRemWire     = voteRemStart + 63 // 1247 (Bal updates at 1248)
	voteTraceHeight = 2048              // smallest power-of-2 > voteRemWire+1
)

// VoteChoice represents a private ballot option.
type VoteChoice uint8

const (
	VoteYes     VoteChoice = 1
	VoteNo      VoteChoice = 2
	VoteAbstain VoteChoice = 3
)

// PoseidonVoteNullifier deterministically derives a per-(note, proposal) vote nullifier
// cryptographically disjoint from PoseidonNullifier (spend nullifier).
func PoseidonVoteNullifier(spendKey, commitment Digest, leafIndex uint64, proposalID uint64) Digest {
	var st [PoseidonWidth]Elem
	copy(st[0:4], spendKey[:])
	copy(st[4:8], commitment[:])
	mid := PoseidonPermute(st)
	mid[0] = mid[0].Add(NewElem(leafIndex))
	mid[1] = mid[1].Add(NewElem(proposalID))
	mid[2] = mid[2].Add(VoteNullifierDomainTag)
	fin := PoseidonPermute(mid)
	return Digest{fin[0], fin[1], fin[2], fin[3]}
}

// VoteWitness holds the voter's private note secrets (NEVER revealed on-chain).
type VoteWitness struct {
	SpendKey   Digest
	Value      uint64
	Blinding   [2]Elem
	MerklePath *PoseidonMerklePath
}

// VotePublicInputs contains ONLY public ballot metadata (ZERO note value, ZERO leaf index, ZERO voter PK!).
type VotePublicInputs struct {
	ProposalID    uint64     `json:"proposal_id"`
	SnapshotRoot  Digest     `json:"snapshot_root"`
	VoteNullifier Digest     `json:"vote_nullifier"`
	VoteWeight    uint64     `json:"vote_weight"` // Claimed quadratic weight w <= floor(sqrt(value))
	Choice        VoteChoice `json:"choice"`
}

// VoteProof bundles a public ballot with its transparent post-quantum zk-STARK.
type VoteProof struct {
	Public     VotePublicInputs `json:"public"`
	ProofBytes []byte           `json:"proof_bytes"`
}

// VoteAIR proves in zero knowledge that the voter owns a shielded note in SnapshotRoot,
// derived VoteNullifier honestly for ProposalID, and has true value >= VoteWeight^2!
type VoteAIR struct {
	Public VotePublicInputs
}

// NewVoteAIR validates public inputs and creates the 2048-row depth-32 quadratic voting AIR.
func NewVoteAIR(pub VotePublicInputs) (*VoteAIR, error) {
	if pub.ProposalID == 0 || pub.ProposalID >= ModP {
		return nil, errors.New("proposal ID must be in [1, ModP)")
	}
	if pub.VoteWeight == 0 || pub.VoteWeight > MaxQuadraticVoteWeight {
		return nil, fmt.Errorf("vote weight %d out of bounds [1, %d]", pub.VoteWeight, MaxQuadraticVoteWeight)
	}
	if pub.Choice != VoteYes && pub.Choice != VoteNo && pub.Choice != VoteAbstain {
		return nil, fmt.Errorf("invalid vote choice: %d", pub.Choice)
	}
	return &VoteAIR{Public: pub}, nil
}

func (a *VoteAIR) Name() string                  { return "pqpay.zkvote.quadratic.v3" }
func (a *VoteAIR) TraceWidth() int               { return colCount }
func (a *VoteAIR) TraceHeight() int              { return voteTraceHeight }
func (a *VoteAIR) NumTransitionConstraints() int { return 35 }

func (a *VoteAIR) PublicInputsBytes() []byte {
	buf := make([]byte, 0, 8+32+32+8+1)
	var tmp [8]byte
	binary.LittleEndian.PutUint64(tmp[:], a.Public.ProposalID)
	buf = append(buf, tmp[:]...)
	sr := a.Public.SnapshotRoot.Bytes()
	buf = append(buf, sr[:]...)
	nf := a.Public.VoteNullifier.Bytes()
	buf = append(buf, nf[:]...)
	binary.LittleEndian.PutUint64(tmp[:], a.Public.VoteWeight)
	buf = append(buf, tmp[:]...)
	buf = append(buf, byte(a.Public.Choice))
	return buf
}

func (a *VoteAIR) BoundaryConstraints() []BoundaryConstraint {
	wSq := a.Public.VoteWeight * a.Public.VoteWeight
	bcs := make([]BoundaryConstraint, 0, 14)
	// Bal starts at 0, receives +v at row 64, subtracts rem=(v - w^2) at row voteRemWire+1 -> MUST equal w^2!
	bcs = append(bcs,
		BoundaryConstraint{Col: colBal, Row: 0, Value: Zero},
		BoundaryConstraint{Col: colBal, Row: voteTraceHeight - 1, Value: NewElem(wSq)},
	)
	for j := 0; j < 4; j++ {
		bcs = append(bcs,
			BoundaryConstraint{Col: colS0 + 4 + j, Row: 0, Value: DomainPKDigest[j]},
			BoundaryConstraint{Col: colS0 + j, Row: merkleRootOffset, Value: a.Public.SnapshotRoot[j]},
			BoundaryConstraint{Col: colS0 + j, Row: nfOutOffset, Value: a.Public.VoteNullifier[j]},
		)
	}
	return bcs
}

func (a *VoteAIR) PeriodicColumns() [][]Elem {
	n := voteTraceHeight
	cols := make([][]Elem, perCount)
	for i := range cols {
		cols[i] = make([]Elem, n)
	}
	for r := 0; r < n-1; r++ {
		cols[perHoldBal][r] = One
	}

	// [0..63]: 56-bit range proof of note value v + OwnerPK = Poseidon(SpendKey, DomainPKDigest).
	cols[perResetAcc][0] = One
	for r := 0; r < MaxShieldedValueBits; r++ {
		cols[perValStep][r] = One
	}
	for r := MaxShieldedValueBits; r < 63; r++ {
		cols[perHoldAcc][r] = One
	}
	cols[perLoadKeyS03][0] = One
	markPoseidonBlock(cols, 0)
	for r := 30; r < 63; r++ {
		cols[perHoldS03][r] = One
	}

	// Row 63 -> 64: wire NoteCommitment inputs & add v to Bal.
	cols[perWireSpendCm][63] = One
	cols[perAssetTagZero][63] = One
	cols[perHoldBal][63] = Zero

	// [64..95]: NoteCommitment = Poseidon(v, 0, Blinding, OwnerPK).
	markPoseidonBlock(cols, 64)
	cols[perCopyCmCarry][94] = One
	cols[perHoldS03][94] = One
	cols[perResetAcc][95] = One

	for r := 0; r < merkleRootOffset; r++ {
		cols[perHoldKey][r] = One
	}
	for r := merkleStartOffset; r < merkleRootOffset; r++ {
		cols[perHoldCarry][r] = One
	}

	// [merkleStartOffset..merkleRootOffset]: Depth-32 Merkle path against SnapshotRoot.
	for lvl := 0; lvl < ZKTreeDepth; lvl++ {
		lvlBase := merkleStartOffset + lvl*32
		cols[perMerkleSwap][lvlBase] = One
		cols[perMerklePow2][lvlBase] = NewElem(uint64(1) << lvl)
		markPoseidonBlock(cols, lvlBase+1)
		for r := 1; r <= 30; r++ {
			cols[perHoldAcc][lvlBase+r] = One
		}
		cols[perHoldS03][lvlBase+31] = One
		cols[perHoldAcc][lvlBase+31] = One
	}

	// [merkleRootOffset..nfOutOffset]: 2-block VoteNullifier sponge absorbing (leafIndex, ProposalID, VoteNullifierDomainTag).
	cols[perWireNf1][merkleRootOffset] = One
	cols[perHoldAcc][merkleRootOffset] = One
	markPoseidonBlock(cols, nfBlock1Start)
	for r := nfBlock1Start; r < nfBlock2Wire; r++ {
		cols[perHoldAcc][r] = One
	}
	cols[perWireNf2][nfBlock2Wire] = One
	markPoseidonBlock(cols, nfBlock2Start)

	// [voteRemStart..voteRemWire]: 56-bit non-negativity range proof of rem = v - VoteWeight^2!
	cols[perResetAcc][voteRemStart] = One
	for r := 0; r < MaxShieldedValueBits; r++ {
		cols[perValStep][voteRemStart+r] = One
	}
	for r := MaxShieldedValueBits; r < 63; r++ {
		cols[perHoldAcc][voteRemStart+r] = One
	}
	// Row voteRemWire -> voteRemWire+1: subtract rem from Bal (v - rem == VoteWeight^2!).
	cols[perWireOutCm][voteRemWire] = One
	cols[perHoldBal][voteRemWire] = Zero

	return cols
}

func (a *VoteAIR) EvalTransitions(curr, next, p []ExtElem) []ExtElem {
	out := make([]ExtElem, 35)
	idx := 0

	isFull := p[perIsFull]
	isPartial := p[perIsPartial]
	activePoseidon := isFull.Add(isPartial)

	// 1. Binary bit constraint.
	bit := curr[colBit]
	out[idx] = bit.Mul(bit.Sub(ExtOne))
	idx++

	// 2. Poseidon S-box aux cubes.
	var x [PoseidonWidth]ExtElem
	for j := 0; j < PoseidonWidth; j++ {
		x[j] = curr[colS0+j].Add(p[perRC0+j])
	}
	out[idx] = activePoseidon.Mul(curr[colY0].Sub(x[0].Square().Mul(x[0])))
	idx++
	for j := 1; j < PoseidonWidth; j++ {
		out[idx] = isFull.Mul(curr[colY0+j].Sub(x[j].Square().Mul(x[j])))
		idx++
	}

	// 3. Poseidon MDS transitions.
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
		out[idx] = isFull.Mul(next[colS0+r].Sub(fullSum)).Add(isPartial.Mul(next[colS0+r].Sub(partSum)))
		idx++
	}

	// 4. Value / LeafIndex / Remainder Accumulator Acc.
	two := FromBase(Elem(2))
	accCurr := curr[colAcc]
	accNext := next[colAcc]
	out[idx] = p[perResetAcc].Mul(accCurr).
		Add(p[perValStep].Mul(accNext.Sub(accCurr.Mul(two)).Sub(bit))).
		Add(p[perHoldAcc].Mul(accNext.Sub(accCurr))).
		Add(p[perMerkleSwap].Mul(accNext.Sub(accCurr)).Sub(p[perMerklePow2].Mul(bit)))
	idx++

	// 5. Balance / Quadratic Remainder Check Bal (0 -> +v -> -rem == w^2).
	balDiff := next[colBal].Sub(curr[colBal])
	out[idx] = p[perHoldBal].Mul(balDiff).
		Add(p[perWireSpendCm].Mul(balDiff.Sub(accCurr))).
		Add(p[perWireOutCm].Mul(balDiff.Add(accCurr)))
	idx++

	// 6. SpendKey persistence.
	for j := 0; j < 4; j++ {
		out[idx] = p[perHoldKey].Mul(next[colKey0+j].Sub(curr[colKey0+j]))
		idx++
	}

	// 7. NoteCommitment Carry persistence.
	for j := 0; j < 4; j++ {
		out[idx] = p[perHoldCarry].Mul(next[colCar0+j].Sub(curr[colCar0+j])).
			Add(p[perCopyCmCarry].Mul(next[colCar0+j].Sub(curr[colS0+j])))
		idx++
	}

	// 8. State lane wiring (incorporating ProposalID & VoteNullifierDomainTag on perWireNf2!).
	oneMinusBit := ExtOne.Sub(bit)
	propElem := FromBase(NewElem(a.Public.ProposalID))
	voteTagElem := FromBase(VoteNullifierDomainTag)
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
				Add(p[perWireNf2].Mul(next[colS0].Sub(curr[colS0]).Sub(accCurr)))
		case 1:
			wire = wire.
				Add(p[perAssetTagZero].Mul(next[colS0+1])).
				Add(p[perWireNf2].Mul(next[colS0+1].Sub(curr[colS0+1]).Sub(propElem)))
		case 2:
			wire = wire.Add(p[perWireNf2].Mul(next[colS0+2].Sub(curr[colS0+2]).Sub(voteTagElem)))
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

	return out
}

// EvalTransitionsBase evaluates all 35 VoteAIR transition constraints directly in F_p.
func (a *VoteAIR) EvalTransitionsBase(curr, next, p, out []Elem) {
	idx := 0
	isFull := p[perIsFull]
	isPartial := p[perIsPartial]
	activePoseidon := isFull.Add(isPartial)

	bit := curr[colBit]
	out[idx] = bit.Mul(bit.Sub(One))
	idx++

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
		out[idx] = isFull.Mul(next[colS0+r].Sub(fullSum)).Add(isPartial.Mul(next[colS0+r].Sub(partSum)))
		idx++
	}

	two := Elem(2)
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

	oneMinusBit := One.Sub(bit)
	propElem := NewElem(a.Public.ProposalID)
	voteTagElem := VoteNullifierDomainTag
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
				Add(p[perWireNf2].Mul(next[colS0].Sub(curr[colS0]).Sub(accCurr)))
		case 1:
			wire = wire.
				Add(p[perAssetTagZero].Mul(next[colS0+1])).
				Add(p[perWireNf2].Mul(next[colS0+1].Sub(curr[colS0+1]).Sub(propElem)))
		case 2:
			wire = wire.Add(p[perWireNf2].Mul(next[colS0+2].Sub(curr[colS0+2]).Sub(voteTagElem)))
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
}

// EvalTransitionsExt4 evaluates all 35 VoteAIR transition constraints over F_{p^4}
// for STARK v6 out-of-domain verification.
func (a *VoteAIR) EvalTransitionsExt4(curr, next, p []Ext4Elem) []Ext4Elem {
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
		out[idx] = isFull.Mul(next[colS0+r].Sub(fullSum)).Add(isPartial.Mul(next[colS0+r].Sub(partSum)))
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
	propElem := FromBase4(NewElem(a.Public.ProposalID))
	voteTagElem := FromBase4(VoteNullifierDomainTag)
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
				Add(p[perWireNf2].Mul(next[colS0].Sub(curr[colS0]).Sub(accCurr)))
		case 1:
			wire = wire.
				Add(p[perAssetTagZero].Mul(next[colS0+1])).
				Add(p[perWireNf2].Mul(next[colS0+1].Sub(curr[colS0+1]).Sub(propElem)))
		case 2:
			wire = wire.Add(p[perWireNf2].Mul(next[colS0+2].Sub(curr[colS0+2]).Sub(voteTagElem)))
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

	return out
}

// MaxQuadraticWeightFor returns floor(sqrt(value)) safely capped at MaxQuadraticVoteWeight.
func MaxQuadraticWeightFor(value uint64) uint64 {
	if value == 0 {
		return 0
	}
	if value > MaxShieldedValue {
		value = MaxShieldedValue
	}
	w := uint64(math.Sqrt(float64(value)))
	for (w+1)*(w+1) <= value && w < MaxQuadraticVoteWeight {
		w++
	}
	for w*w > value {
		w--
	}
	if w > MaxQuadraticVoteWeight {
		w = MaxQuadraticVoteWeight
	}
	return w
}

// ProveQuadraticVote generates a zero-knowledge ballot proving note ownership in SnapshotRoot
// and quadratic weight (claimedWeight^2 <= note.Value) without exposing note value or identity!
func ProveQuadraticVote(
	w VoteWitness,
	proposalID uint64,
	choice VoteChoice,
	claimedWeight uint64,
) (*VoteProof, error) {
	if w.Value > MaxShieldedValue {
		return nil, errors.New("note value exceeds 56-bit bound")
	}
	if w.MerklePath == nil || !w.MerklePath.Verify() {
		return nil, errors.New("invalid snapshot Merkle witness path")
	}
	if claimedWeight == 0 || claimedWeight > MaxQuadraticVoteWeight {
		return nil, errors.New("invalid claimed quadratic vote weight")
	}
	wSq := claimedWeight * claimedWeight
	if wSq > w.Value {
		return nil, fmt.Errorf("quadratic weight inflation rejected: %d^2=%d > note value %d", claimedWeight, wSq, w.Value)
	}
	rem := w.Value - wSq

	ownerPK := PoseidonOwnerPK(w.SpendKey)
	cm := PoseidonNoteCommitment(NewElem(w.Value), Zero, w.Blinding, ownerPK)
	if cm != w.MerklePath.Leaf {
		return nil, errors.New("note commitment does not match snapshot Merkle leaf")
	}
	voteNF := PoseidonVoteNullifier(w.SpendKey, cm, w.MerklePath.LeafIndex, proposalID)

	pub := VotePublicInputs{
		ProposalID:    proposalID,
		SnapshotRoot:  w.MerklePath.Root,
		VoteNullifier: voteNF,
		VoteWeight:    claimedWeight,
		Choice:        choice,
	}
	air, err := NewVoteAIR(pub)
	if err != nil {
		return nil, err
	}

	trace := make([][]Elem, colCount)
	for c := 0; c < colCount; c++ {
		trace[c] = make([]Elem, voteTraceHeight)
	}

	// Fill constant SpendKey across 0..merkleRootOffset.
	for r := 0; r <= merkleRootOffset; r++ {
		for j := 0; j < 4; j++ {
			trace[colKey0+j][r] = w.SpendKey[j]
		}
	}

	// [0..63]: 56-bit value range proof + OwnerPK = Poseidon(SpendKey, DomainPKDigest).
	acc := Zero
	for r := 0; r < MaxShieldedValueBits; r++ {
		shift := uint(MaxShieldedValueBits - 1 - r)
		b := Elem((w.Value >> shift) & 1)
		trace[colBit][r] = b
		trace[colAcc][r] = acc
		acc = acc.Add(acc).Add(b)
	}
	for r := MaxShieldedValueBits; r <= 63; r++ {
		trace[colAcc][r] = acc
	}
	var initOwner [PoseidonWidth]Elem
	copy(initOwner[0:4], w.SpendKey[:])
	copy(initOwner[4:8], DomainPKDigest[:])
	soState := fillPoseidonTrace(trace, 0, initOwner)
	for r := 31; r <= 63; r++ {
		for j := 0; j < 4; j++ {
			trace[colS0+j][r] = soState[j]
		}
	}

	// Bal = 0 through row 63, +v from row 64..voteRemWire, then -rem = w^2 from row voteRemWire+1..voteTraceHeight-1.
	valElem := NewElem(w.Value)
	wSqElem := NewElem(wSq)
	for r := 64; r <= voteRemWire; r++ {
		trace[colBal][r] = valElem
	}
	for r := voteRemWire + 1; r < voteTraceHeight; r++ {
		trace[colBal][r] = wSqElem
	}

	// [64..94]: NoteCommitment.
	initCm := [PoseidonWidth]Elem{
		valElem, Zero, w.Blinding[0], w.Blinding[1],
		soState[0], soState[1], soState[2], soState[3],
	}
	cmState := fillPoseidonTrace(trace, 64, initCm)
	cmDigest := Digest{cmState[0], cmState[1], cmState[2], cmState[3]}
	for r := merkleStartOffset; r <= merkleRootOffset; r++ {
		for j := 0; j < 4; j++ {
			trace[colCar0+j][r] = cmDigest[j]
		}
	}
	for j := 0; j < 4; j++ {
		trace[colS0+j][merkleStartOffset] = cmDigest[j]
	}

	// [merkleStartOffset..merkleRootOffset]: ZKTreeDepth (32) Merkle levels.
	curHash := cmDigest
	idxAcc := Zero
	for lvl := 0; lvl < ZKTreeDepth; lvl++ {
		lvlBase := merkleStartOffset + lvl*32
		dirBit := Elem((w.MerklePath.LeafIndex >> uint(lvl)) & 1)
		sib := w.MerklePath.Siblings[lvl]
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
		for j := 0; j < 4; j++ {
			trace[colS0+j][lvlBase+32] = curHash[j]
		}
	}
	trace[colAcc][merkleRootOffset] = idxAcc

	// [nfBlock1Start..nfOutOffset]: VoteNullifier sponge.
	var nf1 [PoseidonWidth]Elem
	copy(nf1[0:4], w.SpendKey[:])
	copy(nf1[4:8], cmDigest[:])
	mid := fillPoseidonTrace(trace, nfBlock1Start, nf1)
	for r := nfBlock1Start; r <= nfBlock2Wire; r++ {
		trace[colAcc][r] = idxAcc
	}
	nf2 := mid
	nf2[0] = nf2[0].Add(idxAcc)
	nf2[1] = nf2[1].Add(NewElem(proposalID))
	nf2[2] = nf2[2].Add(VoteNullifierDomainTag)
	_ = fillPoseidonTrace(trace, nfBlock2Start, nf2)

	// [voteRemStart..voteRemWire]: 56-bit non-negativity range proof of rem = v - w^2.
	remAcc := Zero
	for r := 0; r < MaxShieldedValueBits; r++ {
		shift := uint(MaxShieldedValueBits - 1 - r)
		b := Elem((rem >> shift) & 1)
		trace[colBit][voteRemStart+r] = b
		trace[colAcc][voteRemStart+r] = remAcc
		remAcc = remAcc.Add(remAcc).Add(b)
	}
	for r := MaxShieldedValueBits; r <= 63; r++ {
		trace[colAcc][voteRemStart+r] = remAcc
	}

	starkProof, err := Prove(air, trace)
	if err != nil {
		return nil, fmt.Errorf("ProveQuadraticVote STARK: %w", err)
	}
	raw, err := starkProof.MarshalBinary()
	if err != nil {
		return nil, err
	}
	return &VoteProof{
		Public:     pub,
		ProofBytes: raw,
	}, nil
}

// VerifyQuadraticVote cryptographically verifies a private ZK-STARK ballot.
func VerifyQuadraticVote(vp *VoteProof) error {
	if vp == nil {
		return errors.New("nil VoteProof")
	}
	air, err := NewVoteAIR(vp.Public)
	if err != nil {
		return err
	}
	st, err := UnmarshalProofBinary(vp.ProofBytes)
	if err != nil {
		return fmt.Errorf("decode vote STARK: %w", err)
	}
	return Verify(air, st)
}

package stark

import (
	"crypto/sha3"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"sync"
)

const (
	// PoseidonWidth is the 8-element (512-bit) Poseidon-Goldilocks state width
	// (rate = 4 elements = 256 bits, capacity = 4 elements = 256 bits).
	PoseidonWidth = 8

	// PoseidonHalfFullRounds = 4 before + 4 after = 8 full rounds.
	PoseidonHalfFullRounds = 4

	// PoseidonPartialRounds = 22 partial rounds (30 rounds total -> 128-bit PQ security).
	PoseidonPartialRounds = 22

	// PoseidonTotalRounds = 8 + 22 = 30 rounds.
	PoseidonTotalRounds = 2*PoseidonHalfFullRounds + PoseidonPartialRounds

	// ZKTreeDepth is the Poseidon Merkle tree depth (2^32 = 4,294,967,296 shielded notes).
	ZKTreeDepth = 32

	// LegacyZKTreeDepth is the v0.6-v0.7 testnet tree depth (2^16 = 65,536 shielded notes),
	// retained solely so RestoreFromSnapshot can cryptographically verify and migrate
	// legacy state.json snapshots onto depth 32 without losing balances.
	LegacyZKTreeDepth = 16

	// NullifierDomainTag separates nullifier sponge absorption from raw 2-to-1 hashing.
	NullifierDomainTag Elem = 0x50514e46 // "PQNF"
)

// Digest is a 256-bit algebraic Poseidon-Goldilocks digest (4 Goldilocks elements).
type Digest [4]Elem

// IsZero reports whether all 4 field elements are zero.
func (d Digest) IsZero() bool {
	return d == (Digest{})
}

// Bytes serializes Digest into 32 canonical little-endian bytes.
func (d Digest) Bytes() [32]byte {
	var out [32]byte
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint64(out[i*8:(i+1)*8], uint64(d[i]))
	}
	return out
}

// Hex returns lowercase hex representation.
func (d Digest) Hex() string {
	b := d.Bytes()
	return hex.EncodeToString(b[:])
}

// Short returns a compact 12-char prefix for logs.
func (d Digest) Short() string {
	b := d.Bytes()
	return hex.EncodeToString(b[:6])
}

// MarshalJSON encodes Digest as hex.
func (d Digest) MarshalJSON() ([]byte, error) {
	return json.Marshal(d.Hex())
}

// UnmarshalJSON decodes Digest from hex.
func (d *Digest) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != 32 {
		return errors.New("invalid 32-byte Poseidon digest hex")
	}
	for i := 0; i < 4; i++ {
		v := binary.LittleEndian.Uint64(raw[i*8 : (i+1)*8])
		if v >= ModP {
			return errors.New("non-canonical Goldilocks element in digest")
		}
		d[i] = Elem(v)
	}
	return nil
}

// DigestFromBytes deterministically maps arbitrary bytes into a canonical 4-element Digest via SHA3-256.
func DigestFromBytes(domain string, data ...[]byte) Digest {
	h := sha3.NewSHAKE256()
	h.Write([]byte(domain))
	for _, p := range data {
		var lenBuf [4]byte
		binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(p)))
		h.Write(lenBuf[:])
		h.Write(p)
	}
	var out Digest
	var buf [8]byte
	for i := 0; i < 4; i++ {
		for {
			_, _ = h.Read(buf[:])
			v := binary.LittleEndian.Uint64(buf[:])
			if v < ModP {
				out[i] = Elem(v)
				break
			}
		}
	}
	return out
}

// PoseidonMDS is the 8x8 Cauchy MDS matrix M[r][c] = 1 / (r + 8 + c) mod p.
var PoseidonMDS [PoseidonWidth][PoseidonWidth]Elem

// PoseidonRC holds nothing-up-my-sleeve round constants for all 30 rounds.
var PoseidonRC [PoseidonTotalRounds][PoseidonWidth]Elem

var poseidonZeroHashes [ZKTreeDepth + 1]Digest

func init() {
	// Construct provably MDS Cauchy matrix: x_r = r (0..7), y_c = 8 + c (8..15).
	for r := 0; r < PoseidonWidth; r++ {
		for c := 0; c < PoseidonWidth; c++ {
			PoseidonMDS[r][c] = Elem(uint64(r + PoseidonWidth + c)).Inv()
		}
	}
	// Derive deterministic round constants via SHAKE256 rejection sampling.
	shake := sha3.NewSHAKE256()
	shake.Write([]byte("pqpay.poseidon.goldilocks.rc.v1"))
	var buf [8]byte
	for round := 0; round < PoseidonTotalRounds; round++ {
		for col := 0; col < PoseidonWidth; col++ {
			for {
				_, _ = shake.Read(buf[:])
				v := binary.LittleEndian.Uint64(buf[:])
				if v < ModP {
					PoseidonRC[round][col] = Elem(v)
					break
				}
			}
		}
	}
	// Precompute empty subtree digests for the ZK Merkle tree.
	poseidonZeroHashes[0] = DigestFromBytes("pqpay.zkmerkle.empty.v1")
	for lvl := 1; lvl <= ZKTreeDepth; lvl++ {
		poseidonZeroHashes[lvl] = PoseidonCompress(poseidonZeroHashes[lvl-1], poseidonZeroHashes[lvl-1])
	}
}

// sbox7 computes x^7 mod p (invertible permutation since gcd(7, ModP-1) == 1).
func sbox7(x Elem) Elem {
	x2 := x.Square()
	x3 := x2.Mul(x)
	x6 := x3.Square()
	return x6.Mul(x)
}

// PoseidonRound executes a single Poseidon-Goldilocks round (full if isFull, partial otherwise).
func PoseidonRound(state [PoseidonWidth]Elem, round int) [PoseidonWidth]Elem {
	isFull := round < PoseidonHalfFullRounds || round >= PoseidonHalfFullRounds+PoseidonPartialRounds
	var afterSbox [PoseidonWidth]Elem
	for j := 0; j < PoseidonWidth; j++ {
		x := state[j].Add(PoseidonRC[round][j])
		if isFull || j == 0 {
			afterSbox[j] = sbox7(x)
		} else {
			afterSbox[j] = x
		}
	}
	var next [PoseidonWidth]Elem
	for r := 0; r < PoseidonWidth; r++ {
		acc := Zero
		for c := 0; c < PoseidonWidth; c++ {
			acc = acc.Add(PoseidonMDS[r][c].Mul(afterSbox[c]))
		}
		next[r] = acc
	}
	return next
}

// PoseidonPermute runs all 30 rounds of the Poseidon-Goldilocks permutation.
func PoseidonPermute(state [PoseidonWidth]Elem) [PoseidonWidth]Elem {
	cur := state
	for r := 0; r < PoseidonTotalRounds; r++ {
		cur = PoseidonRound(cur, r)
	}
	return cur
}

// PoseidonCompress computes a 2-to-1 256-bit algebraic hash Poseidon(left || right).
func PoseidonCompress(left, right Digest) Digest {
	var st [PoseidonWidth]Elem
	copy(st[0:4], left[:])
	copy(st[4:8], right[:])
	out := PoseidonPermute(st)
	return Digest{out[0], out[1], out[2], out[3]}
}

// DomainPKDigest is the canonical public domain tag used to derive a user's
// public algebraic receiving key: PublicOwnerPK = PoseidonCompress(SpendKey, DomainPKDigest).
var DomainPKDigest = DigestFromBytes("pqpay.zk.owner.pk.v2")

// PoseidonOwnerPK derives a user's shareable public algebraic receiving key from their
// secret SpendKey. Senders create unlinkable shielded notes to OwnerPK using fresh random
// blinding factors; only the holder of SpendKey can prove ownership inside the zk-STARK.
func PoseidonOwnerPK(spendKey Digest) Digest {
	return PoseidonCompress(spendKey, DomainPKDigest)
}

// PoseidonStealthOwner derives a one-time algebraic stealth owner digest inside the ZK circuit.
func PoseidonStealthOwner(spendKey, sharedSecret Digest) Digest {
	return PoseidonCompress(spendKey, sharedSecret)
}

// PoseidonNoteCommitment computes a STARK-native shielded note commitment hiding value & owner.
func PoseidonNoteCommitment(value Elem, assetTag Elem, blinding [2]Elem, stealthOwner Digest) Digest {
	st := [PoseidonWidth]Elem{
		value, assetTag, blinding[0], blinding[1],
		stealthOwner[0], stealthOwner[1], stealthOwner[2], stealthOwner[3],
	}
	out := PoseidonPermute(st)
	return Digest{out[0], out[1], out[2], out[3]}
}

// PoseidonNullifier computes a deterministic 2-permutation sponge nullifier bound to
// (spendKey, noteCommitment, leafIndex).
func PoseidonNullifier(spendKey, commitment Digest, leafIndex uint64) Digest {
	var st [PoseidonWidth]Elem
	copy(st[0:4], spendKey[:])
	copy(st[4:8], commitment[:])
	mid := PoseidonPermute(st)
	mid[0] = mid[0].Add(NewElem(leafIndex))
	mid[1] = mid[1].Add(NullifierDomainTag)
	fin := PoseidonPermute(mid)
	return Digest{fin[0], fin[1], fin[2], fin[3]}
}

// PoseidonMerklePath is the private witness path verified inside the zk-STARK circuit.
type PoseidonMerklePath struct {
	LeafIndex uint64
	Leaf      Digest
	Siblings  [ZKTreeDepth]Digest
	Root      Digest
}

// Verify checks a PoseidonMerklePath outside the circuit.
func (p *PoseidonMerklePath) Verify() bool {
	if p == nil {
		return false
	}
	cur := p.Leaf
	idx := p.LeafIndex
	for lvl := 0; lvl < ZKTreeDepth; lvl++ {
		if idx&1 == 0 {
			cur = PoseidonCompress(cur, p.Siblings[lvl])
		} else {
			cur = PoseidonCompress(p.Siblings[lvl], cur)
		}
		idx >>= 1
	}
	return cur == p.Root
}

// PoseidonTree is an append-only depth-32 Poseidon-Goldilocks Merkle commitment tree
// (capacity: 2^32 = 4,294,967,296 shielded notes).
type PoseidonTree struct {
	size   uint64
	levels [ZKTreeDepth + 1]map[uint64]Digest
}

// NewPoseidonTree creates an empty ZK commitment tree.
func NewPoseidonTree() *PoseidonTree {
	t := &PoseidonTree{}
	for i := range t.levels {
		t.levels[i] = make(map[uint64]Digest)
	}
	return t
}

// NewPoseidonTreeFromLeaves builds a depth-32 PoseidonTree bottom-up in O(N) total Poseidon
// compressions (~32x faster than N sequential Append calls, plus multi-core parallel level
// hashing for large snapshots), producing bit-for-bit identical internal nodes, paths, and roots.
func NewPoseidonTreeFromLeaves(leaves []Digest) *PoseidonTree {
	if len(leaves) == 0 {
		return NewPoseidonTree()
	}
	t := &PoseidonTree{size: uint64(len(leaves))}
	cur := leaves
	workers := runtime.NumCPU()
	if workers < 1 {
		workers = 1
	}

	for lvl := 0; lvl < ZKTreeDepth; lvl++ {
		m := make(map[uint64]Digest, len(cur))
		for i, d := range cur {
			m[uint64(i)] = d
		}
		t.levels[lvl] = m

		parentCount := (len(cur) + 1) / 2
		next := make([]Digest, parentCount)
		zero := poseidonZeroHashes[lvl]

		if workers == 1 || parentCount < 512 {
			for p := 0; p < parentCount; p++ {
				left := cur[2*p]
				right := zero
				if 2*p+1 < len(cur) {
					right = cur[2*p+1]
				}
				next[p] = PoseidonCompress(left, right)
			}
		} else {
			w := workers
			if w > parentCount/128 {
				w = parentCount / 128
			}
			if w < 2 {
				w = 2
			}
			var wg sync.WaitGroup
			chunk := (parentCount + w - 1) / w
			for wi := 0; wi < w; wi++ {
				lo := wi * chunk
				if lo >= parentCount {
					break
				}
				hi := lo + chunk
				if hi > parentCount {
					hi = parentCount
				}
				wg.Add(1)
				go func(from, to int) {
					defer wg.Done()
					for p := from; p < to; p++ {
						left := cur[2*p]
						right := zero
						if 2*p+1 < len(cur) {
							right = cur[2*p+1]
						}
						next[p] = PoseidonCompress(left, right)
					}
				}(lo, hi)
			}
			wg.Wait()
		}
		cur = next
	}
	t.levels[ZKTreeDepth] = map[uint64]Digest{0: cur[0]}
	return t
}

func (t *PoseidonTree) Size() uint64 { return t.size }

func (t *PoseidonTree) Root() Digest {
	if h, ok := t.levels[ZKTreeDepth][0]; ok {
		return h
	}
	return poseidonZeroHashes[ZKTreeDepth]
}

// SubtreeRootAt returns the root of the leftmost subtree at the given depth (0 <= depth <= ZKTreeDepth).
// Because poseidonZeroHashes[0..depth] are depth-independent, for any tree with size <= 2^depth,
// SubtreeRootAt(depth) equals the exact Merkle root of a PoseidonTree configured with ZKTreeDepth == depth.
func (t *PoseidonTree) SubtreeRootAt(depth int) Digest {
	if depth < 0 || depth > ZKTreeDepth {
		return Digest{}
	}
	return t.nodeAt(depth, 0)
}

func (t *PoseidonTree) nodeAt(level int, index uint64) Digest {
	if h, ok := t.levels[level][index]; ok {
		return h
	}
	return poseidonZeroHashes[level]
}

// Append inserts one algebraic note commitment and returns its leaf index and updated root.
func (t *PoseidonTree) Append(leaf Digest) (uint64, Digest) {
	idx := t.size
	t.size++
	cur := leaf
	pos := idx
	t.levels[0][pos] = cur
	for lvl := 0; lvl < ZKTreeDepth; lvl++ {
		var left, right Digest
		if pos&1 == 0 {
			left = cur
			right = t.nodeAt(lvl, pos+1)
		} else {
			left = t.nodeAt(lvl, pos-1)
			right = cur
		}
		cur = PoseidonCompress(left, right)
		pos >>= 1
		t.levels[lvl+1][pos] = cur
	}
	return idx, cur
}

// Path generates a PoseidonMerklePath for leafIndex.
func (t *PoseidonTree) Path(leafIndex uint64) (*PoseidonMerklePath, error) {
	if leafIndex >= t.size {
		return nil, fmt.Errorf("leaf index %d out of range (size %d)", leafIndex, t.size)
	}
	leaf, ok := t.levels[0][leafIndex]
	if !ok {
		return nil, errors.New("leaf missing")
	}
	var sibs [ZKTreeDepth]Digest
	pos := leafIndex
	for lvl := 0; lvl < ZKTreeDepth; lvl++ {
		if pos&1 == 0 {
			sibs[lvl] = t.nodeAt(lvl, pos+1)
		} else {
			sibs[lvl] = t.nodeAt(lvl, pos-1)
		}
		pos >>= 1
	}
	return &PoseidonMerklePath{
		LeafIndex: leafIndex,
		Leaf:      leaf,
		Siblings:  sibs,
		Root:      t.Root(),
	}, nil
}

// Clone returns an isolated snapshot copy of the ZK Merkle tree.
func (t *PoseidonTree) Clone() *PoseidonTree {
	cp := &PoseidonTree{size: t.size}
	for i := range t.levels {
		cp.levels[i] = make(map[uint64]Digest, len(t.levels[i]))
		for k, v := range t.levels[i] {
			cp.levels[i][k] = v
		}
	}
	return cp
}

// PreviewAppendRoot computes the exact Poseidon Merkle root after appending commitments
// using a tiny transient overlay instead of cloning the full Depth-32 tree.
func (t *PoseidonTree) PreviewAppendRoot(commitments []Digest) Digest {
	if len(commitments) == 0 {
		return t.Root()
	}
	var overlay [ZKTreeDepth + 1]map[uint64]Digest
	getNode := func(level int, index uint64) Digest {
		if m := overlay[level]; m != nil {
			if h, ok := m[index]; ok {
				return h
			}
		}
		return t.nodeAt(level, index)
	}
	setNode := func(level int, index uint64, val Digest) {
		if overlay[level] == nil {
			overlay[level] = make(map[uint64]Digest, len(commitments))
		}
		overlay[level][index] = val
	}
	curSize := t.size
	var curRoot Digest
	for _, leaf := range commitments {
		pos := curSize
		curSize++
		cur := leaf
		setNode(0, pos, cur)
		for lvl := 0; lvl < ZKTreeDepth; lvl++ {
			var left, right Digest
			if pos&1 == 0 {
				left = cur
				right = getNode(lvl, pos+1)
			} else {
				left = getNode(lvl, pos-1)
				right = cur
			}
			cur = PoseidonCompress(left, right)
			pos >>= 1
			setNode(lvl+1, pos, cur)
		}
		curRoot = cur
	}
	return curRoot
}

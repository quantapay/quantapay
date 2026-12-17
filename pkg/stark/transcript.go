package stark

import (
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"math/bits"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
)

// Transcript implements a domain-separated SHA3-256 Fiat-Shamir sponge
// for non-interactive post-quantum STARK challenge generation.
type Transcript struct {
	state [32]byte
	ctr   uint64
}

// NewTranscript initializes a Fiat-Shamir transcript under domain.
func NewTranscript(domain string) *Transcript {
	h := sha3.New256()
	h.Write([]byte("pqpay.stark.fs.v1|"))
	h.Write([]byte(domain))
	t := &Transcript{}
	h.Sum(t.state[:0])
	return t
}

// Absorb mixes labeled byte slices into the transcript state.
func (t *Transcript) Absorb(label string, data ...[]byte) {
	h := sha3.New256()
	h.Write(t.state[:])
	var lenBuf [4]byte
	binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(label)))
	h.Write(lenBuf[:])
	h.Write([]byte(label))
	for _, d := range data {
		binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(d)))
		h.Write(lenBuf[:])
		h.Write(d)
	}
	h.Sum(t.state[:0])
	t.ctr = 0
}

// AbsorbHash mixes a 32-byte Merkle root or binding digest into the transcript.
func (t *Transcript) AbsorbHash(label string, digest [32]byte) {
	t.Absorb(label, digest[:])
}

// AbsorbExt mixes a slice of F_{p^2} elements into the transcript.
func (t *Transcript) AbsorbExt(label string, vals []ExtElem) {
	buf := make([]byte, len(vals)*16)
	for i, v := range vals {
		b := v.Bytes()
		copy(buf[i*16:(i+1)*16], b[:])
	}
	t.Absorb(label, buf)
}

// AbsorbExt4 mixes a slice of F_{p^4} elements into the transcript.
func (t *Transcript) AbsorbExt4(label string, vals []Ext4Elem) {
	buf := make([]byte, len(vals)*32)
	for i, v := range vals {
		b := v.Bytes()
		copy(buf[i*32:(i+1)*32], b[:])
	}
	t.Absorb(label, buf)
}

func (t *Transcript) nextBlock(tag string) [32]byte {
	h := sha3.New256()
	h.Write(t.state[:])
	var ctrBuf [8]byte
	binary.LittleEndian.PutUint64(ctrBuf[:], t.ctr)
	t.ctr++
	h.Write(ctrBuf[:])
	h.Write([]byte(tag))
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// SqueezeElem samples a uniform canonical Goldilocks base field element.
func (t *Transcript) SqueezeElem(tag string) Elem {
	for {
		blk := t.nextBlock(tag)
		for off := 0; off < 32; off += 8 {
			v := binary.LittleEndian.Uint64(blk[off : off+8])
			if v < ModP {
				return Elem(v)
			}
		}
	}
}

// SqueezeExt samples a uniform 128-bit challenge in F_{p^2}.
func (t *Transcript) SqueezeExt(tag string) ExtElem {
	return ExtElem{
		A: t.SqueezeElem(tag + ".a"),
		B: t.SqueezeElem(tag + ".b"),
	}
}

// SqueezeExt4 samples a uniform 256-bit challenge in F_{p^4}.
func (t *Transcript) SqueezeExt4(tag string) Ext4Elem {
	return Ext4Elem{
		Lo: t.SqueezeExt(tag + ".lo"),
		Hi: t.SqueezeExt(tag + ".hi"),
	}
}

// SqueezeQueryIndices samples count pseudorandom indices in [0, domainSize).
func (t *Transcript) SqueezeQueryIndices(tag string, count int, domainSize int) []int {
	mask := uint64(domainSize - 1)
	out := make([]int, 0, count)
	for len(out) < count {
		blk := t.nextBlock(tag)
		for off := 0; off < 32 && len(out) < count; off += 8 {
			v := binary.LittleEndian.Uint64(blk[off : off+8])
			out = append(out, int(v&mask))
		}
	}
	return out
}

const friPoWDomain = "pqpay.stark.fri.pow.v3|"

func checkPoWDigest(state [32]byte, nonce uint64, powBits int) bool {
	if powBits <= 0 {
		return true
	}
	var msg [len(friPoWDomain) + 32 + 8]byte
	copy(msg[0:], friPoWDomain)
	copy(msg[len(friPoWDomain):len(friPoWDomain)+32], state[:])
	binary.LittleEndian.PutUint64(msg[len(friPoWDomain)+32:], nonce)
	digest := sha3.Sum256(msg[:])
	return bits.LeadingZeros64(binary.BigEndian.Uint64(digest[0:8])) >= powBits
}

// GrindPoW finds a 64-bit Fiat-Shamir Proof-of-Work grinding nonce satisfying powBits leading zero
// bits under SHA3-256 bound to the current transcript state, then absorbs the nonce into the transcript.
func (t *Transcript) GrindPoW(powBits int) uint64 {
	if powBits <= 0 {
		return 0
	}
	state := t.state
	workers := runtime.NumCPU()
	var nonce uint64
	if workers <= 1 {
		// Direct zero-goroutine fast path (ideal for single-threaded GOOS=js GOARCH=wasm).
		for n := uint64(0); ; n++ {
			if checkPoWDigest(state, n, powBits) {
				nonce = n
				break
			}
		}
	} else {
		var found atomic.Bool
		var winner atomic.Uint64
		var wg sync.WaitGroup
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func(start uint64) {
				defer wg.Done()
				step := uint64(workers)
				for n := start; !found.Load(); n += step {
					if checkPoWDigest(state, n, powBits) {
						if found.CompareAndSwap(false, true) {
							winner.Store(n)
						}
						return
					}
				}
			}(uint64(w))
		}
		wg.Wait()
		nonce = winner.Load()
	}
	var nb [8]byte
	binary.LittleEndian.PutUint64(nb[:], nonce)
	t.Absorb("fri.pow.nonce", nb[:])
	return nonce
}

// VerifyPoW checks that nonce satisfies powBits leading zero bits against the current transcript
// state and absorbs nonce into the transcript so query indices depend cryptographically on the grind.
func (t *Transcript) VerifyPoW(nonce uint64, powBits int) error {
	if powBits > 0 && !checkPoWDigest(t.state, nonce, powBits) {
		return errors.New("FRI Proof-of-Work grinding nonce invalid")
	}
	var nb [8]byte
	binary.LittleEndian.PutUint64(nb[:], nonce)
	t.Absorb("fri.pow.nonce", nb[:])
	return nil
}

// VecMerkleTree is a complete power-of-2 SHA3-256 Merkle tree used for STARK
// trace, quotient, and FRI layer commitments.
type VecMerkleTree struct {
	leaves int
	nodes  [][32]byte // 1-indexed binary heap: nodes[1] is root, nodes[leaves+i] is leaf i
}

// VecMerkleProof is a compact authentication path for one leaf in a VecMerkleTree.
type VecMerkleProof struct {
	Siblings [][32]byte `json:"siblings"`
}

// VecMerkleBatchProof authenticates an arbitrary set of queried leaves against a single
// 32-byte Merkle root using the exact information-theoretic minimum set of sibling hashes
// (deduplicating every shared upper-tree node across all 56 queries — strictly tighter than
// any fixed-depth Merkle Cap + per-query authentication paths).
type VecMerkleBatchProof struct {
	Hashes [][32]byte `json:"hashes"`
}

func hashMerkleLeaf(data []byte) [32]byte {
	h := sha3.New256()
	return hashMerkleLeafReuse(h, data)
}

func hashMerkleLeafReuse(h *sha3.SHA3, data []byte) [32]byte {
	h.Reset()
	h.Write([]byte{0x00})
	h.Write(data)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func hashMerkleInternal(left, right [32]byte) [32]byte {
	h := sha3.New256()
	return hashMerkleInternalReuse(h, left, right)
}

func hashMerkleInternalReuse(h *sha3.SHA3, left, right [32]byte) [32]byte {
	h.Reset()
	var buf [65]byte
	buf[0] = 0x01
	copy(buf[1:33], left[:])
	copy(buf[33:65], right[:])
	h.Write(buf[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// BuildVecMerkleTree commits to a power-of-2 slice of serialized leaf payloads using
// multi-core parallel zero-allocation SHA3-256 hashing.
func BuildVecMerkleTree(leafPayloads [][]byte) *VecMerkleTree {
	n := len(leafPayloads)
	return BuildVecMerkleTreeFunc(n, func(i int, h *sha3.SHA3) [32]byte {
		return hashMerkleLeafReuse(h, leafPayloads[i])
	})
}

// BuildVecMerkleTreeFunc builds a complete power-of-2 SHA3-256 Merkle tree directly via a
// per-leaf callback (eliminating intermediate per-leaf byte slice allocations and hashing
// in parallel across CPU cores while staying single-threaded zero-overhead in WASM).
func BuildVecMerkleTreeFunc(n int, hashLeaf func(i int, h *sha3.SHA3) [32]byte) *VecMerkleTree {
	Log2Exact(n)
	nodes := make([][32]byte, 2*n)
	workers := runtime.NumCPU()
	if workers < 1 {
		workers = 1
	}

	// 1. Hash leaves (parallel when multi-core and tree is non-trivial).
	if workers == 1 || n < 512 {
		h := sha3.New256()
		for i := 0; i < n; i++ {
			nodes[n+i] = hashLeaf(i, h)
		}
	} else {
		wCount := workers
		if wCount > n/128 {
			wCount = n / 128
		}
		var wg sync.WaitGroup
		chunk := (n + wCount - 1) / wCount
		for w := 0; w < wCount; w++ {
			lo := w * chunk
			hi := lo + chunk
			if hi > n {
				hi = n
			}
			if lo >= hi {
				break
			}
			wg.Add(1)
			go func(start, end int) {
				defer wg.Done()
				h := sha3.New256()
				for i := start; i < end; i++ {
					nodes[n+i] = hashLeaf(i, h)
				}
			}(lo, hi)
		}
		wg.Wait()
	}

	// 2. Build internal tree levels bottom-up (parallel for wide levels, sequential near root).
	for levelSize := n >> 1; levelSize >= 1; levelSize >>= 1 {
		base := levelSize
		if workers == 1 || levelSize < 256 {
			h := sha3.New256()
			for i := 0; i < levelSize; i++ {
				idx := base + i
				nodes[idx] = hashMerkleInternalReuse(h, nodes[2*idx], nodes[2*idx+1])
			}
		} else {
			wCount := workers
			if wCount > levelSize/64 {
				wCount = levelSize / 64
			}
			var wg sync.WaitGroup
			chunk := (levelSize + wCount - 1) / wCount
			for w := 0; w < wCount; w++ {
				lo := w * chunk
				hi := lo + chunk
				if hi > levelSize {
					hi = levelSize
				}
				if lo >= hi {
					break
				}
				wg.Add(1)
				go func(start, end int) {
					defer wg.Done()
					h := sha3.New256()
					for i := start; i < end; i++ {
						idx := base + i
						nodes[idx] = hashMerkleInternalReuse(h, nodes[2*idx], nodes[2*idx+1])
					}
				}(lo, hi)
			}
			wg.Wait()
		}
	}
	return &VecMerkleTree{leaves: n, nodes: nodes}
}

func (m *VecMerkleTree) Root() [32]byte {
	return m.nodes[1]
}

// Open returns the Merkle authentication path for leaf index idx.
func (m *VecMerkleTree) Open(idx int) VecMerkleProof {
	depth := Log2Exact(m.leaves)
	sibs := make([][32]byte, depth)
	pos := m.leaves + idx
	for lvl := 0; lvl < depth; lvl++ {
		sibs[lvl] = m.nodes[pos^1]
		pos >>= 1
	}
	return VecMerkleProof{Siblings: sibs}
}

// UniqueSortedInts returns a canonically sorted deduplicated copy of indices.
func UniqueSortedInts(indices []int) []int {
	if len(indices) == 0 {
		return nil
	}
	cp := make([]int, len(indices))
	copy(cp, indices)
	sort.Ints(cp)
	out := cp[:1]
	for i := 1; i < len(cp); i++ {
		if cp[i] != cp[i-1] {
			out = append(out, cp[i])
		}
	}
	return out
}

// OpenBatch generates a canonical deduplicated multi-proof authenticating all leaves in
// uniqueSortedIndices against m.Root() with zero redundant sibling hashes.
func (m *VecMerkleTree) OpenBatch(uniqueSortedIndices []int) VecMerkleBatchProof {
	depth := Log2Exact(m.leaves)
	if len(uniqueSortedIndices) == 0 {
		return VecMerkleBatchProof{}
	}
	cur := make([]int, len(uniqueSortedIndices))
	for i, idx := range uniqueSortedIndices {
		cur[i] = m.leaves + idx
	}
	next := make([]int, 0, len(cur))
	hashes := make([][32]byte, 0, len(cur)*depth/2)

	for lvl := 0; lvl < depth; lvl++ {
		next = next[:0]
		for i := 0; i < len(cur); {
			pos := cur[i]
			sib := pos ^ 1
			if i+1 < len(cur) && cur[i+1] == sib {
				next = append(next, pos>>1)
				i += 2
			} else {
				hashes = append(hashes, m.nodes[sib])
				next = append(next, pos>>1)
				i++
			}
		}
		cur, next = next, cur
	}
	return VecMerkleBatchProof{Hashes: hashes}
}

// VerifyVecMerkleBatchProof verifies a deduplicated multi-proof against root for the
// strictly ascending leaf indices and their pre-hashed leaf digests.
func VerifyVecMerkleBatchProof(
	root [32]byte,
	leafCount int,
	uniqueSortedIndices []int,
	leafHashes [][32]byte,
	proof VecMerkleBatchProof,
) error {
	depth := Log2Exact(leafCount)
	if len(uniqueSortedIndices) == 0 || len(uniqueSortedIndices) != len(leafHashes) {
		return errors.New("batch merkle proof leaf count mismatch")
	}
	curPos := make([]int, len(uniqueSortedIndices))
	curHash := make([][32]byte, len(leafHashes))
	for i, idx := range uniqueSortedIndices {
		if idx < 0 || idx >= leafCount {
			return errors.New("batch merkle leaf index out of bounds")
		}
		if i > 0 && idx <= uniqueSortedIndices[i-1] {
			return errors.New("batch merkle indices not strictly ascending")
		}
		curPos[i] = leafCount + idx
		curHash[i] = leafHashes[i]
	}

	nextPos := make([]int, 0, len(curPos))
	nextHash := make([][32]byte, 0, len(curHash))
	h := sha3.New256()
	hIdx := 0

	for lvl := 0; lvl < depth; lvl++ {
		nextPos = nextPos[:0]
		nextHash = nextHash[:0]
		for i := 0; i < len(curPos); {
			pos := curPos[i]
			sib := pos ^ 1
			var parentHash [32]byte
			if i+1 < len(curPos) && curPos[i+1] == sib {
				// Because curPos is strictly ascending, pos is even and sib == pos+1 is odd.
				parentHash = hashMerkleInternalReuse(h, curHash[i], curHash[i+1])
				i += 2
			} else {
				if hIdx >= len(proof.Hashes) {
					return errors.New("truncated batch merkle proof")
				}
				sibHash := proof.Hashes[hIdx]
				hIdx++
				if pos&1 == 0 {
					parentHash = hashMerkleInternalReuse(h, curHash[i], sibHash)
				} else {
					parentHash = hashMerkleInternalReuse(h, sibHash, curHash[i])
				}
				i++
			}
			nextPos = append(nextPos, pos>>1)
			nextHash = append(nextHash, parentHash)
		}
		curPos, nextPos = nextPos, curPos
		curHash, nextHash = nextHash, curHash
	}
	if hIdx != len(proof.Hashes) {
		return errors.New("trailing unused hashes in batch merkle proof")
	}
	if len(curPos) != 1 || curPos[0] != 1 || curHash[0] != root {
		return errors.New("batch merkle proof root mismatch")
	}
	return nil
}

// VerifyVecMerkleProof checks that leafPayload hashes into root at leaf index idx.
func VerifyVecMerkleProof(root [32]byte, leafCount int, idx int, leafPayload []byte, proof VecMerkleProof) error {
	depth := Log2Exact(leafCount)
	if idx < 0 || idx >= leafCount {
		return errors.New("merkle leaf index out of bounds")
	}
	if len(proof.Siblings) != depth {
		return errors.New("merkle proof sibling count mismatch")
	}
	h := sha3.New256()
	cur := hashMerkleLeafReuse(h, leafPayload)
	pos := idx
	for lvl := 0; lvl < depth; lvl++ {
		if pos&1 == 0 {
			cur = hashMerkleInternalReuse(h, cur, proof.Siblings[lvl])
		} else {
			cur = hashMerkleInternalReuse(h, proof.Siblings[lvl], cur)
		}
		pos >>= 1
	}
	if cur != root {
		return errors.New("merkle proof root mismatch")
	}
	return nil
}

// HashElemRowReuse hashes a base-field trace row leaf without heap allocation.
func HashElemRowReuse(h *sha3.SHA3, row []Elem, scratch []byte) [32]byte {
	need := len(row) * 8
	if cap(scratch) < need {
		scratch = make([]byte, need)
	}
	buf := scratch[:need]
	for i, v := range row {
		binary.LittleEndian.PutUint64(buf[i*8:(i+1)*8], uint64(v))
	}
	return hashMerkleLeafReuse(h, buf)
}

// HashExtTupleReuse hashes a FRI coset tuple (2 or 4 ExtElems) without heap allocation.
func HashExtTupleReuse(h *sha3.SHA3, vals []ExtElem) [32]byte {
	var stack [64]byte
	var buf []byte
	need := len(vals) * 16
	if need <= len(stack) {
		buf = stack[:need]
	} else {
		buf = make([]byte, need)
	}
	for i, v := range vals {
		b := v.Bytes()
		copy(buf[i*16:(i+1)*16], b[:])
	}
	return hashMerkleLeafReuse(h, buf)
}

// HashExt4TupleReuse hashes an F_{p^4} FRI coset tuple (2 or 4 Ext4Elems) without heap allocation.
func HashExt4TupleReuse(h *sha3.SHA3, vals []Ext4Elem) [32]byte {
	var stack [128]byte
	var buf []byte
	need := len(vals) * 32
	if need <= len(stack) {
		buf = stack[:need]
	} else {
		buf = make([]byte, need)
	}
	for i, v := range vals {
		b := v.Bytes()
		copy(buf[i*32:(i+1)*32], b[:])
	}
	return hashMerkleLeafReuse(h, buf)
}

// SerializeElemRow packs a row of base-field elements canonically.
func SerializeElemRow(row []Elem) []byte {
	buf := make([]byte, len(row)*8)
	for i, v := range row {
		binary.LittleEndian.PutUint64(buf[i*8:(i+1)*8], uint64(v))
	}
	return buf
}

// SerializeExtPair packs a FRI folded pair (f(x), f(-x)) canonically.
func SerializeExtPair(left, right ExtElem) []byte {
	var buf [32]byte
	lb := left.Bytes()
	rb := right.Bytes()
	copy(buf[0:16], lb[:])
	copy(buf[16:32], rb[:])
	return buf[:]
}

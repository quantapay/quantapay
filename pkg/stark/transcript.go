package stark

import (
	"crypto/sha3"
	"encoding/binary"
	"errors"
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

func hashMerkleLeaf(data []byte) [32]byte {
	h := sha3.New256()
	h.Write([]byte{0x00})
	h.Write(data)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func hashMerkleInternal(left, right [32]byte) [32]byte {
	h := sha3.New256()
	h.Write([]byte{0x01})
	h.Write(left[:])
	h.Write(right[:])
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// BuildVecMerkleTree commits to a power-of-2 slice of serialized leaf payloads.
func BuildVecMerkleTree(leafPayloads [][]byte) *VecMerkleTree {
	n := len(leafPayloads)
	Log2Exact(n)
	nodes := make([][32]byte, 2*n)
	for i := 0; i < n; i++ {
		nodes[n+i] = hashMerkleLeaf(leafPayloads[i])
	}
	for i := n - 1; i >= 1; i-- {
		nodes[i] = hashMerkleInternal(nodes[2*i], nodes[2*i+1])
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

// VerifyVecMerkleProof checks that leafPayload hashes into root at leaf index idx.
func VerifyVecMerkleProof(root [32]byte, leafCount int, idx int, leafPayload []byte, proof VecMerkleProof) error {
	depth := Log2Exact(leafCount)
	if idx < 0 || idx >= leafCount {
		return errors.New("merkle leaf index out of bounds")
	}
	if len(proof.Siblings) != depth {
		return errors.New("merkle proof sibling count mismatch")
	}
	cur := hashMerkleLeaf(leafPayload)
	pos := idx
	for lvl := 0; lvl < depth; lvl++ {
		if pos&1 == 0 {
			cur = hashMerkleInternal(cur, proof.Siblings[lvl])
		} else {
			cur = hashMerkleInternal(proof.Siblings[lvl], cur)
		}
		pos >>= 1
	}
	if cur != root {
		return errors.New("merkle proof root mismatch")
	}
	return nil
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

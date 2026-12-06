// Package merkle implements an append-only SHA3-256 binary Merkle commitment tree
// with compact stateless inclusion proofs and fast snapshot cloning.
package merkle

import (
	"errors"
	"fmt"

	"pqpay/pkg/pqcrypto"
)

const (
	// TreeDepth supports up to 2^32 (~4.29 billion) shielded notes.
	TreeDepth = 32
)

var zeroHashes [TreeDepth + 1]pqcrypto.Hash

func init() {
	zeroHashes[0] = pqcrypto.HashDomain("pqpay.merkle.empty.v1")
	for i := 1; i <= TreeDepth; i++ {
		zeroHashes[i] = hashPair(zeroHashes[i-1], zeroHashes[i-1])
	}
}

func hashPair(left, right pqcrypto.Hash) pqcrypto.Hash {
	return pqcrypto.HashDomain("pqpay.merkle.node.v1", left[:], right[:])
}

// InclusionProof proves a note commitment exists at LeafIndex under Root.
type InclusionProof struct {
	LeafIndex uint64                    `json:"leaf_index"`
	Leaf      pqcrypto.Hash             `json:"leaf"`
	Siblings  [TreeDepth]pqcrypto.Hash  `json:"siblings"`
	Root      pqcrypto.Hash             `json:"root"`
}

// Verify checks a stateless Merkle inclusion proof in O(TreeDepth) hashes.
func Verify(proof *InclusionProof) bool {
	if proof == nil {
		return false
	}
	cur := proof.Leaf
	idx := proof.LeafIndex
	for level := 0; level < TreeDepth; level++ {
		if idx&1 == 0 {
			cur = hashPair(cur, proof.Siblings[level])
		} else {
			cur = hashPair(proof.Siblings[level], cur)
		}
		idx >>= 1
	}
	return cur == proof.Root
}

// Tree is an append-only sparse binary Merkle tree storing populated nodes.
type Tree struct {
	size   uint64
	levels [TreeDepth + 1]map[uint64]pqcrypto.Hash
}

// NewTree returns an empty commitment tree.
func NewTree() *Tree {
	t := &Tree{}
	for i := range t.levels {
		t.levels[i] = make(map[uint64]pqcrypto.Hash)
	}
	return t
}

// Size returns the number of appended leaves.
func (t *Tree) Size() uint64 {
	return t.size
}

// Root returns the current Merkle root.
func (t *Tree) Root() pqcrypto.Hash {
	if h, ok := t.levels[TreeDepth][0]; ok {
		return h
	}
	return zeroHashes[TreeDepth]
}

func (t *Tree) nodeAt(level int, index uint64) pqcrypto.Hash {
	if h, ok := t.levels[level][index]; ok {
		return h
	}
	return zeroHashes[level]
}

// Append inserts one note commitment and returns its leaf index and updated root.
func (t *Tree) Append(leaf pqcrypto.Hash) (uint64, pqcrypto.Hash) {
	idx := t.size
	t.size++

	cur := leaf
	pos := idx
	t.levels[0][pos] = cur
	for level := 0; level < TreeDepth; level++ {
		var left, right pqcrypto.Hash
		if pos&1 == 0 {
			left = cur
			right = t.nodeAt(level, pos+1)
		} else {
			left = t.nodeAt(level, pos-1)
			right = cur
		}
		cur = hashPair(left, right)
		pos >>= 1
		t.levels[level+1][pos] = cur
	}
	return idx, cur
}

// AppendBatch appends multiple commitments sequentially and returns the first leaf index and final root.
func (t *Tree) AppendBatch(leaves []pqcrypto.Hash) (uint64, pqcrypto.Hash) {
	first := t.size
	for _, leaf := range leaves {
		t.Append(leaf)
	}
	return first, t.Root()
}

// Proof builds a stateless InclusionProof for the leaf at leafIndex.
func (t *Tree) Proof(leafIndex uint64) (*InclusionProof, error) {
	if leafIndex >= t.size {
		return nil, fmt.Errorf("leaf index %d out of range (size %d)", leafIndex, t.size)
	}
	leaf, ok := t.levels[0][leafIndex]
	if !ok {
		return nil, errors.New("leaf missing from commitment tree")
	}
	var siblings [TreeDepth]pqcrypto.Hash
	pos := leafIndex
	for level := 0; level < TreeDepth; level++ {
		if pos&1 == 0 {
			siblings[level] = t.nodeAt(level, pos+1)
		} else {
			siblings[level] = t.nodeAt(level, pos-1)
		}
		pos >>= 1
	}
	return &InclusionProof{
		LeafIndex: leafIndex,
		Leaf:      leaf,
		Siblings:  siblings,
		Root:      t.Root(),
	}, nil
}

// Clone returns an isolated deep copy of the tree.
func (t *Tree) Clone() *Tree {
	cp := &Tree{size: t.size}
	for i := range t.levels {
		cp.levels[i] = make(map[uint64]pqcrypto.Hash, len(t.levels[i]))
		for k, v := range t.levels[i] {
			cp.levels[i][k] = v
		}
	}
	return cp
}

package merkle

import (
	"encoding/binary"
	"testing"

	"pqpay/pkg/pqcrypto"
)

func TestMerkleAppendAndVerify(t *testing.T) {
	tree := NewTree()
	emptyRoot := tree.Root()
	if emptyRoot.IsZero() {
		t.Fatalf("empty tree root should be domain-separated non-zero hash")
	}

	const count = 64
	roots := make([]pqcrypto.Hash, count)
	for i := uint64(0); i < count; i++ {
		var buf [8]byte
		binary.LittleEndian.PutUint64(buf[:], i)
		leaf := pqcrypto.HashDomain("test.leaf", buf[:])
		idx, root := tree.Append(leaf)
		if idx != i {
			t.Fatalf("expected index %d, got %d", i, idx)
		}
		roots[i] = root
	}

	// Verify inclusion proofs for every leaf against the final root.
	for i := uint64(0); i < count; i++ {
		proof, err := tree.Proof(i)
		if err != nil {
			t.Fatalf("Proof(%d): %v", i, err)
		}
		if !Verify(proof) {
			t.Fatalf("valid proof failed verification for leaf %d", i)
		}

		// Tampering with leaf must fail.
		bad := *proof
		bad.Leaf[0] ^= 0xFF
		if Verify(&bad) {
			t.Fatalf("tampered leaf unexpectedly verified")
		}

		// Tampering with sibling must fail.
		badSib := *proof
		badSib.Siblings[0][0] ^= 0x01
		if Verify(&badSib) {
			t.Fatalf("tampered sibling unexpectedly verified")
		}
	}

	// Verify clone isolation.
	cp := tree.Clone()
	origRoot := tree.Root()
	cp.Append(pqcrypto.HashDomain("extra"))
	if tree.Root() != origRoot {
		t.Fatalf("mutating clone mutated original tree")
	}
}

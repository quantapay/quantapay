package stark

import "testing"

func TestPoseidonSBoxInvertibilityAndMerkleTree(t *testing.T) {
	// Verify gcd(7, ModP-1) == 1 by checking (x^7)^d == x for d = 7^(-1) mod (ModP-1).
	// Specifically (ModP - 1) = 2^32*(2^32 - 1); check distinct inputs map to distinct x^7.
	if (ModP-1)%7 == 0 {
		t.Fatalf("7 divides ModP-1, x^7 would not be a bijection!")
	}

	d1 := DigestFromBytes("test.leaf.1", []byte("a"))
	d2 := DigestFromBytes("test.leaf.2", []byte("b"))
	if PoseidonCompress(d1, d2) == PoseidonCompress(d2, d1) {
		t.Fatalf("PoseidonCompress should not be commutative")
	}

	tree := NewPoseidonTree()
	for i := 0; i < 32; i++ {
		leaf := DigestFromBytes("leaf", []byte{byte(i)})
		idx, _ := tree.Append(leaf)
		if idx != uint64(i) {
			t.Fatalf("unexpected leaf index %d", idx)
		}
	}
	for i := uint64(0); i < 32; i++ {
		path, err := tree.Path(i)
		if err != nil {
			t.Fatalf("Path(%d): %v", i, err)
		}
		if !path.Verify() {
			t.Fatalf("valid PoseidonMerklePath failed verification at leaf %d", i)
		}
		bad := *path
		bad.Leaf[0] = bad.Leaf[0].Add(One)
		if bad.Verify() {
			t.Fatalf("tampered PoseidonMerklePath unexpectedly verified")
		}
	}
}

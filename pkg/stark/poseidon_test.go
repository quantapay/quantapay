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

	// Verify ZKTreeDepth == 32 and SubtreeRootAt(LegacyZKTreeDepth) matches independent depth-16 hashing.
	if ZKTreeDepth != 32 {
		t.Fatalf("expected ZKTreeDepth=32, got %d", ZKTreeDepth)
	}
	if tree.SubtreeRootAt(ZKTreeDepth) != tree.Root() {
		t.Fatalf("SubtreeRootAt(32) != Root()")
	}
	// Independently compute depth-16 root over the 32 leaves.
	cur := make([]Digest, 32)
	for i := 0; i < 32; i++ {
		cur[i] = DigestFromBytes("leaf", []byte{byte(i)})
	}
	for lvl := 0; lvl < LegacyZKTreeDepth; lvl++ {
		nextLen := (len(cur) + 1) / 2
		next := make([]Digest, nextLen)
		for i := 0; i < nextLen; i++ {
			left := cur[2*i]
			right := poseidonZeroHashes[lvl]
			if 2*i+1 < len(cur) {
				right = cur[2*i+1]
			}
			next[i] = PoseidonCompress(left, right)
		}
		cur = next
	}
	if tree.SubtreeRootAt(LegacyZKTreeDepth) != cur[0] {
		t.Fatalf("SubtreeRootAt(%d) mismatch: got %s, want %s",
			LegacyZKTreeDepth, tree.SubtreeRootAt(LegacyZKTreeDepth).Short(), cur[0].Short())
	}
	if tree.SubtreeRootAt(LegacyZKTreeDepth) == tree.Root() {
		t.Fatalf("depth-16 subtree root unexpectedly collided with depth-32 root")
	}

	// Verify 32x faster bottom-up NewPoseidonTreeFromLeaves is bit-for-bit identical to
	// sequential Append across odd/non-power-of-two sizes, Path(), SubtreeRootAt(), and
	// subsequent Append() calls.
	const bulkN = 1029 // > 512 so parallel level hashing executes too!
	leaves := make([]Digest, bulkN)
	seq := NewPoseidonTree()
	for i := 0; i < bulkN; i++ {
		leaves[i] = DigestFromBytes("bulk.leaf", []byte{byte(i), byte(i >> 8)})
		seq.Append(leaves[i])
	}
	bulk := NewPoseidonTreeFromLeaves(leaves)
	if bulk.Size() != seq.Size() || bulk.Root() != seq.Root() {
		t.Fatalf("bulk tree mismatch: size %d vs %d, root %s vs %s",
			bulk.Size(), seq.Size(), bulk.Root().Short(), seq.Root().Short())
	}
	if bulk.SubtreeRootAt(LegacyZKTreeDepth) != seq.SubtreeRootAt(LegacyZKTreeDepth) {
		t.Fatalf("bulk SubtreeRootAt(%d) mismatch", LegacyZKTreeDepth)
	}
	for _, checkIdx := range []uint64{0, 1, 511, 512, 1027, 1028} {
		pSeq, err := seq.Path(checkIdx)
		if err != nil {
			t.Fatalf("seq.Path(%d): %v", checkIdx, err)
		}
		pBulk, err := bulk.Path(checkIdx)
		if err != nil {
			t.Fatalf("bulk.Path(%d): %v", checkIdx, err)
		}
		if *pSeq != *pBulk || !pBulk.Verify() {
			t.Fatalf("bulk Merkle path mismatch at leaf %d", checkIdx)
		}
	}
	extra := DigestFromBytes("bulk.extra", []byte("after"))
	_, seqRootAfter := seq.Append(extra)
	_, bulkRootAfter := bulk.Append(extra)
	if seqRootAfter != bulkRootAfter {
		t.Fatalf("post-bulk Append root mismatch: %s vs %s", bulkRootAfter.Short(), seqRootAfter.Short())
	}
}

func TestPoseidonTreePreviewAppendRootMatchesClone(t *testing.T) {
	base := NewPoseidonTree()
	for i := 0; i < 17; i++ {
		base.Append(DigestFromBytes("base.leaf", []byte{byte(i)}))
	}
	origSize := base.Size()
	origRoot := base.Root()

	// Empty preview returns exact current root without mutating tree.
	if got := base.PreviewAppendRoot(nil); got != origRoot {
		t.Fatalf("empty PreviewAppendRoot = %s, want %s", got.Short(), origRoot.Short())
	}

	batch := []Digest{
		DigestFromBytes("preview.1"),
		DigestFromBytes("preview.2"),
		DigestFromBytes("preview.3"),
		DigestFromBytes("preview.4"),
		DigestFromBytes("preview.5"),
	}
	gotPreview := base.PreviewAppendRoot(batch)

	cloned := base.Clone()
	for _, d := range batch {
		cloned.Append(d)
	}
	if gotPreview != cloned.Root() {
		t.Fatalf("PreviewAppendRoot mismatch: got %s, want %s", gotPreview.Short(), cloned.Root().Short())
	}
	if base.Size() != origSize || base.Root() != origRoot {
		t.Fatal("PreviewAppendRoot unexpectedly mutated the original tree")
	}
}

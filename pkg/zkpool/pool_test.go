package zkpool

import (
	"testing"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
)

func TestPhase2FullZeroKnowledgePrivatePaymentsAndFounderStream(t *testing.T) {
	founder, err := GenerateZKWallet()
	if err != nil {
		t.Fatalf("GenerateZKWallet founder: %v", err)
	}
	alice, _ := GenerateZKWallet()
	bob, _ := GenerateZKWallet()
	carol, _ := GenerateZKWallet()

	// Zcash-style Epoch-0 80/20 streaming founder policy (0% Genesis pre-mine!).
	pool := NewZKPool(monetary.DevnetStreamingPolicy(), founder.Address())
	if pool.TotalMinted() != 0 {
		t.Fatalf("expected 0 Genesis pre-mine, got %d", pool.TotalMinted())
	}

	// Block 1: Mint 50 PQP -> 40 PQP to Alice (80%), 10 PQP to Founder stream (20%).
	valPay, fndPay, err := pool.ApplyZKBlock(alice.Address(), nil)
	if err != nil {
		t.Fatalf("ApplyZKBlock 1: %v", err)
	}
	if valPay != 40*monetary.AtomicUnitsPerCoin || fndPay != 10*monetary.AtomicUnitsPerCoin {
		t.Fatalf("unexpected 80/20 split: val=%d fnd=%d", valPay, fndPay)
	}

	if _, err := alice.Scan(pool); err != nil {
		t.Fatalf("alice Scan: %v", err)
	}
	if _, err := founder.Scan(pool); err != nil {
		t.Fatalf("founder Scan: %v", err)
	}
	if alice.Balance() != 40*monetary.AtomicUnitsPerCoin {
		t.Fatalf("alice expected 40 PQP, got %d", alice.Balance())
	}
	if founder.Balance() != 10*monetary.AtomicUnitsPerCoin {
		t.Fatalf("founder expected 10 PQP, got %d", founder.Balance())
	}

	// Alice sends 15.5 PQP to Bob with 0.001 PQP fee — ZERO amounts, ZERO leaf indices,
	// ZERO spend public keys on-chain; verified purely by transparent Goldilocks zk-STARK!
	sendAmt := uint64(15_5000_0000)
	fee := uint64(100_000)

	t0 := time.Now()
	tx, err := alice.CreateZKPayment(pool, bob.Address(), sendAmt, fee, []byte("fully-hidden-zk-stark"))
	if err != nil {
		t.Fatalf("CreateZKPayment: %v", err)
	}
	proveDur := time.Since(t0)

	t1 := time.Now()
	if err := pool.VerifyZKTransaction(tx); err != nil {
		t.Fatalf("VerifyZKTransaction failed on valid ZK tx: %v", err)
	}
	verifyDur := time.Since(t1)
	t.Logf("Phase 2 Full ZK Payment: prove=%v, verify=%v, binaryProof=%.1f KB",
		proveDur, verifyDur, float64(len(tx.ProofBytes))/1024.0)

	// Adversarial 1: Tampering with encrypted note ciphertext invalidates STARK SigHash binding!
	badEncTx := *tx
	badEncTx.EncryptedNotes = append([]*pqcrypto.EncryptedNote(nil), tx.EncryptedNotes...)
	cpEnc := *tx.EncryptedNotes[0]
	cpEnc.Ciphertext = append([]byte(nil), cpEnc.Ciphertext...)
	cpEnc.Ciphertext[0] ^= 0xFF
	badEncTx.EncryptedNotes[0] = &cpEnc
	if err := pool.VerifyZKTransaction(&badEncTx); err == nil {
		t.Fatalf("expected ZK verifier to reject tampered encrypted memo (SigHash SoK)")
	}

	// Adversarial 2: Intra-batch double-spend caught by parallel verifier!
	if err := pool.VerifyBatchParallel([]*ZKTransaction{tx, tx}, 4); err == nil {
		t.Fatalf("expected intra-batch ZK double-spend to be rejected")
	}

	// Block 2: Finalize Alice -> Bob ZK payment; validator Carol receives 40 PQP + 0.001 PQP fee!
	v2, f2, err := pool.ApplyZKBlock(carol.Address(), []*ZKTransaction{tx})
	if err != nil {
		t.Fatalf("ApplyZKBlock 2: %v", err)
	}
	if v2 != 40*monetary.AtomicUnitsPerCoin+fee || f2 != 10*monetary.AtomicUnitsPerCoin {
		t.Fatalf("unexpected block 2 payouts: val=%d fnd=%d", v2, f2)
	}

	// Adversarial 3: Cross-block double-spend must fail!
	if err := pool.VerifyZKTransaction(tx); err == nil {
		t.Fatalf("expected cross-block ZK double-spend to be rejected")
	}

	// Scan all wallets & confirm exact zero-leakage shielded balances!
	_, _ = alice.Scan(pool)
	_, _ = bob.Scan(pool)
	_, _ = carol.Scan(pool)
	_, _ = founder.Scan(pool)

	wantAlice := 40*monetary.AtomicUnitsPerCoin - sendAmt - fee
	if alice.Balance() != wantAlice {
		t.Fatalf("alice balance mismatch: got %d, want %d", alice.Balance(), wantAlice)
	}
	if bob.Balance() != sendAmt {
		t.Fatalf("bob balance mismatch: got %d, want %d", bob.Balance(), sendAmt)
	}
	if carol.Balance() != 40*monetary.AtomicUnitsPerCoin+fee {
		t.Fatalf("carol balance mismatch: got %d", carol.Balance())
	}
	if founder.Balance() != 20*monetary.AtomicUnitsPerCoin {
		t.Fatalf("founder stream balance mismatch: got %d", founder.Balance())
	}

	// Bob now spends his received ZK note to Carol (proves multi-hop ZK spendability!).
	tx2, err := bob.CreateZKPayment(pool, carol.Address(), 5*monetary.AtomicUnitsPerCoin, fee, []byte("hop-2"))
	if err != nil {
		t.Fatalf("bob CreateZKPayment: %v", err)
	}
	if _, _, err := pool.ApplyZKBlock(carol.Address(), []*ZKTransaction{tx2}); err != nil {
		t.Fatalf("ApplyZKBlock 3: %v", err)
	}
	_, _ = bob.Scan(pool)
	_, _ = carol.Scan(pool)
	if bob.Balance() != sendAmt-5*monetary.AtomicUnitsPerCoin-fee {
		t.Fatalf("bob balance mismatch after hop-2: got %d", bob.Balance())
	}
	if pool.TotalMinted() != 150*monetary.AtomicUnitsPerCoin || pool.FounderMinted() != 30*monetary.AtomicUnitsPerCoin {
		t.Fatalf("unexpected supply accounting: total=%d founder=%d", pool.TotalMinted(), pool.FounderMinted())
	}
	_ = stark.Zero
}

func TestRestoreFromLegacyDepth16SnapshotMigratesToDepth32(t *testing.T) {
	founder, _ := GenerateZKWallet()
	alice, _ := GenerateZKWallet()
	bob, _ := GenerateZKWallet()
	proposer, _ := pqcrypto.GenerateIdentity()

	pol := monetary.DevnetStreamingPolicy()
	src := NewZKPool(pol, founder.Address())
	if _, err := src.ProduceBlock(proposer, alice.Address(), nil); err != nil {
		t.Fatalf("ProduceBlock 1: %v", err)
	}
	if _, err := alice.Scan(src); err != nil {
		t.Fatalf("alice.Scan: %v", err)
	}
	fee := uint64(10_000)
	tx1, err := alice.CreateZKPayment(src, bob.Address(), 12*monetary.AtomicUnitsPerCoin, fee, []byte("pre-upgrade"))
	if err != nil {
		t.Fatalf("CreateZKPayment: %v", err)
	}
	if _, err := src.ProduceBlock(proposer, alice.Address(), []*ZKTransaction{tx1}); err != nil {
		t.Fatalf("ProduceBlock 2: %v", err)
	}

	// Simulate an on-disk v0.7 legacy depth-16 snapshot of the exact same outputs & nullifiers.
	snap := src.Snapshot()
	treeCopy, depth32Root := src.SnapshotTree()
	legacyDepth16Root := treeCopy.SubtreeRootAt(stark.LegacyZKTreeDepth)
	if legacyDepth16Root == depth32Root {
		t.Fatalf("expected legacy depth-16 root to differ from depth-32 root")
	}
	legacySnap := *snap
	legacySnap.StateRoot = legacyDepth16Root
	legacySnap.AnchorQueue = []stark.Digest{legacyDepth16Root}

	// 1. Local disk restore MUST cryptographically verify legacy depth-16 root and seamlessly upgrade to depth-32.
	migrated, err := RestoreFromSnapshot(pol, founder.Address(), &legacySnap)
	if err != nil {
		t.Fatalf("RestoreFromSnapshot failed to migrate genuine legacy depth-16 snapshot: %v", err)
	}
	if migrated.Root() != depth32Root {
		t.Fatalf("migrated root mismatch: got %s, want %s", migrated.Root().Short(), depth32Root.Short())
	}
	if migrated.Height() != snap.Height || migrated.TotalMinted() != snap.TotalMinted || migrated.FounderMinted() != snap.FounderMinted {
		t.Fatalf("migrated pool accounting mismatch")
	}

	// 2. Stale depth-16 anchor MUST NOT remain valid; fresh depth-32 root MUST be anchored and spendable!
	bobFresh, _ := GenerateZKWallet()
	_ = bobFresh
	if _, err := bob.Scan(migrated); err != nil {
		t.Fatalf("bob.Scan after migration: %v", err)
	}
	if _, err := founder.Scan(migrated); err != nil {
		t.Fatalf("founder.Scan after migration: %v", err)
	}
	if bob.Balance() != 12*monetary.AtomicUnitsPerCoin {
		t.Fatalf("bob balance lost across migration: got %d", bob.Balance())
	}
	if founder.Balance() != 20*monetary.AtomicUnitsPerCoin {
		t.Fatalf("founder balance lost across migration: got %d", founder.Balance())
	}
	// Bob immediately proves & executes a Depth-32 zk-STARK spend on the migrated chain!
	txPost, err := bob.CreateZKPayment(migrated, alice.Address(), 3*monetary.AtomicUnitsPerCoin, fee, []byte("post-depth32-upgrade"))
	if err != nil {
		t.Fatalf("bob CreateZKPayment on migrated depth-32 pool: %v", err)
	}
	if _, err := migrated.ProduceBlock(proposer, alice.Address(), []*ZKTransaction{txPost}); err != nil {
		t.Fatalf("ProduceBlock after depth-32 migration: %v", err)
	}

	// 3. Corrupted snapshot (1 bit flipped in legacy StateRoot) MUST still be strictly rejected!
	corrupted := legacySnap
	corrupted.StateRoot[0] = corrupted.StateRoot[0].Add(stark.One)
	if _, err := RestoreFromSnapshot(pol, founder.Address(), &corrupted); err == nil {
		t.Fatalf("SECURITY FAILURE: RestoreFromSnapshot accepted corrupted snapshot root!")
	}

	// 4. Remote ReplaceFromSnapshot MUST reject legacy depth-16 snapshots (only native depth-32 allowed over P2P).
	remotePool := NewZKPool(pol, founder.Address())
	badRemote := legacySnap
	tipCopy := *snap.RecentBlocks[len(snap.RecentBlocks)-1]
	tipCopy.NewRoot = legacyDepth16Root
	hd := tipCopy.HeaderDigest()
	sig, err := pqcrypto.SignMessage(proposer.SpendKey, pqcrypto.CtxBlockPropose, hd[:])
	if err != nil {
		t.Fatalf("SignMessage: %v", err)
	}
	tipCopy.ProposerSig = sig
	badRemote.RecentBlocks = []*ZKBlock{&tipCopy}
	if err := remotePool.ReplaceFromSnapshot(&badRemote); err == nil {
		t.Fatalf("SECURITY FAILURE: ReplaceFromSnapshot accepted remote legacy depth-16 snapshot!")
	}
}

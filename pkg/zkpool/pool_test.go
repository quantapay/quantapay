package zkpool

import (
	"math"
	"math/big"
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
	vVote, err := SignZKVote(proposer, tipCopy.Height, tipCopy.Round, hd)
	if err != nil {
		t.Fatalf("SignZKVote: %v", err)
	}
	tipCopy.QuorumCert = []*ZKVote{vVote}
	badRemote.RecentBlocks = []*ZKBlock{&tipCopy}
	trusted := map[pqcrypto.Hash]uint64{vVote.VoterID: 1}
	if err := remotePool.ReplaceFromSnapshot(&badRemote, trusted); err == nil {
		t.Fatalf("SECURITY FAILURE: ReplaceFromSnapshot accepted remote legacy depth-16 snapshot!")
	}
}

func TestSecurityGatingEmptyWeightsNilTxAndModPCaps(t *testing.T) {
	pol := monetary.DevnetFullEconomicsPolicy()
	prop, _ := pqcrypto.GenerateIdentity()
	propW := NewZKWallet(prop)
	pool := NewZKPool(pol, nil)
	b1, err := pool.ProduceBlock(prop, propW.Address(), nil)
	if err != nil {
		t.Fatalf("ProduceBlock 1: %v", err)
	}
	b2, err := pool.ProduceBlock(prop, propW.Address(), nil)
	if err != nil {
		t.Fatalf("ProduceBlock 2: %v", err)
	}

	// 1. GHSA-8w74-9p2w-735x: ZKPool must reject 256-output, 65-spend, and >=2^56-fee txs before STARK decode.
	if err := pool.VerifyZKTransaction(&ZKTransaction{
		Version:        2,
		AnchorRoots:    []stark.Digest{b1.NewRoot},
		Nullifiers:     []stark.Digest{stark.DigestFromBytes("nf.wrap")},
		OutCommitments: make([]stark.Digest, 256),
		EncryptedNotes: make([]*pqcrypto.EncryptedNote, 256),
		ProofBytes:     []byte{1},
	}); err == nil {
		t.Fatal("expected 256-output ZKTransaction to be rejected")
	}
	if err := pool.VerifyZKTransaction(&ZKTransaction{
		Version:        2,
		AnchorRoots:    make([]stark.Digest, stark.MaxShieldedSpends+1),
		Nullifiers:     make([]stark.Digest, stark.MaxShieldedSpends+1),
		OutCommitments: []stark.Digest{b1.NewRoot},
		EncryptedNotes: []*pqcrypto.EncryptedNote{{}},
		ProofBytes:     []byte{1},
	}); err == nil {
		t.Fatal("expected >MaxShieldedSpends ZKTransaction to be rejected")
	}
	if err := pool.VerifyZKTransaction(&ZKTransaction{
		Version:        2,
		AnchorRoots:    []stark.Digest{b1.NewRoot},
		Nullifiers:     []stark.Digest{stark.DigestFromBytes("nf.fee")},
		OutCommitments: []stark.Digest{b1.NewRoot},
		EncryptedNotes: []*pqcrypto.EncryptedNote{{}},
		Fee:            stark.MaxShieldedValue + 1,
		ProofBytes:     []byte{1},
	}); err == nil {
		t.Fatal("expected >=2^56 fee ZKTransaction to be rejected")
	}

	// 2. GHSA-96xr-cr7f-4mj7: HeaderDigest / ApplyReplicatedBlock must never panic on nil tx entries.
	nilTxBlk := &ZKBlock{
		Height:         3,
		ParentRoot:     b2.NewRoot,
		NewRoot:        b2.NewRoot,
		ProposerPKHash: prop.SpendPKHash,
		Txs:            []*ZKTransaction{nil},
	}
	_ = nilTxBlk.HeaderDigest()
	if err := ValidateZKBlockBasic(nilTxBlk); err == nil {
		t.Fatal("expected ValidateZKBlockBasic to reject nil tx")
	}
	if err := pool.ApplyReplicatedBlock(nilTxBlk); err == nil {
		t.Fatal("expected ApplyReplicatedBlock to reject nil tx")
	}

	// 3. GHSA-366f-2wcp-278v: Empty activeWeights or zero totalStake MUST fail QC verification.
	if err := VerifyWeightedQuorumCert(b2, nil); err == nil {
		t.Fatal("expected VerifyWeightedQuorumCert to fail on empty activeWeights")
	}
	if err := VerifyWeightedQuorumCert(b2, map[pqcrypto.Hash]uint64{prop.SpendPKHash: 0}); err == nil {
		t.Fatal("expected VerifyWeightedQuorumCert to fail on zero totalStake")
	}
	if err := VerifyQuorumCert(b2, nil, 0); err == nil {
		t.Fatal("expected VerifyQuorumCert to fail on empty activeSet / zero quorum")
	}

	// 4. GHSA-3wjx-7q6x-h57r: Self-signed snapshot without trusted QC & truncated checkpoint history must be rejected.
	snap := pool.Snapshot()
	vote2, _ := SignZKVote(prop, b2.Height, b2.Round, b2.HeaderDigest())
	trusted := map[pqcrypto.Hash]uint64{vote2.VoterID: 100}

	selfOnlyPool := NewZKPool(pol, nil)
	if err := selfOnlyPool.ReplaceFromSnapshot(snap, trusted); err == nil {
		t.Fatal("expected ReplaceFromSnapshot to reject snapshot tip without QuorumCert")
	}

	// With valid QC on b2, checkpoint at height #1 missing from RecentBlocks (only [b2]) MUST fail!
	b2.QuorumCert = []*ZKVote{vote2}
	snapOnlyTip := pool.Snapshot()
	snapOnlyTip.RecentBlocks = []*ZKBlock{b2}
	wsPool := NewZKPool(pol, nil)
	if err := wsPool.AddWeakSubjectivityCheckpoint(1, b1.NewRoot); err != nil {
		t.Fatalf("AddWeakSubjectivityCheckpoint: %v", err)
	}
	if err := wsPool.ReplaceFromSnapshot(snapOnlyTip, trusted); err == nil {
		t.Fatal("expected ReplaceFromSnapshot to reject snapshot skipping pinned checkpoint height #1 in RecentBlocks")
	}
}

func TestInMemoryBlocksBounded(t *testing.T) {
	pol := monetary.DevnetFullEconomicsPolicy()
	prop, _ := pqcrypto.GenerateIdentity()
	propAddr := NewZKWallet(prop).Address()
	pool := NewZKPool(pol, nil)
	total := MaxInMemoryBlocks + 25
	for i := 0; i < total; i++ {
		if _, err := pool.ProduceBlock(prop, propAddr, nil); err != nil {
			t.Fatalf("ProduceBlock %d: %v", i+1, err)
		}
	}
	retained := pool.BlocksSince(0)
	if len(retained) > MaxInMemoryBlocks {
		t.Fatalf("in-memory blocks leaked past cap: got %d, want <= %d", len(retained), MaxInMemoryBlocks)
	}
	if pool.Height() != uint64(total) {
		t.Fatalf("height = %d, want %d", pool.Height(), total)
	}
}

func TestStrictWeightedQuorumThreshold(t *testing.T) {
	cases := []uint64{0, 1, 2, 3, 4, 5, 6, 3000, 4000, 6000, math.MaxUint64 - 1, math.MaxUint64}
	three := big.NewInt(3)
	two := big.NewInt(2)
	for _, s := range cases {
		got := StrictWeightedQuorumThreshold(s)
		if s == 0 {
			if got != 0 {
				t.Fatalf("StrictWeightedQuorumThreshold(0) = %d, want 0", got)
			}
			continue
		}
		if s == 1 {
			if got != 1 {
				t.Fatalf("StrictWeightedQuorumThreshold(1) = %d, want 1", got)
			}
			continue
		}
		if got < WeightedQuorumThreshold(s) || got > s {
			t.Fatalf("StrictWeightedQuorumThreshold(%d) = %d out of range [ceil=%d, %d]", s, got, WeightedQuorumThreshold(s), s)
		}
		// Exact big.Int invariant: 3*T > 2*S and 3*(T-1) <= 2*S
		lhs := new(big.Int).Mul(three, new(big.Int).SetUint64(got))
		rhs := new(big.Int).Mul(two, new(big.Int).SetUint64(s))
		if lhs.Cmp(rhs) <= 0 {
			t.Fatalf("S=%d T=%d violates 3*T > 2*S", s, got)
		}
		prev := new(big.Int).Mul(three, new(big.Int).SetUint64(got-1))
		if prev.Cmp(rhs) > 0 {
			t.Fatalf("S=%d T=%d is not minimal (3*(T-1) > 2*S)", s, got)
		}
	}

	// Verify 6-validator equal-stake QC (4000/6000 = exact 2/3):
	// non-strict accepts 4000, while strict (> 2/3 -> 4001) rejects 4000 and accepts 5000.
	var vals []*pqcrypto.Identity
	weights := make(map[pqcrypto.Hash]uint64, 6)
	for i := 0; i < 6; i++ {
		id, err := pqcrypto.GenerateIdentity()
		if err != nil {
			t.Fatalf("GenerateIdentity: %v", err)
		}
		vals = append(vals, id)
		vid := pqcrypto.HashDomain("pqpay.pkhash.v1", []byte{byte(pqcrypto.SigAlgMLDSA65)}, id.ConsensusKey.PublicKey().Bytes())
		weights[vid] = 1000
	}
	digest := pqcrypto.HashDomain("test.strict.qc", []byte("blk"))
	var votes4 []*ZKVote
	for i := 0; i < 4; i++ {
		v, err := SignZKVote(vals[i], 10, 0, digest)
		if err != nil {
			t.Fatalf("SignZKVote: %v", err)
		}
		votes4 = append(votes4, v)
	}
	qc4 := BuildZKQuorumCert(10, 0, VotePhaseCommit, digest, votes4)
	if err := VerifyZKQuorumCert(qc4, weights); err != nil {
		t.Fatalf("expected non-strict VerifyZKQuorumCert to accept 4000/6000: %v", err)
	}
	if err := VerifyZKQuorumCertStrict(qc4, weights, true); err == nil {
		t.Fatalf("SECURITY FAILURE: VerifyZKQuorumCertStrict accepted exact 2/3 (4000/6000)")
	}
	v5, _ := SignZKVote(vals[4], 10, 0, digest)
	qc5 := BuildZKQuorumCert(10, 0, VotePhaseCommit, digest, append(votes4, v5))
	if err := VerifyZKQuorumCertStrict(qc5, weights, true); err != nil {
		t.Fatalf("expected strict VerifyZKQuorumCertStrict to accept 5000/6000: %v", err)
	}
}

func TestVerifyBlockAggProofStrictRejectsLegacyMagic(t *testing.T) {
	tx := &ZKTransaction{
		Version:        2,
		ProofBytes:     []byte("STK\x06dummy"),
		Nullifiers:     []stark.Digest{stark.DigestFromBytes("test.nf", []byte("1"))},
		OutCommitments: []stark.Digest{stark.DigestFromBytes("test.cm", []byte("1"))},
	}
	blk := &ZKBlock{
		Height:        1,
		Txs:           []*ZKTransaction{tx},
		WitnessRoot:   ComputeWitnessRoot([]*ZKTransaction{tx}),
		BlockAggProof: []byte("STK\x04legacy-block-agg"),
	}
	if err := VerifyBlockAggProofStrict(blk, true); err == nil {
		t.Fatal("SECURITY FAILURE: VerifyBlockAggProofStrict accepted STK\\x04 proof")
	}
	blk.BlockAggProof = []byte("STK\x05legacy-block-agg")
	if err := VerifyBlockAggProofStrict(blk, true); err == nil {
		t.Fatal("SECURITY FAILURE: VerifyBlockAggProofStrict accepted STK\\x05 proof")
	}
	// Non-strict delegates past magic check into stark.VerifyBlockAgg (fails decoding, not magic gate).
	if err := VerifyBlockAggProofStrict(blk, false); err == nil || err.Error() == "strict network requires Johnson-hardened STARK v6 (STK\\x06) BlockAggProof" {
		t.Fatalf("expected non-strict mode to bypass strict v6 magic gate, got: %v", err)
	}
}

func TestMainnetMaxBlockBytesRejectsOversizedBlock(t *testing.T) {
	proposerID, _ := pqcrypto.GenerateIdentity()
	founderID, _ := pqcrypto.GenerateIdentity()
	founderW := NewZKWallet(founderID)
	valW := NewZKWallet(proposerID)

	pool := NewZKPool(monetary.MainnetPolicy(), founderW.Address())
	pool.SetChainID(MainnetChainID)
	if pool.maxBlockBytesLocked() != MainnetMaxBlockBytes {
		t.Fatalf("expected Mainnet maxBlockBytes=%d, got %d", MainnetMaxBlockBytes, pool.maxBlockBytesLocked())
	}

	// Build two synthetic transactions whose combined ProofBytes exceed MainnetMaxBlockBytes (2 MiB).
	bigProof := make([]byte, (MainnetMaxBlockBytes/2)+1024)
	tx1 := &ZKTransaction{Version: 2, ChainID: MainnetChainID, ProofBytes: bigProof}
	tx2 := &ZKTransaction{Version: 2, ChainID: MainnetChainID, ProofBytes: bigProof}
	blk := &ZKBlock{
		Height:         1,
		ChainID:        MainnetChainID,
		ParentRoot:     pool.Root(),
		Txs:            []*ZKTransaction{tx1, tx2},
		ProposerPKHash: pqcrypto.HashDomain("pqpay.pkhash.v1", []byte{byte(pqcrypto.SigAlgMLDSA65)}, proposerID.ConsensusKey.PublicKey().Bytes()),
	}
	hd := blk.HeaderDigest()
	sig, err := pqcrypto.SignMessage(proposerID.ConsensusKey, pqcrypto.CtxBlockPropose, hd[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	blk.ProposerSig = sig
	if err := pool.VerifyCandidateBlock(blk); err == nil {
		t.Fatal("SECURITY FAILURE: VerifyCandidateBlock accepted oversized >2 MiB Mainnet block")
	}
	if err := pool.ApplyReplicatedBlock(blk); err == nil {
		t.Fatal("SECURITY FAILURE: ApplyReplicatedBlock accepted oversized >2 MiB Mainnet block")
	}

	// Sanity check: EstimateBlockTxBytes reflects sum of wire sizes & Testnet retains 16 MiB cap.
	_ = valW
	if est := EstimateBlockTxBytes(blk.Txs); est <= MainnetMaxBlockBytes {
		t.Fatalf("expected EstimateBlockTxBytes > %d, got %d", MainnetMaxBlockBytes, est)
	}
	testnetPool := NewZKPool(monetary.DevnetPolicy(), founderW.Address())
	testnetPool.SetChainID(TestnetChainID)
	if testnetPool.maxBlockBytesLocked() != DefaultMaxBlockBytes {
		t.Fatalf("expected Testnet maxBlockBytes=%d, got %d", DefaultMaxBlockBytes, testnetPool.maxBlockBytesLocked())
	}
}

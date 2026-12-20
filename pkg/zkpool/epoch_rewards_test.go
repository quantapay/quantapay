package zkpool

import (
	"path/filepath"
	"testing"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
)

func TestEpochBatchedRewards3ValidatorsConservationAnd95PctOutputReduction(t *testing.T) {
	founderID, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("gen founder: %v", err)
	}
	founderWallet := NewZKWallet(founderID)

	const numVals = 3
	valIDs := make([]*pqcrypto.Identity, numVals)
	valWallets := make([]*ZKWallet, numVals)
	for i := 0; i < numVals; i++ {
		id, err := pqcrypto.GenerateIdentity()
		if err != nil {
			t.Fatalf("gen val %d: %v", i, err)
		}
		valIDs[i] = id
		valWallets[i] = NewZKWallet(id)
	}

	// Enable Phase 9.5 epoch-batched rewards every 60 blocks starting from block #1.
	pol := monetary.DevnetFullEconomicsPolicy()
	pol.RewardBatchEpochBlocks = 60
	pol.RewardBatchActivationHeight = 1

	proposerPool := NewZKPool(pol, founderWallet.Address())
	followerPool := NewZKPool(pol, founderWallet.Address())

	// Attach DiskPoolStore to followerPool to exercise Phase 9.4 + 9.5 together.
	ds, err := OpenDiskStore(filepath.Join(t.TempDir(), "kv"))
	if err != nil {
		t.Fatalf("OpenDiskStore: %v", err)
	}
	defer ds.Close()
	if err := followerPool.AttachDiskStore(ds); err != nil {
		t.Fatalf("AttachDiskStore: %v", err)
	}

	// Simulate 62 blocks across 3 rotating validators so ALL 3 validators AND Founder flush epoch 1:
	// - Blocks 1..59: 0 coinbase outputs (accruing O(1) in consensus state!)
	// - Block 60 (val 0, epoch boundary): 1 consolidated ValOutput for val 0 + 1 consolidated FounderOutput (600 QTP)
	// - Block 61 (val 1): 1 consolidated ValOutput for val 1
	// - Block 62 (val 2): 1 consolidated ValOutput for val 2
	const totalBlocks = 62
	expectedValEarned := make([]uint64, numVals)
	var expectedFounderEarned uint64

	for h := 1; h <= totalBlocks; h++ {
		vIdx := (h - 1) % numVals
		cand, err := proposerPool.BuildCandidateBlock(valIDs[vIdx], valWallets[vIdx].Address(), nil, 0)
		if err != nil {
			t.Fatalf("BuildCandidateBlock #%d: %v", h, err)
		}
		if err := followerPool.VerifyCandidateBlock(cand); err != nil {
			t.Fatalf("VerifyCandidateBlock #%d: %v", h, err)
		}
		if err := proposerPool.ApplyReplicatedBlock(cand); err != nil {
			t.Fatalf("proposer ApplyReplicatedBlock #%d: %v", h, err)
		}
		if err := followerPool.ApplyReplicatedBlock(cand); err != nil {
			t.Fatalf("follower ApplyReplicatedBlock #%d: %v", h, err)
		}

		expectedValEarned[vIdx] += cand.ValidatorPay
		expectedFounderEarned += cand.FounderPay

		if h < 60 {
			if cand.ValOutput != nil || cand.FounderOutput != nil {
				t.Fatalf("height #%d: expected 0 coinbase outputs mid-epoch, got val=%v fnd=%v",
					h, cand.ValOutput != nil, cand.FounderOutput != nil)
			}
		}
		if h == 60 {
			if cand.FounderOutput == nil || cand.FounderPayoutMinted != 60*10*monetary.AtomicUnitsPerCoin {
				t.Fatalf("height #60: expected 600 QTP batched FounderOutput, got minted=%d output=%v",
					cand.FounderPayoutMinted, cand.FounderOutput != nil)
			}
		}
	}

	// Verify >96% coinbase output reduction: legacy would have emitted 62*2 = 124 outputs;
	// Phase 9.5 emitted ONLY 4 outputs total!
	outCount := followerPool.OutputCount()
	if outCount != 4 {
		t.Fatalf("expected exactly 4 total shielded outputs across %d blocks (96.8%% reduction vs 124 legacy), got %d",
			totalBlocks, outCount)
	}
	if proposerPool.Root() != followerPool.Root() {
		t.Fatalf("proposer/follower Merkle root mismatch: %s != %s", proposerPool.Root().Short(), followerPool.Root().Short())
	}

	// Verify every validator wallet and the Founder wallet decrypt their consolidated note cleanly
	// and hold EXACT 100% conserved balances!
	for i := 0; i < numVals; i++ {
		if _, err := valWallets[i].Scan(followerPool); err != nil {
			t.Fatalf("val %d scan: %v", i, err)
		}
		if got := valWallets[i].Balance(); got != expectedValEarned[i] {
			t.Fatalf("val %d balance mismatch: got %d, want %d", i, got, expectedValEarned[i])
		}
		if notes := valWallets[i].UnspentNotes(); len(notes) != 1 {
			t.Fatalf("val %d expected 1 consolidated note instead of ~20 dust notes, got %d", i, len(notes))
		}
	}

	if _, err := founderWallet.Scan(followerPool); err != nil {
		t.Fatalf("founder scan: %v", err)
	}
	// Founder flushed 60 blocks at height 60; blocks 61..62 (20 QTP) are pending in Epoch 2.
	wantFounderMinted := uint64(60) * 10 * monetary.AtomicUnitsPerCoin
	wantFounderPending := uint64(2) * 10 * monetary.AtomicUnitsPerCoin
	if got := founderWallet.Balance(); got != wantFounderMinted {
		t.Fatalf("founder balance mismatch: got %d, want %d", got, wantFounderMinted)
	}
	stats := followerPool.EpochRewardStats()
	if stats.PendingFounderAtomic != wantFounderPending {
		t.Fatalf("pending founder reward mismatch: got %d, want %d", stats.PendingFounderAtomic, wantFounderPending)
	}
	if wantFounderMinted+stats.PendingFounderAtomic != expectedFounderEarned {
		t.Fatalf("founder conservation violated: %d + %d != %d",
			wantFounderMinted, stats.PendingFounderAtomic, expectedFounderEarned)
	}

	// Verify a validator can immediately spend their consolidated epoch-batched coinbase note
	// via a real 128-bit Goldilocks zk-STARK transaction!
	recipientID, _ := pqcrypto.GenerateIdentity()
	recipientWallet := NewZKWallet(recipientID)
	tx, err := valWallets[0].CreateZKPayment(followerPool, recipientWallet.Address(), 100*monetary.AtomicUnitsPerCoin, 10_000, []byte("epoch-spend"))
	if err != nil {
		t.Fatalf("CreateZKPayment from epoch-batched coinbase note failed: %v", err)
	}
	blk63, err := proposerPool.BuildCandidateBlock(valIDs[0], valWallets[0].Address(), []*ZKTransaction{tx}, 0)
	if err != nil {
		t.Fatalf("BuildCandidateBlock #63 with epoch spend tx: %v", err)
	}
	if err := followerPool.ApplyReplicatedBlock(blk63); err != nil {
		t.Fatalf("ApplyReplicatedBlock #63: %v", err)
	}
	if _, err := recipientWallet.Scan(followerPool); err != nil {
		t.Fatalf("recipient scan: %v", err)
	}
	if got := recipientWallet.Balance(); got != 100*monetary.AtomicUnitsPerCoin {
		t.Fatalf("recipient balance after spending epoch coinbase note: got %d, want %d",
			got, 100*monetary.AtomicUnitsPerCoin)
	}
}

func TestEpochBatchedRewardsMidChainActivationSnapshotAndAdversarialSecurity(t *testing.T) {
	founderID, _ := pqcrypto.GenerateIdentity()
	founderWallet := NewZKWallet(founderID)
	valID, _ := pqcrypto.GenerateIdentity()
	valWallet := NewZKWallet(valID)

	// Legacy per-block mode for blocks #1..#5; activate 10-block epoch batching at height #6!
	pol := monetary.DevnetFullEconomicsPolicy()
	pol.RewardBatchEpochBlocks = 10
	pol.RewardBatchActivationHeight = 6

	pool := NewZKPool(pol, founderWallet.Address())

	// 1. Blocks #1..#5 must stay 100% legacy per-block (2 outputs/block, zero epoch fields).
	for h := 1; h <= 5; h++ {
		blk, err := pool.ProduceBlock(valID, valWallet.Address(), nil)
		if err != nil {
			t.Fatalf("legacy ProduceBlock #%d: %v", h, err)
		}
		if blk.ValOutput == nil || blk.FounderOutput == nil {
			t.Fatalf("height #%d (pre-activation): expected legacy coinbase outputs", h)
		}
		if blk.ValPayoutMinted != 0 || blk.FounderPayoutMinted != 0 || blk.ValPayoutOwnerPK != (stark.Digest{}) {
			t.Fatalf("height #%d (pre-activation): epoch fields must be zero for legacy HeaderDigest compatibility", h)
		}
	}
	if pool.OutputCount() != 10 {
		t.Fatalf("expected 10 outputs after 5 legacy blocks, got %d", pool.OutputCount())
	}

	// 2. Blocks #6..#10 accrue mid-epoch (0 new outputs!), then snapshot & restore mid-epoch!
	for h := 6; h <= 10; h++ {
		blk, err := pool.ProduceBlock(valID, valWallet.Address(), nil)
		if err != nil {
			t.Fatalf("epoch ProduceBlock #%d: %v", h, err)
		}
		if blk.ValOutput != nil || blk.FounderOutput != nil {
			t.Fatalf("height #%d (mid-epoch): expected 0 coinbase outputs", h)
		}
	}
	if pool.OutputCount() != 10 {
		t.Fatalf("expected output count to stay 10 during accrual blocks #6..#10, got %d", pool.OutputCount())
	}

	// Snapshot mid-epoch and restore into a brand new pool — pending balances MUST survive!
	snap := pool.Snapshot()
	restored, err := RestoreFromSnapshot(pol, founderWallet.Address(), snap)
	if err != nil {
		t.Fatalf("RestoreFromSnapshot mid-epoch: %v", err)
	}
	erBefore := pool.EpochRewardStats()
	erAfter := restored.EpochRewardStats()
	if erBefore.PendingValidatorAtomic != erAfter.PendingValidatorAtomic ||
		erBefore.PendingFounderAtomic != erAfter.PendingFounderAtomic {
		t.Fatalf("mid-epoch snapshot lost pending accruals: before=%+v after=%+v", erBefore, erAfter)
	}

	// 3. Adversarial test A: rogue proposer tries to emit premature ValOutput at height #11.
	badPremature, err := restored.BuildCandidateBlock(valID, valWallet.Address(), nil, 0)
	if err != nil {
		t.Fatalf("BuildCandidateBlock #11: %v", err)
	}
	fakeCM, _, fakeEnc, _ := SealZKNote(valWallet.Address(), 40*monetary.AtomicUnitsPerCoin, []byte("premature"))
	badPremature.ValOutput = &ZKOutputRecord{BlockHeight: 11, Commitment: fakeCM, Encrypted: fakeEnc}
	hd := badPremature.HeaderDigest()
	badPremature.ProposerSig, _ = pqcrypto.SignMessage(valID.ConsensusKey, pqcrypto.CtxBlockPropose, hd[:])
	if err := restored.VerifyCandidateBlock(badPremature); err == nil {
		t.Fatal("expected VerifyCandidateBlock to reject premature ValOutput mid-epoch")
	}

	// 4. Advance blocks #11..#14 (still accruing), then test Adversarial B at boundary #15:
	//    rogue proposer tries to secretly inflate ValOutput value by +1,000,000 QTP!
	for h := 11; h <= 14; h++ {
		if _, err := restored.ProduceBlock(valID, valWallet.Address(), nil); err != nil {
			t.Fatalf("ProduceBlock #%d: %v", h, err)
		}
	}
	validBoundary, err := restored.BuildCandidateBlock(valID, valWallet.Address(), nil, 0)
	if err != nil {
		t.Fatalf("BuildCandidateBlock #15 (boundary): %v", err)
	}
	if validBoundary.ValOutput == nil || validBoundary.FounderOutput == nil {
		t.Fatal("expected both ValOutput and FounderOutput at epoch boundary #15 (rel=10)")
	}

	// Tamper ValOutput with an inflated 1,000,000 QTP hidden note while keeping ValPayoutMinted honest!
	inflated := *validBoundary
	bl := DeterministicValidatorBlinding(inflated.Height, inflated.ParentRoot, inflated.ProposerPKHash)
	infCM, infEnc, err := SealZKNoteWithBlinding(valWallet.Address(), inflated.ValPayoutMinted+1_000_000*monetary.AtomicUnitsPerCoin, bl, []byte("evil-inflate"))
	if err != nil {
		t.Fatalf("seal inflated note: %v", err)
	}
	inflatedRec := *validBoundary.ValOutput
	inflatedRec.Commitment = infCM
	inflatedRec.Encrypted = infEnc
	inflated.ValOutput = &inflatedRec
	sim := restored.tree.Clone()
	sim.Append(inflated.ValOutput.Commitment)
	sim.Append(inflated.FounderOutput.Commitment)
	inflated.NewRoot = sim.Root()
	hdInf := inflated.HeaderDigest()
	inflated.ProposerSig, _ = pqcrypto.SignMessage(valID.ConsensusKey, pqcrypto.CtxBlockPropose, hdInf[:])
	if err := restored.VerifyCandidateBlock(&inflated); err == nil {
		t.Fatal("SECURITY FAILURE: VerifyCandidateBlock accepted inflated validator coinbase commitment!")
	}

	// Legitimate boundary block #15 passes and mints exact 10-block batched notes!
	if err := restored.ApplyReplicatedBlock(validBoundary); err != nil {
		t.Fatalf("ApplyReplicatedBlock valid boundary #15: %v", err)
	}
	if restored.OutputCount() != 12 {
		t.Fatalf("expected 12 total outputs (10 legacy + 2 batched for blocks #6..#15), got %d", restored.OutputCount())
	}
	if _, err := valWallet.Scan(restored); err != nil {
		t.Fatalf("val scan: %v", err)
	}
	if _, err := founderWallet.Scan(restored); err != nil {
		t.Fatalf("founder scan: %v", err)
	}
	if got, want := valWallet.Balance(), uint64(15)*40*monetary.AtomicUnitsPerCoin; got != want {
		t.Fatalf("validator cumulative balance across legacy+epoch transition: got %d, want %d", got, want)
	}
	if got, want := founderWallet.Balance(), uint64(15)*10*monetary.AtomicUnitsPerCoin; got != want {
		t.Fatalf("founder cumulative balance across legacy+epoch transition: got %d, want %d", got, want)
	}
}

func TestMainnetFounderVestingLock90Days(t *testing.T) {
	mp := monetary.MainnetPolicy()
	if mp.FounderVestingStartHeight != 2_592_000 {
		t.Fatalf("MainnetPolicy().FounderVestingStartHeight = %d, want 2592000 (Day 90)", mp.FounderVestingStartHeight)
	}

	founderID, _ := pqcrypto.GenerateIdentity()
	founderWallet := NewZKWallet(founderID)
	valID, _ := pqcrypto.GenerateIdentity()
	valWallet := NewZKWallet(valID)

	pol := monetary.DevnetStreamingPolicy()
	pol.RewardBatchEpochBlocks = 20
	pol.RewardBatchActivationHeight = 1
	pol.FounderVestingStartHeight = 60

	pool := NewZKPool(pol, founderWallet.Address())
	for h := uint64(1); h <= 59; h++ {
		blk, err := pool.ProduceBlock(valID, valWallet.Address(), nil)
		if err != nil {
			t.Fatalf("ProduceBlock #%d: %v", h, err)
		}
		if blk.FounderOutput != nil || blk.FounderPayoutMinted != 0 {
			t.Fatalf("height #%d (< vesting cliff 60): expected zero minted FounderOutput", h)
		}
	}
	stats59 := pool.EpochRewardStats()
	if stats59.NextFounderPayoutBlock != 60 {
		t.Fatalf("NextFounderPayoutBlock at #59 = %d, want 60", stats59.NextFounderPayoutBlock)
	}
	wantAcc59 := uint64(59) * 10 * monetary.AtomicUnitsPerCoin
	if stats59.PendingFounderAtomic != wantAcc59 {
		t.Fatalf("PendingFounderAtomic at #59 = %d, want %d", stats59.PendingFounderAtomic, wantAcc59)
	}

	blk60, err := pool.ProduceBlock(valID, valWallet.Address(), nil)
	if err != nil {
		t.Fatalf("ProduceBlock #60: %v", err)
	}
	wantFlush := uint64(60) * 10 * monetary.AtomicUnitsPerCoin
	if blk60.FounderOutput == nil || blk60.FounderPayoutMinted != wantFlush {
		t.Fatalf("height #60: expected flushed founder output of %d, got minted=%d output=%v",
			wantFlush, blk60.FounderPayoutMinted, blk60.FounderOutput != nil)
	}
	if _, err := founderWallet.Scan(pool); err != nil {
		t.Fatalf("founder scan: %v", err)
	}
	if founderWallet.Balance() != wantFlush {
		t.Fatalf("founder balance at #60 = %d, want %d", founderWallet.Balance(), wantFlush)
	}
}

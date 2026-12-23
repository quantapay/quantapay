package swap

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

// TestSwapEscrowPruneAndFundingTxMalleabilityRejected verifies Critical Pass 5-1:
// 1. Mutating FundingTx.Fee on an already-mined funding tx fails VerifySwapFundingTx STARK verification.
// 2. Settling and pruning a swap beyond MaxRetainedSettledSwaps still rejects replay of the same
//    swapID, fundingTxHash, and escrow commitment via non-pruned replay sets.
func TestSwapEscrowPruneAndFundingTxMalleabilityRejected(t *testing.T) {
	valID, _ := pqcrypto.GenerateIdentity()
	initID, _ := pqcrypto.GenerateIdentity()
	rcptID, _ := pqcrypto.GenerateIdentity()
	valW := zkpool.NewZKWallet(valID)
	initW := zkpool.NewZKWallet(initID)
	rcptW := zkpool.NewZKWallet(rcptID)

	pool := zkpool.NewZKPool(monetary.DevnetStreamingPolicy(), nil)
	if _, err := pool.ProduceBlock(valID, valW.Address(), nil); err != nil {
		t.Fatalf("ProduceBlock 1: %v", err)
	}
	fundUserTx, err := valW.CreateZKPayment(pool, initW.Address(), 2*monetary.AtomicUnitsPerCoin, 10_000, []byte("seed"))
	if err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := pool.ProduceBlock(valID, valW.Address(), []*zkpool.ZKTransaction{fundUserTx}); err != nil {
		t.Fatalf("ProduceBlock 2: %v", err)
	}

	preimage := make([]byte, 32)
	preimage[0] = 0x5A
	hl := sha256.Sum256(preimage)
	amt := uint64(500_000)

	baseReq := &CreateSwapRequest{
		Direction:        "QTP_TO_EVM",
		RecipientPKHash:  rcptID.SpendPKHash,
		RecipientAddress: rcptW.Address().Encode(),
		RefundAddress:    initW.Address().Encode(),
		QTPAmountAtomic:  amt,
		HashLock:         hl,
		EVMChain:         "Base",
		EVMToken:         "USDC",
		EVMAmount:        "5.00",
		RefundBlocks:     10,
		Nonce:            77,
	}
	signedCreate, err := SignCreateSwap(initID, baseReq)
	if err != nil {
		t.Fatalf("SignCreateSwap: %v", err)
	}
	swapID, _, memo, err := ComputeEscrowBinding(initID.SpendPKHash, signedCreate)
	if err != nil {
		t.Fatalf("ComputeEscrowBinding: %v", err)
	}
	ftx, err := zkpool.CreateSwapFundingTx(initW, pool, memo, amt, 10_000)
	if err != nil {
		t.Fatalf("CreateSwapFundingTx: %v", err)
	}
	if _, err := pool.ProduceBlock(valID, valW.Address(), []*zkpool.ZKTransaction{ftx}); err != nil {
		t.Fatalf("ProduceBlock 3 (funding tx): %v", err)
	}

	// 1. Mutating Fee on the committed FundingTx MUST fail VerifySwapFundingTx!
	malleated := *ftx
	malleated.Fee += 1
	if _, _, err := zkpool.VerifySwapFundingTx(pool, nil, &malleated, memo, amt, false); err == nil {
		t.Fatal("CRITICAL (Pass 5-1): malleated committed FundingTx bypassed VerifySwapFundingTx!")
	}

	// 2. Execute legitimate lock -> claim -> prune beyond MaxRetainedSettledSwaps -> replay MUST fail.
	signedCreate.FundingTx = ftx
	lockOp, err := EncodeLockStateOp(signedCreate)
	if err != nil {
		t.Fatalf("EncodeLockStateOp: %v", err)
	}
	reg := NewRegistry()
	if _, _, err := reg.ApplyStateOp(lockOp, 3, pool.Root(), nil, pool, false); err != nil {
		t.Fatalf("ApplyStateOp lock: %v", err)
	}
	claimReq, err := SignClaimSwap(rcptID, swapID, preimage)
	if err != nil {
		t.Fatalf("SignClaimSwap: %v", err)
	}
	claimOp, _ := EncodeClaimStateOp(claimReq)
	if _, rel, err := reg.ApplyStateOp(claimOp, 4, pool.Root(), nil, pool, false); err != nil || rel == nil {
		t.Fatalf("ApplyStateOp claim failed: rel=%v err=%v", rel, err)
	}

	// Force-prune the settled swap out of r.swaps.
	reg.mu.Lock()
	for i := 0; i < MaxRetainedSettledSwaps+5; i++ {
		id := pqcrypto.HashDomain("fill.settled", []byte{byte(i), byte(i >> 8), byte(i >> 16)})
		reg.swaps[id] = &Swap{ID: id, Status: StatusEscrowClaimed, CreatedHeight: uint64(100 + i)}
	}
	reg.pruneSettledLocked()
	_, stillPresent := reg.swaps[swapID]
	reg.mu.Unlock()
	if stillPresent {
		t.Fatal("expected original settled swap to be pruned from r.swaps")
	}

	// Replay after snapshot/restore MUST fail (both usedSwapIDs, usedFundingTxs, usedEscrowCommitments survive!).
	restored := Restore(reg.Snapshot())
	if _, _, err := restored.ApplyStateOp(lockOp, 10, pool.Root(), nil, pool, false); err == nil {
		t.Fatal("CRITICAL (Pass 5-1): pruned settled swap was replayed and re-locked!")
	}
	_ = time.Second
}

// TestBTCHTLCMinimalLockTimePush verifies Info finding (OP_1..OP_16 for 1..16).
func TestBTCHTLCMinimalLockTimePush(t *testing.T) {
	hl := pqcrypto.HashDomain("btc.htlc.test", []byte("hl"))
	pub := "02" + "0101010101010101010101010101010101010101010101010101010101010101"
	s, err := BuildBTCHTLCScript(hl, pub, pub, 5)
	if err != nil {
		t.Fatalf("BuildBTCHTLCScript: %v", err)
	}
	raw, err := hex.DecodeString(s.RedeemScriptHex)
	if err != nil {
		t.Fatalf("decode redeem script: %v", err)
	}
	// After OP_ELSE (0x67), locktime 5 must be encoded as OP_5 (0x55) before OP_CLTV (0xb1).
	found := false
	for i := 0; i+2 < len(raw); i++ {
		if raw[i] == 0x67 && raw[i+1] == 0x55 && raw[i+2] == 0xb1 {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected minimal OP_5 (0x55) push after OP_ELSE, got %x", raw)
	}
}

package stark

import (
	"crypto/sha3"
	"encoding/binary"
	"testing"
	"time"
)

func makeMockBlockAggInputs(t *testing.T, txCount int) (BlockAggPublicInputs, []Digest, []uint64) {
	t.Helper()
	stmts := make([]Digest, txCount)
	fees := make([]uint64, txCount)
	for i := 0; i < txCount; i++ {
		var buf [8]byte
		binary.LittleEndian.PutUint64(buf[:], uint64(i+1))
		stmts[i] = DigestFromBytes("test.tx.stmt", buf[:])
		fees[i] = 10_000 + uint64(i)*137
	}
	stmtRoot, totalFees, err := ComputeBlockStmtRoot(stmts, fees)
	if err != nil {
		t.Fatalf("ComputeBlockStmtRoot: %v", err)
	}
	pub := BlockAggPublicInputs{
		BlockHeight:   36000,
		TxCount:       uint32(txCount),
		TotalFees:     totalFees,
		ParentRoot:    DigestFromBytes("test.parent"),
		NewRoot:       DigestFromBytes("test.new"),
		WitnessRoot:   sha3.Sum256([]byte("test-witness-root")),
		BlockStmtRoot: stmtRoot,
	}
	return pub, stmts, fees
}

func TestBlockAggSTARK_ProveVerifyAndForgeryRejection(t *testing.T) {
	// Test both non-power-of-2 (1, 13) and exact power-of-2 boundary (8 -> 256 rows, 64 -> 2048 rows).
	for _, txCount := range []int{1, 8, 13, 64} {
		pub, stmts, fees := makeMockBlockAggInputs(t, txCount)
		t0 := time.Now()
		proofBytes, err := ProveBlockAgg(pub, stmts, fees)
		proveDur := time.Since(t0)
		if err != nil {
			t.Fatalf("txCount=%d ProveBlockAgg failed: %v", txCount, err)
		}
		t1 := time.Now()
		if err := VerifyBlockAgg(pub, proofBytes); err != nil {
			t.Fatalf("txCount=%d VerifyBlockAgg failed: %v", txCount, err)
		}
		verifyDur := time.Since(t1)
		t.Logf("BlockAgg txCount=%d: proof=%d bytes (%.1f KB), prove=%v, verify=%v",
			txCount, len(proofBytes), float64(len(proofBytes))/1024.0,
			proveDur.Round(time.Millisecond), verifyDur.Round(time.Microsecond))

		// Forgery 1: tamper TotalFees
		badFee := pub
		badFee.TotalFees++
		if err := VerifyBlockAgg(badFee, proofBytes); err == nil {
			t.Fatalf("txCount=%d accepted forged TotalFees", txCount)
		}

		// Forgery 2: tamper BlockStmtRoot
		badStmt := pub
		badStmt.BlockStmtRoot[0] = badStmt.BlockStmtRoot[0].Add(One)
		if err := VerifyBlockAgg(badStmt, proofBytes); err == nil {
			t.Fatalf("txCount=%d accepted forged BlockStmtRoot", txCount)
		}

		// Forgery 3: tamper WitnessRoot (Fiat-Shamir header binding)
		badWit := pub
		badWit.WitnessRoot[0] ^= 0x80
		if err := VerifyBlockAgg(badWit, proofBytes); err == nil {
			t.Fatalf("txCount=%d accepted forged WitnessRoot", txCount)
		}

		// Forgery 4: tamper NewRoot
		badRoot := pub
		badRoot.NewRoot[1] = badRoot.NewRoot[1].Add(One)
		if err := VerifyBlockAgg(badRoot, proofBytes); err == nil {
			t.Fatalf("txCount=%d accepted forged NewRoot", txCount)
		}

		// Forgery 5: tamper BlockHeight
		badHeight := pub
		badHeight.BlockHeight++
		if err := VerifyBlockAgg(badHeight, proofBytes); err == nil {
			t.Fatalf("txCount=%d accepted forged BlockHeight", txCount)
		}

		// Forgery 6: corrupt proof bytes
		badProof := append([]byte(nil), proofBytes...)
		badProof[len(badProof)/2] ^= 0x01
		if err := VerifyBlockAgg(pub, badProof); err == nil {
			t.Fatalf("txCount=%d accepted bit-flipped proof", txCount)
		}
	}
}

func TestBlockAggSTARK_256Txs(t *testing.T) {
	pub, stmts, fees := makeMockBlockAggInputs(t, 256)
	t0 := time.Now()
	proofBytes, err := ProveBlockAgg(pub, stmts, fees)
	proveDur := time.Since(t0)
	if err != nil {
		t.Fatalf("256-tx ProveBlockAgg failed: %v", err)
	}
	t1 := time.Now()
	if err := VerifyBlockAgg(pub, proofBytes); err != nil {
		t.Fatalf("256-tx VerifyBlockAgg failed: %v", err)
	}
	verifyDur := time.Since(t1)
	t.Logf("BlockAgg 256 txs (8192 rows): proof=%d bytes (%.1f KB), prove=%v, verify=%v (%.0fx smaller than 256x82KB!)",
		len(proofBytes), float64(len(proofBytes))/1024.0,
		proveDur.Round(time.Millisecond), verifyDur.Round(time.Microsecond),
		float64(256*82*1024)/float64(len(proofBytes)))
}

func TestBlockAggSTARK_ModPWraparoundPrevented(t *testing.T) {
	// Mathematical invariants: neither v1 (<=255 txs @ 56-bit) nor v2 (<=1024 txs @ 52-bit)
	// can ever overflow uint64 or reach ModP.
	if MaxShieldedValue > (ModP-1)/uint64(MaxBlockAggV1Txs) {
		t.Fatalf("SECURITY FAILURE (v1): %d * %d >= ModP (%d)", MaxBlockAggV1Txs, MaxShieldedValue, ModP)
	}
	if MaxBlockAggFee > (ModP-1)/uint64(MaxBlockAggTxs) {
		t.Fatalf("SECURITY FAILURE (v2): %d * %d >= ModP (%d)", MaxBlockAggTxs, MaxBlockAggFee, ModP)
	}

	// Verify deterministic AIR version selection: v1 for <=255 txs, v2 for >=256 txs.
	airV1, err := NewBlockAggAIR(BlockAggPublicInputs{
		BlockHeight:   1,
		TxCount:       MaxBlockAggV1Txs,
		TotalFees:     MaxShieldedValue,
		BlockStmtRoot: DigestFromBytes("v1.root"),
	})
	if err != nil || airV1.Name() != "pqpay.block.agg.stark.v1" {
		t.Fatalf("expected pqpay.block.agg.stark.v1 for <=255 txs, got air=%v err=%v", airV1, err)
	}
	airV2, err := NewBlockAggAIR(BlockAggPublicInputs{
		BlockHeight:   1,
		TxCount:       MaxBlockAggV1Txs + 1,
		TotalFees:     MaxBlockAggFee,
		BlockStmtRoot: DigestFromBytes("v2.root"),
	})
	if err != nil || airV2.Name() != "pqpay.block.agg.stark.v2" {
		t.Fatalf("expected pqpay.block.agg.stark.v2 for 256 txs, got air=%v err=%v", airV2, err)
	}

	// Attempting to construct a 256-tx BlockAgg block whose fees wrap past MaxBlockAggFee / ModP MUST fail.
	stmts := make([]Digest, 256)
	fees := make([]uint64, 256)
	for i := range stmts {
		stmts[i] = DigestFromBytes("wrap.stmt", []byte{byte(i)})
		fees[i] = MaxBlockAggFee // sums way past MaxBlockAggFee on tx #1
	}
	if _, _, err := ComputeBlockStmtRoot(stmts, fees); err == nil {
		t.Fatal("expected ComputeBlockStmtRoot to reject total fees exceeding 52-bit MaxBlockAggFee")
	}
	if _, err := NewBlockAggAIR(BlockAggPublicInputs{
		BlockHeight:   1,
		TxCount:       256,
		TotalFees:     MaxBlockAggFee + 1,
		BlockStmtRoot: DigestFromBytes("wrap.root"),
	}); err == nil {
		t.Fatal("expected NewBlockAggAIR to reject TotalFees exceeding 52-bit MaxBlockAggFee")
	}
}

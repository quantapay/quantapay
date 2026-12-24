package node

import (
	"math"
	"testing"
	"time"

	"pqpay/pkg/zkpool"
)

// TestFeeMarketObserveBlockNoOverflowAtHighBaseFee verifies R6-P1-6.
func TestFeeMarketObserveBlockNoOverflowAtHighBaseFee(t *testing.T) {
	base := uint64(math.MaxUint64 / 64)
	fm := newFeeMarketState(base, 512)
	// Full block (512 == 2 * target) MUST increase fee by ~12.5% without overflowing uint64*excess.
	got := fm.ObserveBlock(512, base)
	wantDelta := feeMulDivU64(base, 256, 256*8)
	if got != base+wantDelta {
		t.Fatalf("LOW (R6-P1-6): ObserveBlock overflowed/miscalculated: got %d, want %d", got, base+wantDelta)
	}
	// Empty block (0) MUST decay back down cleanly to base without wrapping.
	decayed := fm.ObserveBlock(0, base)
	if decayed >= got || decayed < base {
		t.Fatalf("LOW (R6-P1-6): ObserveBlock decay out of bounds: got %d (prev=%d, base=%d)", decayed, got, base)
	}
}

// TestHandleRemoteBlockRejectsOversizedTxs verifies R6-P1-5.
func TestHandleRemoteBlockRejectsOversizedTxs(t *testing.T) {
	d, err := Start(Config{
		DataDir:       t.TempDir(),
		ChainID:       zkpool.TestnetChainID,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		BlockInterval: time.Hour,
		MaxBlockTxs:   2,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer d.Stop()

	oversized := &zkpool.ZKBlock{
		Height: 1,
		Txs: []*zkpool.ZKTransaction{
			{Version: 2},
			{Version: 2},
			{Version: 2},
		},
	}
	valid, relay := d.handleRemoteBlock(oversized)
	if valid || relay {
		t.Fatalf("LOW (R6-P1-5): expected handleRemoteBlock to reject block with 3 txs > MaxBlockTxs=2, got valid=%v relay=%v", valid, relay)
	}

	d.handleRemoteSyncBatch([]*zkpool.ZKBlock{oversized}, false)
	if d.pool.Height() != 0 {
		t.Fatalf("LOW (R6-P1-5): expected handleRemoteSyncBatch to reject oversized block, height=%d", d.pool.Height())
	}
}

// TestBuildFullPoolSnapshotWithSyncLockAndStopOrder verifies R6-P1-3 and R6-P1-4.
func TestBuildFullPoolSnapshotWithSyncLockAndStopOrder(t *testing.T) {
	d, err := Start(Config{
		DataDir:       t.TempDir(),
		ChainID:       zkpool.TestnetChainID,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		BlockInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if snap := d.buildFullPoolSnapshot(); snap == nil {
		t.Fatal("expected buildFullPoolSnapshot to succeed cleanly")
	}
	d.Stop()
	// Calling Stop twice must be safe/idempotent.
	d.Stop()
}

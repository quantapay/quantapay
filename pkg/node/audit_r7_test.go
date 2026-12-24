package node

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"pqpay/pkg/zkpool"
)

// TestFeeMarketObserveBlockExactMaxFeeOverflow verifies R7-P1-2.
func TestFeeMarketObserveBlockExactMaxFeeOverflow(t *testing.T) {
	// 1<<60 * 100 wraps mod 2^64 to 4<<60, which is still >= 1<<60 and bypassed the old check.
	base := uint64(1) << 60
	fm := newFeeMarketState(base, 512)
	fm.dynamicFee = ^uint64(0) - 10
	got := fm.ObserveBlock(512, base)
	if got != ^uint64(0) {
		t.Fatalf("LOW (R7-P1-2): expected maxFee to saturate at MaxUint64, got %d (wrapped below base*100)", got)
	}
}

// TestPersistBlockSkipsAlreadyCheckpointedHeight verifies R7-P1-3.
func TestPersistBlockSkipsAlreadyCheckpointedHeight(t *testing.T) {
	dir := t.TempDir()
	d, err := Start(Config{
		DataDir:       dir,
		ChainID:       zkpool.TestnetChainID,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		BlockInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer d.Stop()

	blk, err := d.pool.ProduceBlock(d.identity, d.rewardAddr, nil)
	if err != nil {
		t.Fatalf("ProduceBlock: %v", err)
	}
	d.persistMu.Lock()
	d.hasCheckpoint = true
	d.lastCheckpointHeight = blk.Height
	d.persistMu.Unlock()

	walPath := filepath.Join(dir, "blocks.wal")
	walSize := func() int64 {
		fi, err := os.Stat(walPath)
		if err != nil {
			return 0
		}
		return fi.Size()
	}
	before := walSize()
	d.persistBlock(blk)
	after := walSize()
	if after != before {
		t.Fatalf("LOW (R7-P1-3): expected persistBlock to skip already-checkpointed height #%d (wal %d -> %d bytes)",
			blk.Height, before, after)
	}
}

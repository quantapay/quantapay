package node

import (
	"encoding/json"
	"net"
	"testing"
	"time"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

// TestNonStrictTestnetPreservesPreTipAuxForSnapshotSync verifies R5-P1-1.
func TestNonStrictTestnetPreservesPreTipAuxForSnapshotSync(t *testing.T) {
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
	defer d.Stop()

	preRoot := d.ComputeAppStateRoot()
	blk, err := d.pool.ProduceBlockWithOpsAndReleases(d.identity, d.rewardAddr, nil, nil, nil)
	if err != nil {
		t.Fatalf("ProduceBlockWithOpsAndReleases: %v", err)
	}
	// Simulate a non-strict block carrying a non-zero AppStateRoot.
	blk.AppStateRoot = preRoot
	d.onBlockCommitted(blk)
	snap := d.buildFullPoolSnapshot()
	if snap == nil || len(snap.AuxStateJSON) == 0 {
		t.Fatal("expected snapshot with AuxStateJSON")
	}
	var aux poolAuxSnapshot
	if err := json.Unmarshal(snap.AuxStateJSON, &aux); err != nil {
		t.Fatalf("unmarshal AuxStateJSON: %v", err)
	}
	if !aux.PreTipAux {
		t.Fatal("HIGH (R5-P1-1): expected non-strict testnet chain to preserve PreTipAux=true for non-zero AppStateRoot")
	}
	if got := computeAppStateRootFromAux(&aux); got != blk.AppStateRoot {
		t.Fatalf("testnet PreTipAux AppStateRoot mismatch: got %s want %s", got.Short(), blk.AppStateRoot.Short())
	}
}

// TestStartClosesDiskKVOnRPCBindFailure verifies R5-P1-3.
func TestStartClosesDiskKVOnRPCBindFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	dir := t.TempDir()
	_, err = Start(Config{
		DataDir:       dir,
		ChainID:       zkpool.TestnetChainID,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     ln.Addr().String(), // Already occupied -> forces Start failure after DiskKV open
		BlockInterval: time.Hour,
	})
	if err == nil {
		t.Fatal("expected Start to fail when RPCListen port is occupied")
	}

	// Reopening the exact same DataDir MUST succeed cleanly with no leaked DiskKV locks/FDs.
	d2, err := Start(Config{
		DataDir:       dir,
		ChainID:       zkpool.TestnetChainID,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		BlockInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("LOW (R5-P1-3): failed to reopen DataDir after Start error (DiskKV leak?): %v", err)
	}
	_ = pqcrypto.Hash{}
	d2.Stop()
}

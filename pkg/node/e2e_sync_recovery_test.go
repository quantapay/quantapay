package node

import (
	"testing"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/storage"
	"pqpay/pkg/zkpool"
)

// TestE2EStrictEpochSnapshotFastSyncAndRestartConvergence runs a 3-validator strict-chain
// (MainnetChainID) cluster with epoch-batched rewards, exercises authenticated snapshot sync
// (PendingRewardsRoot + AnchorQueue + AppStateRoot) into a 4th node, restarts both a validator
// and the synced node from DiskKV+WAL+checkpoint, and asserts exact state convergence under -race.
func TestE2EStrictEpochSnapshotFastSyncAndRestartConvergence(t *testing.T) {
	founderID, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("gen founder: %v", err)
	}
	founderAddr := zkpool.NewZKWallet(founderID).Address().Encode()

	const n = 3
	dirs := make([]string, n)
	roster := make([]string, n)
	for i := 0; i < n; i++ {
		dirs[i] = t.TempDir()
		st, err := storage.Open(dirs[i])
		if err != nil {
			t.Fatalf("open store %d: %v", i, err)
		}
		id, _, err := st.LoadOrCreateIdentity()
		if err != nil {
			t.Fatalf("load id %d: %v", i, err)
		}
		roster[i] = pqcrypto.HashDomain("pqpay.pkhash.v1", []byte{byte(pqcrypto.SigAlgMLDSA65)}, id.ConsensusKey.PublicKey().Bytes()).Hex()
		_ = st.Close()
	}

	pol := monetary.MainnetPolicy()
	pol.InitialReward = 50 * monetary.AtomicUnitsPerCoin
	pol.RewardBatchEpochBlocks = 4
	pol.RewardBatchActivationHeight = 2

	daemons := make([]*Daemon, n)
	var peerAddrs []string
	for i := 0; i < n; i++ {
		d, err := Start(Config{
			DataDir:        dirs[i],
			ChainID:        zkpool.MainnetChainID,
			P2PListen:      "127.0.0.1:0",
			RPCListen:      "127.0.0.1:0",
			Peers:          append([]string(nil), peerAddrs...),
			Validators:     roster,
			BlockInterval:  100 * time.Millisecond,
			FastBlockDelay: 50 * time.Millisecond,
			FounderAddr:    founderAddr,
			Policy:         pol,
		})
		if err != nil {
			t.Fatalf("start validator %d: %v", i, err)
		}
		daemons[i] = d
		peerAddrs = append(peerAddrs, d.P2PAddr())
	}
	defer func() {
		for _, d := range daemons {
			if d != nil {
				d.Stop()
			}
		}
	}()

	// Wait until all 3 validators pass activation (#2) and at least two 4-block epoch boundaries (>= #10).
	deadline := time.Now().Add(25 * time.Second)
	for time.Now().Before(deadline) {
		allReady := true
		for _, d := range daemons {
			if d.pool.Height() < 10 {
				allReady = false
				break
			}
		}
		if allReady {
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	for i, d := range daemons {
		if d.pool.Height() < 10 {
			t.Fatalf("strict epoch cluster stalled: validator %d height=%d (<10)", i, d.pool.Height())
		}
	}

	// Deterministic strict snapshot sync check: snapshot from validator 0 -> fresh node 4.
	d4Dir := t.TempDir()
	d4, err := Start(Config{
		DataDir:        d4Dir,
		ChainID:        zkpool.MainnetChainID,
		P2PListen:      "127.0.0.1:0",
		RPCListen:      "127.0.0.1:0",
		Peers:          []string{daemons[0].P2PAddr()},
		Validators:     roster,
		BlockInterval:  time.Hour,
		FastBlockDelay: time.Hour,
		FounderAddr:    founderAddr,
		Policy:         pol,
	})
	if err != nil {
		t.Fatalf("start node 4: %v", err)
	}
	defer func() {
		if d4 != nil {
			d4.Stop()
		}
	}()

	snap := daemons[0].buildFullPoolSnapshot()
	if snap == nil {
		t.Fatal("expected buildFullPoolSnapshot on strict epoch cluster to return non-nil snapshot")
	}
	d4.handleRemoteSnapshot(snap)
	if d4.pool.Height() < snap.Height {
		t.Fatalf("d4 handleRemoteSnapshot failed to reach snapshot height %d (got %d)", snap.Height, d4.pool.Height())
	}
	// Verify pending reward snapshot parity immediately after snapshot apply (R6-P3-1 / R7-P3-1).
	if d4.pool.Height() == snap.Height {
		d4Snap := d4.pool.Snapshot()
		if d4Snap.PendingFounderReward != snap.PendingFounderReward {
			t.Fatalf("PendingFounderReward mismatch after snapshot sync: got %d want %d", d4Snap.PendingFounderReward, snap.PendingFounderReward)
		}
		if len(d4Snap.PendingValRewards) != len(snap.PendingValRewards) {
			t.Fatalf("PendingValRewards length mismatch after snapshot sync: got %d want %d", len(d4Snap.PendingValRewards), len(snap.PendingValRewards))
		}
	}

	// Restart validator 2 AND node 4 from disk (checkpoint.qtp + blocks.wal + DiskKV).
	h2Before := daemons[2].pool.Height()
	daemons[2].Stop()
	daemons[2] = nil
	d4.Stop()
	d4 = nil

	var rerr error
	daemons[2], rerr = Start(Config{
		DataDir:        dirs[2],
		ChainID:        zkpool.MainnetChainID,
		P2PListen:      "127.0.0.1:0",
		RPCListen:      "127.0.0.1:0",
		Peers:          []string{daemons[0].P2PAddr(), daemons[1].P2PAddr()},
		Validators:     roster,
		BlockInterval:  100 * time.Millisecond,
		FastBlockDelay: 50 * time.Millisecond,
		FounderAddr:    founderAddr,
		Policy:         pol,
	})
	if rerr != nil {
		t.Fatalf("restart validator 2: %v", rerr)
	}
	d4, rerr = Start(Config{
		DataDir:        d4Dir,
		ChainID:        zkpool.MainnetChainID,
		P2PListen:      "127.0.0.1:0",
		RPCListen:      "127.0.0.1:0",
		Peers:          []string{daemons[0].P2PAddr(), daemons[1].P2PAddr(), daemons[2].P2PAddr()},
		Validators:     roster,
		BlockInterval:  time.Hour,
		FastBlockDelay: time.Hour,
		FounderAddr:    founderAddr,
		Policy:         pol,
	})
	if rerr != nil {
		t.Fatalf("restart node 4: %v", rerr)
	}

	// Advance >= 3 more blocks and verify all 4 nodes converge identically on the same height.
	targetH := h2Before + 3
	deadline = time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if daemons[0].pool.Height() >= targetH &&
			daemons[1].pool.Height() >= targetH &&
			daemons[2].pool.Height() >= targetH &&
			d4.pool.Height() >= targetH {
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	for i, d := range []*Daemon{daemons[0], daemons[1], daemons[2], d4} {
		if d.pool.Height() < targetH {
			t.Fatalf("node %d did not converge after restart: height=%d target=%d", i, d.pool.Height(), targetH)
		}
	}

	// Compare state root at the minimum common finalized height (targetH) via RecentBlocks.
	findBlockAt := func(p *zkpool.ZKPool, h uint64) *zkpool.ZKBlock {
		for _, b := range p.RecentBlocks(64) {
			if b != nil && b.Height == h {
				return b
			}
		}
		return nil
	}
	blk0 := findBlockAt(daemons[0].pool, targetH)
	if blk0 == nil {
		t.Fatalf("missing block #%d on node 0", targetH)
	}
	for i, d := range []*Daemon{daemons[1], daemons[2], d4} {
		bi := findBlockAt(d.pool, targetH)
		if bi == nil {
			t.Fatalf("missing block #%d on node %d", targetH, i+1)
		}
		if bi.NewRoot != blk0.NewRoot || bi.AppStateRoot != blk0.AppStateRoot || bi.PendingRewardsRoot != blk0.PendingRewardsRoot {
			t.Fatalf("convergence mismatch at #%d on node %d: new_root=(%x vs %x) app=(%s vs %s) pr=(%s vs %s)",
				targetH, i+1,
				bi.NewRoot, blk0.NewRoot,
				bi.AppStateRoot.Short(), blk0.AppStateRoot.Short(),
				bi.PendingRewardsRoot.Short(), blk0.PendingRewardsRoot.Short())
		}
	}
}

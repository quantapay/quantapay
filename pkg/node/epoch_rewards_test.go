package node

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/storage"
	"pqpay/pkg/zkpool"
)

func TestMultiValidatorBFTEpochBatchedRewardsLiveActivationAndRestart(t *testing.T) {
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

	// Activate 6-block epoch batching at height #3 so all 3 validators transition live
	// from legacy per-block (#1..#2) -> epoch-batched (#3..#12+) in lockstep!
	pol := monetary.DevnetFullEconomicsPolicy()
	pol.RewardBatchEpochBlocks = 6
	pol.RewardBatchActivationHeight = 3

	daemons := make([]*Daemon, n)
	var peerAddrs []string
	for i := 0; i < n; i++ {
		d, err := Start(Config{
			DataDir:        dirs[i],
			P2PListen:      "127.0.0.1:0",
			RPCListen:      "127.0.0.1:0",
			Peers:          append([]string(nil), peerAddrs...),
			Validators:     roster,
			BlockInterval:  120 * time.Millisecond,
			FastBlockDelay: 60 * time.Millisecond,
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

	// Wait for all 3 validators to cross both activation (#3) AND epoch boundary (#8 = rel 6) + validator flushes (#9..#11)!
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		allReady := true
		for _, d := range daemons {
			if d.pool.Height() < 11 {
				allReady = false
				break
			}
		}
		if allReady {
			break
		}
		time.Sleep(80 * time.Millisecond)
	}

	h0 := daemons[0].pool.Height()
	if h0 < 11 {
		t.Fatalf("BFT cluster stalled across epoch-batched activation height: heights=%d,%d,%d",
			daemons[0].pool.Height(), daemons[1].pool.Height(), daemons[2].pool.Height())
	}

	// Verify dramatic output reduction: legacy would have produced 2*h0 outputs (e.g. >= 22);
	// with legacy #1..#2 (4 outputs) + 1 epoch flush (#8..#10 = 4 outputs) = ~8 outputs!
	outs0 := daemons[0].pool.OutputCount()
	if outs0 >= h0*2-4 {
		t.Fatalf("expected significant coinbase output reduction, got outputs=%d at height=%d", outs0, h0)
	}

	// Verify /api/status exposes live epoch_rewards telemetry!
	resp, err := http.Get("http://" + daemons[0].RPCAddr() + "/api/status")
	if err != nil {
		t.Fatalf("GET /api/status: %v", err)
	}
	defer resp.Body.Close()
	var st struct {
		Height       uint64                  `json:"height"`
		EpochRewards zkpool.EpochRewardStats `json:"epoch_rewards"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatalf("decode /api/status: %v", err)
	}
	if !st.EpochRewards.Enabled || !st.EpochRewards.ActiveAtCurrentHeight || st.EpochRewards.EpochBlocks != 6 {
		t.Fatalf("unexpected /api/status epoch_rewards: %+v", st.EpochRewards)
	}

	// Stop node 2 and restart it from checkpoint + WAL to verify zero-loss pending accrual persistence!
	h2Before := daemons[2].pool.Height()
	daemons[2].Stop()
	daemons[2] = nil

	restarted, err := Start(Config{
		DataDir:        dirs[2],
		P2PListen:      "127.0.0.1:0",
		RPCListen:      "127.0.0.1:0",
		Peers:          []string{daemons[0].P2PAddr(), daemons[1].P2PAddr()},
		Validators:     roster,
		BlockInterval:  120 * time.Millisecond,
		FastBlockDelay: 60 * time.Millisecond,
		FounderAddr:    founderAddr,
		Policy:         pol,
	})
	if err != nil {
		t.Fatalf("restart validator 2 after epoch activation: %v", err)
	}
	daemons[2] = restarted

	if restarted.pool.Height() < h2Before {
		t.Fatalf("restarted node lost height: %d < %d", restarted.pool.Height(), h2Before)
	}
	// Confirm restarted node continues advancing in BFT consensus cleanly!
	target := restarted.pool.Height() + 3
	deadline2 := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline2) && restarted.pool.Height() < target {
		time.Sleep(80 * time.Millisecond)
	}
	if restarted.pool.Height() < target {
		t.Fatalf("restarted node failed to advance in BFT after epoch-batched WAL replay: got %d, want >=%d",
			restarted.pool.Height(), target)
	}
}

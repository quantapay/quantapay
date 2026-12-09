package node

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/staking"
	"pqpay/pkg/stark"
	"pqpay/pkg/storage"
	"pqpay/pkg/zkpool"
)

func TestConsensusReplicatedStakingAcrossBFTAndFullNode(t *testing.T) {
	founderID, _ := pqcrypto.GenerateIdentity()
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

	stakePol := staking.Policy{
		MinStakeAtomic:         100 * monetary.AtomicUnitsPerCoin,
		EpochBlocks:            6,
		UnbondDelayBlocks:      12,
		MaxActivationsPerEpoch: 2,
		BootstrapGuardBlocks:   0,
		RequireOnChainBond:     false,
	}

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
			Policy:         monetary.DevnetFullEconomicsPolicy(),
			StakingPolicy:  stakePol,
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

	// Launch a 4th non-validating Full Node ("Danbo") peering into validator 0!
	danboDir := t.TempDir()
	danbo, err := Start(Config{
		DataDir:        danboDir,
		P2PListen:      "127.0.0.1:0",
		RPCListen:      "127.0.0.1:0",
		Peers:          []string{daemons[0].P2PAddr()},
		Validators:     roster, // Tracks the same BFT validator set as observer
		BlockInterval:  120 * time.Millisecond,
		FastBlockDelay: 60 * time.Millisecond,
		FounderAddr:    founderAddr,
		Policy:         monetary.DevnetFullEconomicsPolicy(),
		StakingPolicy:  stakePol,
	})
	if err != nil {
		t.Fatalf("start danbo full node: %v", err)
	}
	defer danbo.Stop()

	// Wait for initial peer mesh + 1 finalized block.
	waitUntil(t, 10*time.Second, func() bool {
		return danbo.Pool().Height() >= 1 && danbo.net.PeerCount() >= 1
	}, "danbo sync block #1")

	// Register "Danbo" via Danbo's OWN local RPC — verify it gossips via MsgStateOp, commits on-chain
	// into ZKBlock.StateOps, and replicates identically onto ALL 3 BFT validators + Explorer!
	regReq, err := staking.SignRegister(danbo.identity, "Danbo", danbo.P2PAddr(), danbo.Wallet().Address().Encode(), 500*monetary.AtomicUnitsPerCoin)
	if err != nil {
		t.Fatalf("SignRegister Danbo: %v", err)
	}
	body, _ := json.Marshal(regReq)
	resp, err := http.Post("http://"+danbo.RPCAddr()+"/api/validators/register", "application/json", bytes.NewReader(body))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/validators/register on Danbo failed: err=%v status=%v", err, resp)
	}
	var regResp map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&regResp)
	_ = resp.Body.Close()
	if regResp["consensus_replicated"] != true {
		t.Fatalf("expected consensus_replicated=true, got %+v", regResp)
	}

	danboID := danbo.ValidatorID().Hex()
	allNodes := append(append([]*Daemon(nil), daemons...), danbo)

	// Wait for ALL 4 nodes to see "Danbo" replicated in /api/validators AND activate at epoch boundary!
	waitUntil(t, 15*time.Second, func() bool {
		for _, node := range allNodes {
			foundActive := false
			for _, v := range node.staking.List() {
				if v.ValidatorID.Hex() == danboID && v.Moniker == "Danbo" && v.Status == staking.StatusActive {
					foundActive = true
					break
				}
			}
			if !foundActive {
				return false
			}
		}
		return true
	}, "Danbo replicated & ACTIVE across all 4 nodes")

	// Also verify Delegation gossiped from validator 2 replicates identically onto validator 0 and Danbo!
	delegator, _ := pqcrypto.GenerateIdentity()
	delAddr := zkpool.NewZKWallet(delegator).Address().Encode()
	delReq, err := staking.SignDelegate(delegator, danbo.ValidatorID(), delAddr, 25*monetary.AtomicUnitsPerCoin, 1)
	if err != nil {
		t.Fatalf("SignDelegate: %v", err)
	}
	delBody, _ := json.Marshal(delReq)
	dResp, err := http.Post("http://"+daemons[2].RPCAddr()+"/api/staking/delegate", "application/json", bytes.NewReader(delBody))
	if err != nil || dResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/staking/delegate on val2 failed: err=%v status=%v", err, dResp)
	}
	_ = dResp.Body.Close()

	waitUntil(t, 15*time.Second, func() bool {
		for _, node := range allNodes {
			dels := node.staking.ListDelegations(delegator.SpendPKHash)
			if len(dels) != 1 || dels[0].AmountAtomic != 25*monetary.AtomicUnitsPerCoin || dels[0].ValidatorID != danbo.ValidatorID() {
				return false
			}
		}
		return true
	}, "delegation to Danbo replicated across all 4 nodes")
}

func TestDynamicFeeMarketPriorityMempoolAndWeakSubjectivity(t *testing.T) {
	// 1. Dynamic Fee Market (EIP-1559 style congestion ramp + decay + cap)
	const baseFee uint64 = 10_000
	fm := newFeeMarketState(baseFee, 64)
	if fm.EffectiveMinFee(baseFee) != baseFee {
		t.Fatalf("initial fee mismatch")
	}
	// Full block (64 txs > target 32) ramps base fee up by +12.5% (10,000 -> 11,250).
	f1 := fm.ObserveBlock(64, baseFee)
	if f1 != 11_250 {
		t.Fatalf("expected +12.5%% ramp to 11250, got %d", f1)
	}
	// Sustained congestion hits ceiling (100x = 1,000,000) without overflowing.
	for i := 0; i < 80; i++ {
		fm.ObserveBlock(64, baseFee)
	}
	if got := fm.EffectiveMinFee(baseFee); got != baseFee*maxFeeMultiplier {
		t.Fatalf("expected fee cap %d, got %d", baseFee*maxFeeMultiplier, got)
	}
	// Empty blocks decay cleanly back down to exact floor baseFee.
	for i := 0; i < 120; i++ {
		fm.ObserveBlock(0, baseFee)
	}
	if got := fm.EffectiveMinFee(baseFee); got != baseFee {
		t.Fatalf("expected fee decay back to floor %d, got %d", baseFee, got)
	}

	// 2. Priority Mempool sorting + per-block MaxBlockTxs cap
	txLow := &zkpool.ZKTransaction{Version: 2, Fee: 10_000, Nullifiers: []stark.Digest{stark.DigestFromBytes("test.nf", []byte("low"))}}
	txMid := &zkpool.ZKTransaction{Version: 2, Fee: 50_000, Nullifiers: []stark.Digest{stark.DigestFromBytes("test.nf", []byte("mid"))}}
	txHigh := &zkpool.ZKTransaction{Version: 2, Fee: 250_000, Nullifiers: []stark.Digest{stark.DigestFromBytes("test.nf", []byte("high"))}}
	ordered := sortAndCapBlockTxs([]*zkpool.ZKTransaction{txLow, txHigh, txMid}, 2)
	if len(ordered) != 2 || ordered[0].Fee != 250_000 || ordered[1].Fee != 50_000 {
		t.Fatalf("priority mempool failed to prioritize high-fee txs & cap block: got %+v", ordered)
	}

	// 3. Long-Range Attack Defense: Mainnet 14-day unbonding & Weak Subjectivity Checkpoints
	if staking.DefaultMainnetPolicy().UnbondDelayBlocks < 400_000 {
		t.Fatalf("Mainnet unbonding window too short against Long-Range Attacks: %d", staking.DefaultMainnetPolicy().UnbondDelayBlocks)
	}

	valID, _ := pqcrypto.GenerateIdentity()
	valW := zkpool.NewZKWallet(valID)
	honestPool := zkpool.NewZKPool(monetary.DevnetFullEconomicsPolicy(), nil)
	var b1, b2, b3 *zkpool.ZKBlock
	b1, _ = honestPool.ProduceBlock(valID, valW.Address(), nil)
	b2, _ = honestPool.ProduceBlock(valID, valW.Address(), nil)
	b3, _ = honestPool.ProduceBlock(valID, valW.Address(), nil)

	// Parse & pin Weak Subjectivity Checkpoint at Height #3.
	spec := "3:" + b3.NewRoot.Hex()
	parsed, err := zkpool.ParseWeakSubjectivityCheckpoints(spec)
	if err != nil || len(parsed) != 1 || parsed[0].Height != 3 || parsed[0].Root != b3.NewRoot {
		t.Fatalf("ParseWeakSubjectivityCheckpoints failed: %v %+v", err, parsed)
	}

	// A new syncing node pinning Height #3 rejects a forged historical snapshot at Height #2!
	syncPool := zkpool.NewZKPool(monetary.DevnetFullEconomicsPolicy(), nil)
	if err := syncPool.AddWeakSubjectivityCheckpoint(3, b3.NewRoot); err != nil {
		t.Fatalf("AddWeakSubjectivityCheckpoint: %v", err)
	}
	forkPool := zkpool.NewZKPool(monetary.DevnetFullEconomicsPolicy(), nil)
	_, _ = forkPool.ProduceBlock(valID, valW.Address(), nil)
	_, _ = forkPool.ProduceBlock(valID, valW.Address(), nil)
	if err := syncPool.ReplaceFromSnapshot(forkPool.Snapshot()); err == nil {
		t.Fatal("SECURITY FAILURE: ReplaceFromSnapshot accepted snapshot below pinned Weak Subjectivity checkpoint!")
	}

	// And rejects a forged block #3 whose NewRoot disagrees with the pinned checkpoint!
	_ = syncPool.ApplyReplicatedBlock(b1)
	_ = syncPool.ApplyReplicatedBlock(b2)
	evilPool := zkpool.NewZKPool(monetary.DevnetFullEconomicsPolicy(), nil)
	_ = evilPool.ApplyReplicatedBlock(b1)
	_ = evilPool.ApplyReplicatedBlock(b2)
	evilB3, err := evilPool.ProduceBlock(valID, valW.Address(), nil) // Different random ValOutput blinding -> different NewRoot!
	if err != nil {
		t.Fatalf("produce evilB3: %v", err)
	}
	if evilB3.NewRoot == b3.NewRoot {
		t.Fatal("unexpected identical root")
	}
	if err := syncPool.ApplyReplicatedBlock(evilB3); err == nil {
		t.Fatal("SECURITY FAILURE: ApplyReplicatedBlock accepted Long-Range fork disagreeing with Weak Subjectivity checkpoint!")
	}
	// Honest block #3 matching the checkpoint succeeds!
	if err := syncPool.ApplyReplicatedBlock(b3); err != nil {
		t.Fatalf("honest block #3 failed weak subjectivity check: %v", err)
	}

	// 4. Explicit RAM Key Zeroization (Identity + ZKWallet)
	id, _ := pqcrypto.GenerateIdentity()
	zw := zkpool.NewZKWallet(id)
	zw.Zeroize()
	var zero32 [32]byte
	if id.Seed != zero32 || id.NullifierKey != zero32 || id.SpendKey != nil || id.ViewKey != nil {
		t.Fatal("Identity.Zeroize failed to wipe secret buffers")
	}
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(60 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for: %s", timeout, desc)
}

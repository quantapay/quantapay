package node

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pqpay/pkg/consensus"
	"pqpay/pkg/directory"
	"pqpay/pkg/monetary"
	"pqpay/pkg/oracle"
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
	waitUntil(t, 25*time.Second, func() bool {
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
	waitUntil(t, 30*time.Second, func() bool {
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

	waitUntil(t, 30*time.Second, func() bool {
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
	forkB2, _ := forkPool.ProduceBlock(valID, valW.Address(), nil)
	forkVote, _ := zkpool.SignZKVote(valID, forkB2.Height, forkB2.Round, forkB2.HeaderDigest())
	forkB2.QuorumCert = []*zkpool.ZKVote{forkVote}
	forkSnap := forkPool.Snapshot()
	trusted := map[pqcrypto.Hash]uint64{forkVote.VoterID: 1}
	if err := syncPool.ReplaceFromSnapshot(forkSnap, trusted); err == nil {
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

func TestSyncBatchRequiresWeightedQCAndSnapshotRejectsRogueAuxRoster(t *testing.T) {
	id, _ := pqcrypto.GenerateIdentity()
	valID := consensus.ValidatorID(id)

	d, err := Start(Config{
		DataDir:       t.TempDir(),
		P2PListen:     "127.0.0.1:0",
		Validators:    []string{valID.Hex()},
		Validator:     false,
		BlockInterval: time.Hour,
		Policy:        monetary.DevnetFullEconomicsPolicy(),
	})
	if err != nil {
		t.Fatalf("Start BFT follower: %v", err)
	}
	defer d.Stop()

	// Build a valid proposer-signed block on a parallel pool WITHOUT Commit QC.
	forkPool := zkpool.NewZKPool(monetary.DevnetFullEconomicsPolicy(), nil)
	b1, err := forkPool.ProduceBlock(id, zkpool.NewZKWallet(id).Address(), nil)
	if err != nil {
		t.Fatalf("ProduceBlock 1: %v", err)
	}

	// 1. GHSA-366f-2wcp-278v: handleRemoteSyncBatch on BFT node MUST reject blocks without QuorumCert.
	d.handleRemoteSyncBatch([]*zkpool.ZKBlock{b1}, false)
	if d.Pool().Height() != 0 {
		t.Fatalf("SECURITY FAILURE: handleRemoteSyncBatch applied height #%d without BFT QuorumCert!", d.Pool().Height())
	}

	// 2. GHSA-3wjx-7q6x-h57r: self-signed snapshot by an arbitrary key MUST be rejected.
	rogueID, _ := pqcrypto.GenerateIdentity()
	rogueAddr := zkpool.NewZKWallet(rogueID).Address()
	evilPool := zkpool.NewZKPool(monetary.DevnetFullEconomicsPolicy(), nil)
	evilB1, _ := evilPool.ProduceBlock(rogueID, rogueAddr, nil)
	evilVote, _ := zkpool.SignZKVote(rogueID, evilB1.Height, evilB1.Round, evilB1.HeaderDigest())
	evilB1.QuorumCert = []*zkpool.ZKVote{evilVote}
	evilSnap := evilPool.Snapshot()
	d.handleRemoteSnapshot(evilSnap)
	if d.Pool().Height() != 0 {
		t.Fatalf("SECURITY FAILURE: handleRemoteSnapshot accepted self-signed rogue snapshot!")
	}

	// 3. GHSA-3wjx-7q6x-h57r: Snapshot with trusted QC tip BUT tampered AuxStateJSON injecting
	// an unattested rogue active validator into d.staking / d.bft roster MUST be rejected!
	rogueValID := consensus.ValidatorID(rogueID)
	trustedPool := zkpool.NewZKPool(monetary.DevnetFullEconomicsPolicy(), nil)
	tb1, err := trustedPool.ProduceBlock(id, zkpool.NewZKWallet(id).Address(), nil)
	if err != nil {
		t.Fatalf("trusted ProduceBlock 1: %v", err)
	}
	trustedVote, _ := zkpool.SignZKVote(id, tb1.Height, tb1.Round, tb1.HeaderDigest())
	tb1.QuorumCert = []*zkpool.ZKVote{trustedVote}
	goodSnap := trustedPool.Snapshot()

	rogueStaking := &staking.Snapshot{
		Policy: staking.DefaultTestnetPolicy(),
		Validators: []*staking.ValidatorRecord{
			{
				ValidatorID: valID,
				Moniker:     "genesis-1",
				StakeAtomic: 1000 * monetary.AtomicUnitsPerCoin,
				Status:      staking.StatusActive,
				Genesis:     true,
			},
			{
				ValidatorID:  rogueValID,
				Moniker:      "rogue-hijacker",
				StakeAtomic:  999_999 * monetary.AtomicUnitsPerCoin,
				BondVerified: false,
				Status:       staking.StatusActive,
			},
		},
	}
	rawAux, _ := json.Marshal(&poolAuxSnapshot{Staking: rogueStaking})
	goodSnap.AuxStateJSON = rawAux
	d.handleRemoteSnapshot(goodSnap)

	weights, _, _ := d.bft.snapshotWeights()
	if weights[rogueValID] != 0 || d.staking.ActiveWeights()[rogueValID] != 0 {
		t.Fatalf("SECURITY FAILURE: tampered snapshot AuxStateJSON hijacked BFT/staking roster with %s!", rogueValID.Short())
	}
}

func TestRPCAuditHardeningAuthBoundsNilAndFaucet(t *testing.T) {
	founder, _ := zkpool.GenerateZKWallet()
	const token = "audit-bearer-secret-token"
	d, err := Start(Config{
		DataDir:     t.TempDir(),
		P2PListen:   "127.0.0.1:0",
		RPCListen:   "127.0.0.1:0",
		FounderAddr: founder.Address().Encode(),
		APIToken:    token,
		Policy:      monetary.DevnetStreamingPolicy(),
	})
	if err != nil {
		t.Fatalf("Start daemon: %v", err)
	}
	defer d.Stop()

	base := "http://" + d.RPCAddr()
	client := &http.Client{Timeout: 5 * time.Second}

	// 1. requireBearer MUST reject raw token missing "Bearer " prefix, and accept exact "Bearer " prefix.
	reqRaw, _ := http.NewRequest(http.MethodGet, base+"/api/wallet", nil)
	reqRaw.Header.Set("Authorization", token)
	respRaw, err := client.Do(reqRaw)
	if err != nil {
		t.Fatalf("raw auth request: %v", err)
	}
	respRaw.Body.Close()
	if respRaw.StatusCode != http.StatusUnauthorized {
		t.Fatalf("SECURITY FAILURE: raw Authorization without 'Bearer ' prefix returned %d", respRaw.StatusCode)
	}

	reqOK, _ := http.NewRequest(http.MethodGet, base+"/api/wallet", nil)
	reqOK.Header.Set("Authorization", "Bearer "+token)
	respOK, err := client.Do(reqOK)
	if err != nil {
		t.Fatalf("bearer auth request: %v", err)
	}
	respOK.Body.Close()
	if respOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with valid Bearer prefix, got %d", respOK.StatusCode)
	}

	// 2. GET-only endpoints MUST reject POST with 405 Method Not Allowed.
	for _, ep := range []string{"/api/status", "/api/blocks", "/api/validators", "/api/directory/list", "/api/outputs/compact"} {
		r, err := client.Post(base+ep, "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatalf("POST %s: %v", ep, err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("expected 405 Method Not Allowed for POST %s, got %d", ep, r.StatusCode)
		}
	}

	// 3. handleSendTx MUST reject float overflow, oversized body (>64KiB), and oversized memo.
	sendCases := []string{
		`{"to":"` + founder.Address().Encode() + `","amount_qtp":1e30}`,
		`{"to":"` + founder.Address().Encode() + `","amount_qtp":1.0,"memo":"` + strings.Repeat("m", pqcrypto.MaxMemoSize+1) + `"}`,
		`{"to":"` + founder.Address().Encode() + `","amount_qtp":1.0,"memo":"` + strings.Repeat("x", 70<<10) + `"}`,
	}
	for idx, body := range sendCases {
		req, _ := http.NewRequest(http.MethodPost, base+"/api/tx/send", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("send case %d: %v", idx, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("send case %d expected 400, got %d", idx, resp.StatusCode)
		}
	}

	// 4. handleTally on non-existent proposal MUST return 400/404 and NEVER panic on nil proposal.
	tallyReq, _ := http.NewRequest(http.MethodPost, base+"/api/gov/tally", strings.NewReader(`{"proposal_id":9999}`))
	tallyReq.Header.Set("Authorization", "Bearer "+token)
	tallyResp, err := client.Do(tallyReq)
	if err != nil {
		t.Fatalf("tally request: %v", err)
	}
	tallyResp.Body.Close()
	if tallyResp.StatusCode != http.StatusBadRequest && tallyResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 400/404 for unknown proposal tally, got %d", tallyResp.StatusCode)
	}

	// 5. handleStableQuote MUST reject out-of-range QTP/USD amounts.
	for _, q := range []string{"?amount_qtp=1e30", "?amount_usd=1e20"} {
		r, err := client.Get(base + "/api/commerce/stable-quote" + q)
		if err != nil {
			t.Fatalf("stable-quote %s: %v", q, err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusBadRequest {
			t.Fatalf("stable-quote %s expected 400, got %d", q, r.StatusCode)
		}
	}

	// 6. handleDirectoryList clamps extreme ?limit values safely and handleDirectoryResolve rejects >128 char q.
	dirResp, err := client.Get(base + "/api/directory/list?limit=99999999")
	if err != nil {
		t.Fatalf("directory list: %v", err)
	}
	dirResp.Body.Close()
	if dirResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on clamped directory list, got %d", dirResp.StatusCode)
	}
	longQResp, err := client.Get(base + "/api/directory/resolve?q=" + strings.Repeat("a", 130))
	if err != nil {
		t.Fatalf("directory resolve long q: %v", err)
	}
	longQResp.Body.Close()
	if longQResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on oversized directory resolve query, got %d", longQResp.StatusCode)
	}

	// 7. clientIPFromRequest MUST ignore spoofed proxy headers when RemoteAddr is non-loopback,
	//    and honor valid proxy IP headers when RemoteAddr is loopback.
	extReq := httptest.NewRequest(http.MethodPost, "/api/faucet", nil)
	extReq.RemoteAddr = "198.51.100.55:44321"
	extReq.Header.Set("CF-Connecting-IP", "203.0.113.1")
	extReq.Header.Set("X-Forwarded-For", "not-an-ip, 203.0.113.2")
	if got := clientIPFromRequest(extReq); got != "198.51.100.55" {
		t.Fatalf("SECURITY FAILURE: non-loopback client spoofed faucet IP to %q", got)
	}

	lbReq := httptest.NewRequest(http.MethodPost, "/api/faucet", nil)
	lbReq.RemoteAddr = "127.0.0.1:44321"
	lbReq.Header.Set("CF-Connecting-IP", "203.0.113.99") // untrusted unless explicitly behind Cloudflare (R3-P6-1)
	lbReq.Header.Set("X-Forwarded-For", "203.0.113.9")
	if got := clientIPFromRequest(lbReq); got != "203.0.113.9" {
		t.Fatalf("expected loopback reverse proxy to resolve X-Forwarded-For 203.0.113.9, got %q", got)
	}

	// 8. faucetLimiter MUST prune expired entries rather than growing unboundedly.
	fl := newFaucetLimiter(10, time.Minute, 1000)
	t0 := time.Now()
	for i := 0; i < 300; i++ {
		fl.reserve(fmt.Sprintf("198.51.%d.%d", i/250, i%250), fmt.Sprintf("pk-%d", i), t0)
	}
	fl.reserve("198.0.2.1", "fresh-pk", t0.Add(2*time.Minute))
	fl.mu.Lock()
	ipCount, recCount := len(fl.byIP), len(fl.byRecipient)
	fl.mu.Unlock()
	if ipCount != 1 || recCount != 1 {
		t.Fatalf("expected expired faucet entries to prune down to 1, got ip=%d rec=%d", ipCount, recCount)
	}
}

func TestGHSA3wqjKnownNetworkAutoLoadsTrustedRosterAndFastSyncs(t *testing.T) {
	founder, _ := zkpool.GenerateZKWallet()

	// 1. Unknown/private ChainID with NO Validators MUST fail closed on remote snapshots (GHSA-3wjx).
	privJoiner, err := Start(Config{
		DataDir:     t.TempDir(),
		P2PListen:   "127.0.0.1:0",
		RPCListen:   "127.0.0.1:0",
		FounderAddr: founder.Address().Encode(),
		Policy:      monetary.DevnetStreamingPolicy(),
	})
	if err != nil {
		t.Fatalf("start private joiner: %v", err)
	}
	defer privJoiner.Stop()
	if privJoiner.bft.enabled() {
		t.Fatal("private ChainID without Validators should NOT auto-enable BFT roster")
	}

	// Build a 600-block source chain (> MaxInMemoryBlocks=512) signed by a trusted validator.
	srcID, _ := pqcrypto.GenerateIdentity()
	payout, _ := zkpool.GenerateZKWallet()
	srcPool := zkpool.NewZKPool(monetary.DevnetStreamingPolicy(), founder.Address())
	srcPool.SetChainID(zkpool.TestnetChainID)
	var tip *zkpool.ZKBlock
	for i := 0; i < zkpool.MaxInMemoryBlocks+88; i++ {
		b, err := srcPool.ProduceBlock(srcID, payout.Address(), nil)
		if err != nil {
			t.Fatalf("ProduceBlock %d: %v", i+1, err)
		}
		v, err := zkpool.SignZKVote(srcID, b.Height, b.Round, b.HeaderDigest())
		if err != nil {
			t.Fatalf("SignZKVote %d: %v", i+1, err)
		}
		b.QuorumCert = []*zkpool.ZKVote{v}
		tip = b
	}
	if served := srcPool.BlocksSince(0); len(served) == 0 || served[0].Height <= 1 {
		t.Fatalf("expected pruned ring > #1 for 600-block chain, got first block #%v", served)
	}
	snap := srcPool.Snapshot()

	// Private joiner without roster MUST still refuse unauthenticated snapshot.
	privJoiner.handleRemoteSnapshot(snap)
	if privJoiner.Pool().Height() != 0 {
		t.Fatalf("SECURITY FAILURE: private roster-less node accepted remote snapshot to height %d", privJoiner.Pool().Height())
	}

	// 2. Reporter PoC parity: quantapay-testnet-1 full node started with NO --validators MUST auto-load
	//    built-in trusted Testnet validators AND reject forged 0-QC sync batches!
	testnetJoiner, err := Start(Config{
		DataDir:     t.TempDir(),
		ChainID:     zkpool.TestnetChainID,
		P2PListen:   "127.0.0.1:0",
		RPCListen:   "127.0.0.1:0",
		FounderAddr: founder.Address().Encode(),
		Policy:      monetary.DevnetStreamingPolicy(),
	})
	if err != nil {
		t.Fatalf("start testnet joiner: %v", err)
	}
	defer testnetJoiner.Stop()

	if !testnetJoiner.bft.enabled() {
		t.Fatal("expected quantapay-testnet-1 node without --validators to auto-load built-in trusted BFT roster")
	}
	weights, _, _ := testnetJoiner.bft.snapshotWeights()
	if len(weights) != len(zkpool.TestnetTrustedValidators) {
		t.Fatalf("expected %d built-in Testnet validators loaded, got %d", len(zkpool.TestnetTrustedValidators), len(weights))
	}

	// Forged 0-QC sync batch MUST be rejected automatically because trusted BFT roster is active!
	attPool := zkpool.NewZKPool(monetary.DevnetStreamingPolicy(), founder.Address())
	attPool.SetChainID(zkpool.TestnetChainID)
	forgedBlk, err := attPool.ProduceBlock(srcID, payout.Address(), nil)
	if err != nil {
		t.Fatalf("ProduceBlock forged: %v", err)
	}
	testnetJoiner.handleRemoteSyncBatch([]*zkpool.ZKBlock{forgedBlk}, false)
	if testnetJoiner.Pool().Height() != 0 {
		t.Fatalf("SECURITY FAILURE: testnet joiner accepted forged 0-QC sync batch to height %d", testnetJoiner.Pool().Height())
	}

	// 3. Trusted validator fast-sync over >512-block pruned chain succeeds cleanly via snapshot!
	testnetJoiner.bft.UpdateWeightedRoster(map[pqcrypto.Hash]uint64{
		consensus.ValidatorID(srcID): 1000 * monetary.AtomicUnitsPerCoin,
	})
	testnetJoiner.handleRemoteSnapshot(snap)
	if testnetJoiner.Pool().Height() != tip.Height || testnetJoiner.Pool().Root() != srcPool.Root() {
		t.Fatalf("expected 600-block snapshot fast-sync to height #%d, got #%d", tip.Height, testnetJoiner.Pool().Height())
	}
}

func TestAppStateRootDeterminismHeaderBindingAndDivergenceRejection(t *testing.T) {
	founder, _ := zkpool.GenerateZKWallet()
	vID1, _ := pqcrypto.GenerateIdentity()
	vID2, _ := pqcrypto.GenerateIdentity()
	roster := []string{
		consensus.ValidatorID(vID1).Hex(),
		consensus.ValidatorID(vID2).Hex(),
	}

	dir1 := t.TempDir()
	st1, err := storage.Open(dir1)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	_ = st1.Close()

	d1, err := Start(Config{
		DataDir:           dir1,
		ChainID:           zkpool.MainnetChainID,
		P2PListen:         "127.0.0.1:0",
		RPCListen:         "127.0.0.1:0",
		Validators:        roster,
		FounderAddr:       founder.Address().Encode(),
		Policy:            monetary.MainnetPolicy(),
		OracleEpochBlocks: 4,
	})
	if err != nil {
		t.Fatalf("start mainnet daemon: %v", err)
	}
	defer d1.Stop()

	// 1. Determinism: repeated calls produce identical hash, and mutating oracle state changes AppStateRoot.
	rootA := d1.ComputeAppStateRoot()
	if rootA.IsZero() {
		t.Fatal("expected non-zero AppStateRoot")
	}
	for i := 0; i < 50; i++ {
		if got := d1.ComputeAppStateRoot(); got != rootA {
			t.Fatalf("iteration %d: ComputeAppStateRoot non-deterministic: got %s want %s", i, got.Hex(), rootA.Hex())
		}
	}

	// Mutate oracle state and confirm AppStateRoot changes immediately.
	snapOr := d1.oracle.Snapshot()
	snapOr.TWAPPriceMicroUSD = 777 * oracle.MicroUSDPerUSD
	d1.oracle.ReplaceFromSnapshot(snapOr)
	rootB := d1.ComputeAppStateRoot()
	if rootB == rootA {
		t.Fatal("expected AppStateRoot to change when oracle TWAP mutates")
	}

	// 2. StrictChainID blocks commit AppStateRoot into block & HeaderDigest().
	blk, err := d1.ProduceBlockNow()
	if err != nil {
		t.Fatalf("ProduceBlockNow: %v", err)
	}
	if blk.AppStateRoot.IsZero() || blk.AppStateRoot != rootB {
		t.Fatalf("expected produced block AppStateRoot=%s, got %s", rootB.Hex(), blk.AppStateRoot.Hex())
	}
	hdOrig := blk.HeaderDigest()
	blkMut := *blk
	blkMut.AppStateRoot[0] ^= 0xff
	if blkMut.HeaderDigest() == hdOrig {
		t.Fatal("SECURITY FAILURE: mutating AppStateRoot did not change block HeaderDigest()")
	}

	// 3. handleRemoteProposal MUST reject a strict-network proposal carrying a mismatched AppStateRoot.
	d2, err := Start(Config{
		DataDir:           t.TempDir(),
		ChainID:           zkpool.MainnetChainID,
		P2PListen:         "127.0.0.1:0",
		RPCListen:         "127.0.0.1:0",
		Validators:        roster,
		FounderAddr:       founder.Address().Encode(),
		Policy:            monetary.MainnetPolicy(),
		OracleEpochBlocks: 4,
	})
	if err != nil {
		t.Fatalf("start peer daemon d2: %v", err)
	}
	defer d2.Stop()

	d2.pool.SetAppStateRoot(d2.ComputeAppStateRoot())
	nextH := d2.Pool().Height() + 1
	d2.bft.mu.Lock()
	leader := d2.bft.leaderFor(nextH, 0)
	d2.bft.mu.Unlock()
	proposerID := vID1
	if consensus.ValidatorID(vID2) == leader {
		proposerID = vID2
	}
	cand, err := d2.pool.BuildCandidateBlockWithOps(proposerID, founder.Address(), nil, nil, 0)
	if err != nil {
		t.Fatalf("BuildCandidateBlockWithOps: %v", err)
	}
	// Forge divergent AppStateRoot on candidate proposal & resign as legitimate round leader.
	cand.AppStateRoot[0] ^= 0x01
	candHD := cand.HeaderDigest()
	candSig, _ := pqcrypto.SignMessage(proposerID.ConsensusKey, pqcrypto.CtxBlockPropose, candHD[:])
	cand.ProposerSig = candSig

	d2.handleRemoteProposal(cand)
	d2.bft.mu.Lock()
	_, admitted := d2.bft.candidates[cand.HeaderDigest()]
	d2.bft.mu.Unlock()
	if admitted {
		t.Fatal("SECURITY FAILURE: handleRemoteProposal admitted Mainnet proposal with divergent AppStateRoot")
	}

	// 4. /api/status exposes app_state_root, and mutating staking/runtime changes ComputeAppStateRoot deterministically.
	req := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	rr := httptest.NewRecorder()
	d1.handleStatus(rr, req)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `"app_state_root"`) {
		t.Fatalf("expected /api/status 200 with app_state_root, got %d: %s", rr.Code, rr.Body.String())
	}
	// Mutate directory state cleanly and confirm binary AppStateRoot changes deterministically.
	preDirMut := d1.ComputeAppStateRoot()
	ptr, err := directory.ComputePointer(founder.Address().Encode())
	if err != nil {
		t.Fatalf("directory.ComputePointer: %v", err)
	}
	dSnap := d1.directory.Snapshot()
	dSnap.Records = append(dSnap.Records, &directory.Record{
		Pointer:          ptr,
		Handle:           "alice",
		Address:          founder.Address().Encode(),
		SpendPKHash:      vID1.SpendPKHash,
		RegisteredHeight: 1,
		UpdatedHeight:    1,
	})
	if err := d1.directory.ReplaceFromSnapshot(dSnap); err != nil {
		t.Fatalf("directory.ReplaceFromSnapshot: %v", err)
	}
	if d1.ComputeAppStateRoot() == preDirMut {
		t.Fatal("expected binary AppStateRoot to change when directory state mutates")
	}
}

func TestStrictMainnetQuorumRejectsExactTwoThirds(t *testing.T) {
	founder, _ := zkpool.GenerateZKWallet()
	var ids []*pqcrypto.Identity
	var roster []string
	weights := make(map[pqcrypto.Hash]uint64, 6)
	for i := 0; i < 6; i++ {
		id, err := pqcrypto.GenerateIdentity()
		if err != nil {
			t.Fatalf("GenerateIdentity %d: %v", i, err)
		}
		ids = append(ids, id)
		vid := consensus.ValidatorID(id)
		roster = append(roster, vid.Hex())
		weights[vid] = 1000
	}

	d, err := Start(Config{
		DataDir:     t.TempDir(),
		ChainID:     zkpool.MainnetChainID,
		P2PListen:   "127.0.0.1:0",
		RPCListen:   "127.0.0.1:0",
		Validators:  roster,
		FounderAddr: founder.Address().Encode(),
		Policy:      monetary.MainnetPolicy(),
	})
	if err != nil {
		t.Fatalf("start mainnet daemon: %v", err)
	}
	defer d.Stop()
	d.bft.UpdateWeightedRoster(weights)

	d.pool.SetAppStateRoot(d.ComputeAppStateRoot())
	blk, err := d.pool.BuildCandidateBlockWithOps(ids[0], founder.Address(), nil, nil, 0)
	if err != nil {
		t.Fatalf("BuildCandidateBlockWithOps: %v", err)
	}
	hd := blk.HeaderDigest()

	// Exact 2/3 stake (4 of 6 equal validators = 4000 / 6000) MUST be rejected under Mainnet strict > 2/3!
	exactTwoThirds := make([]*zkpool.ZKVote, 0, 4)
	for i := 0; i < 4; i++ {
		v, serr := zkpool.SignZKVote(ids[i], blk.Height, blk.Round, hd)
		if serr != nil {
			t.Fatalf("SignZKVote %d: %v", i, serr)
		}
		exactTwoThirds = append(exactTwoThirds, v)
	}
	qcExact := zkpool.BuildZKQuorumCert(blk.Height, blk.Round, zkpool.VotePhaseCommit, hd, exactTwoThirds)
	if valid, _ := d.handleRemoteQuorumCert(qcExact); valid {
		t.Fatalf("SECURITY FAILURE: Mainnet strict BFT accepted exact 2/3 QC (4000/6000) instead of > 2/3 (4001/6000)")
	}

	// Adding 5th validator (5000 / 6000 > 4001) MUST succeed.
	v5, serr := zkpool.SignZKVote(ids[4], blk.Height, blk.Round, hd)
	if serr != nil {
		t.Fatalf("SignZKVote 4: %v", serr)
	}
	qcStrict := zkpool.BuildZKQuorumCert(blk.Height, blk.Round, zkpool.VotePhaseCommit, hd, append(exactTwoThirds, v5))
	if valid, _ := d.handleRemoteQuorumCert(qcStrict); !valid {
		t.Fatalf("expected strict > 2/3 QC (5000/6000) to be accepted on Mainnet daemon")
	}
}

func TestCrashBetweenCheckpointAndWALResetSkipsStaleMeta(t *testing.T) {
	founder, _ := zkpool.GenerateZKWallet()
	dir := t.TempDir()
	d, err := Start(Config{
		DataDir:           dir,
		P2PListen:         "127.0.0.1:0",
		RPCListen:         "127.0.0.1:0",
		FounderAddr:       founder.Address().Encode(),
		Policy:            monetary.DevnetStreamingPolicy(),
		OracleEpochBlocks: 4,
	})
	if err != nil {
		t.Fatalf("start initial daemon: %v", err)
	}
	for i := 0; i < 3; i++ {
		if _, err := d.ProduceBlockNow(); err != nil {
			t.Fatalf("ProduceBlockNow %d: %v", i+1, err)
		}
	}

	// Simulate an updated Oracle price saved into checkpoint.qtp at Height #3.
	freshPrice := 888 * oracle.MicroUSDPerUSD
	orSnapFresh := d.oracle.Snapshot()
	orSnapFresh.TWAPPriceMicroUSD = freshPrice
	d.oracle.ReplaceFromSnapshot(orSnapFresh)
	d.saveCheckpointLocked()

	// Simulate a power cut BEFORE resetWALLocked() completed by appending a stale Height=1 WALRecordMeta
	// (with an obsolete $100 TWAP) directly into blocks.wal before restarting!
	staleOrSnap := d.oracle.Snapshot()
	staleOrSnap.TWAPPriceMicroUSD = 100 * oracle.MicroUSDPerUSD
	if err := d.store.AppendMeta(&storage.MetaState{
		Height:        1,
		Runtime:       d.host.ActiveRuntime(),
		Vaults:        d.vaults.Snapshot(),
		Staking:       d.staking.Snapshot(),
		Swaps:         d.swaps.Snapshot(),
		Directory:     d.directory.Snapshot(),
		Oracle:        staleOrSnap,
		Subscriptions: d.subscriptions.Snapshot(),
	}); err != nil {
		t.Fatalf("AppendMeta stale: %v", err)
	}
	// Restore in-memory price before stopping so Stop() does not flush stale data.
	d.oracle.ReplaceFromSnapshot(orSnapFresh)
	d.saveCheckpointLocked()
	// Now re-append stale meta AFTER final saveCheckpointLocked, close store cleanly without SaveCheckpoint.
	if err := d.store.AppendMeta(&storage.MetaState{
		Height:        1,
		Runtime:       d.host.ActiveRuntime(),
		Vaults:        d.vaults.Snapshot(),
		Staking:       d.staking.Snapshot(),
		Swaps:         d.swaps.Snapshot(),
		Directory:     d.directory.Snapshot(),
		Oracle:        staleOrSnap,
		Subscriptions: d.subscriptions.Snapshot(),
	}); err != nil {
		t.Fatalf("AppendMeta stale post-checkpoint: %v", err)
	}
	// Ensure Stop doesn't overwrite our injected WAL/checkpoint test artifact: inspect wal exists.
	walPath := filepath.Join(dir, "blocks.wal")
	walCopy, err := os.ReadFile(walPath)
	if err != nil {
		t.Fatalf("read wal copy: %v", err)
	}
	d.Stop()
	// Put back the pre-stop blocks.wal with stale Height=1 WALRecordMeta if Stop reset or kept it.
	if err := os.WriteFile(walPath, walCopy, 0o600); err != nil {
		t.Fatalf("restore walCopy: %v", err)
	}

	dRestart, err := Start(Config{
		DataDir:           dir,
		P2PListen:         "127.0.0.1:0",
		RPCListen:         "127.0.0.1:0",
		FounderAddr:       founder.Address().Encode(),
		Policy:            monetary.DevnetStreamingPolicy(),
		OracleEpochBlocks: 4,
	})
	if err != nil {
		t.Fatalf("restart daemon: %v", err)
	}
	defer dRestart.Stop()

	if dRestart.Pool().Height() != 3 {
		t.Fatalf("expected restarted height 3, got %d", dRestart.Pool().Height())
	}
	if got := dRestart.oracle.TWAPPriceMicroUSD(); got != freshPrice {
		t.Fatalf("CRASH RECOVERY FAILURE: stale WALRecordMeta{Height:1} overwrote checkpoint oracle price %d -> %d", freshPrice, got)
	}
}

func TestBFTFutureRoundFloodRejected(t *testing.T) {
	dir1 := t.TempDir()
	founderID, _ := pqcrypto.GenerateIdentity()
	founder := zkpool.NewZKWallet(founderID)
	dInit, err := Start(Config{
		DataDir:   dir1,
		P2PListen: "127.0.0.1:0",
		RPCListen: "127.0.0.1:0",
	})
	if err != nil {
		t.Fatalf("init validator 1: %v", err)
	}
	v1ID := dInit.ValidatorID()
	dInit.Stop()

	val2, _ := pqcrypto.GenerateIdentity()
	val3, _ := pqcrypto.GenerateIdentity()
	rosterHex := []string{
		v1ID.Hex(),
		consensus.ValidatorID(val2).Hex(),
		consensus.ValidatorID(val3).Hex(),
	}
	d, err := Start(Config{
		DataDir:        dir1,
		P2PListen:      "127.0.0.1:0",
		RPCListen:      "127.0.0.1:0",
		FounderAddr:    founder.Address().Encode(),
		Policy:         monetary.DevnetStreamingPolicy(),
		Validators:     rosterHex,
		BlockInterval:  time.Hour,
		FastBlockDelay: time.Hour,
	})
	if err != nil {
		t.Fatalf("start bft daemon: %v", err)
	}
	defer d.Stop()

	hugeRound := uint64(1_000_000)
	if d.isRoundWithinLookahead(hugeRound) {
		t.Fatalf("expected huge future round %d to exceed MaxBFTRoundLookahead=%d", hugeRound, MaxBFTRoundLookahead)
	}
	if !d.isRoundWithinLookahead(MaxBFTRoundLookahead) {
		t.Fatalf("expected boundary round %d to be within lookahead", MaxBFTRoundLookahead)
	}

	// 1. Structural empty future-round QC flood returns valid=false, relay=false before crypto verification;
	// a structurally weighted future-round QC beyond lookahead is dropped (relay=false) without banning peers.
	fakeDigest := pqcrypto.HashDomain("pqpay.test.future.qc", []byte("flood"))
	qcEmpty := &zkpool.ZKQuorumCert{
		Height:      1,
		Round:       hugeRound,
		Phase:       zkpool.VotePhasePrevote,
		BlockDigest: fakeDigest,
		Votes:       nil,
	}
	if valid, relay := d.handleRemoteQuorumCert(qcEmpty); valid || relay {
		t.Fatalf("expected empty future-round QC flood (round=%d) to return valid=false, relay=false; got valid=%v relay=%v",
			hugeRound, valid, relay)
	}
	v2, _ := zkpool.SignZKPhaseVote(val2, 1, hugeRound, zkpool.VotePhasePrevote, fakeDigest)
	v3, _ := zkpool.SignZKPhaseVote(val3, 1, hugeRound, zkpool.VotePhasePrevote, fakeDigest)
	qcWeighted := &zkpool.ZKQuorumCert{
		Height:      1,
		Round:       hugeRound,
		Phase:       zkpool.VotePhasePrevote,
		BlockDigest: fakeDigest,
		Votes:       []*zkpool.ZKVote{v2, v3},
	}
	if valid, relay := d.handleRemoteQuorumCert(qcWeighted); !valid || relay {
		t.Fatalf("expected out-of-lookahead weighted QC to be dropped without peer ban (valid=true, relay=false), got valid=%v relay=%v",
			valid, relay)
	}
	d.bft.mu.Lock()
	qcCount := len(d.bft.polkaQCByDigest)
	d.bft.mu.Unlock()
	if qcCount != 0 {
		t.Fatalf("expected out-of-lookahead QC not to be stored, got %d", qcCount)
	}

	// 2. Future-round Vote flood must be dropped before recording anything in prevotesByDigest.
	vote, err := zkpool.SignZKPhaseVote(val2, 1, hugeRound, zkpool.VotePhasePrevote, fakeDigest)
	if err != nil {
		t.Fatalf("SignZKPhaseVote: %v", err)
	}
	d.handleRemoteVote(vote)
	d.bft.mu.Lock()
	voteCount := len(d.bft.prevotesByDigest[digestRoundKey{digest: fakeDigest, round: hugeRound}])
	d.bft.mu.Unlock()
	if voteCount != 0 {
		t.Fatalf("expected future-round vote (round=%d) to be dropped, recorded %d", hugeRound, voteCount)
	}

	// 3. Future-round Proposal flood must be dropped before adding to candidates.
	leaderID := d.bft.leaderFor(1, hugeRound)
	prop := &zkpool.ZKBlock{
		Height:         1,
		Round:          hugeRound,
		ProposerPKHash: leaderID,
	}
	d.handleRemoteProposal(prop)
	d.bft.mu.Lock()
	candCount := len(d.bft.candidates)
	d.bft.mu.Unlock()
	if candCount != 0 {
		t.Fatalf("expected future-round proposal (round=%d) to be dropped, recorded %d", hugeRound, candCount)
	}
}

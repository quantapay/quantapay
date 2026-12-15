package node

import (
	"bytes"
	"encoding/json"
	"net/http"
	"sync"
	"testing"
	"time"

	"pqpay/pkg/consensus"
	"pqpay/pkg/directory"
	"pqpay/pkg/governance"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/staking"
	"pqpay/pkg/stark"
	"pqpay/pkg/storage"
	"pqpay/pkg/zkpool"
)

func TestMultiNodeDaemonSyncZKTxRPCAndReboot(t *testing.T) {
	dir1 := t.TempDir()
	dir2 := t.TempDir()
	founder, _ := zkpool.GenerateZKWallet()
	bob, _ := zkpool.GenerateZKWallet()

	// Node 1: Validator node with persistent storage + RPC + Web UI.
	n1, err := Start(Config{
		DataDir:       dir1,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validator:     false, // Driven deterministically in test via ProduceBlockNow
		FounderAddr:   founder.Address().Encode(),
		APIToken:      "test-secret-token",
		Policy:        monetary.DevnetStreamingPolicy(),
		TimelockBlks:  2,
	})
	if err != nil {
		t.Fatalf("Start node 1: %v", err)
	}
	defer n1.Stop()

	// Produce Block #1 on Node 1 before Node 2 even joins (tests catch-up sync!).
	if _, err := n1.ProduceBlockNow(); err != nil {
		t.Fatalf("ProduceBlockNow 1: %v", err)
	}

	// Node 2: Follower node connecting to Node 1 over PQ TLS 1.3.
	n2, err := Start(Config{
		DataDir:     dir2,
		P2PListen:   "127.0.0.1:0",
		RPCListen:   "127.0.0.1:0",
		Peers:       []string{n1.P2PAddr()},
		FounderAddr: founder.Address().Encode(),
		Policy:      monetary.DevnetStreamingPolicy(),
	})
	if err != nil {
		t.Fatalf("Start node 2: %v", err)
	}
	defer n2.Stop()

	// Wait for Node 2 to catch up to Height 1 via PQ TLS 1.3 sync!
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && n2.Pool().Height() < 1 {
		time.Sleep(15 * time.Millisecond)
	}
	if n2.Pool().Height() != 1 || n2.Pool().Root() != n1.Pool().Root() {
		t.Fatalf("Node 2 did not sync Block #1: h2=%d r1=%s r2=%s",
			n2.Pool().Height(), n1.Pool().Root().Short(), n2.Pool().Root().Short())
	}

	// Send real Phase 2 Goldilocks zk-STARK private payment from Node 1 -> Bob!
	tx, proveDur, err := n1.SendPrivatePayment(bob.Address().Encode(), 5*monetary.AtomicUnitsPerCoin, []byte("oci-sync"))
	if err != nil {
		t.Fatalf("SendPrivatePayment: %v", err)
	}
	t.Logf("Daemon ZK payment proved in %v (%d bytes)", proveDur, len(tx.ProofBytes))

	// Produce Block #2 on Node 1 -> gossiped live to Node 2 over PQ TLS 1.3!
	if _, err := n1.ProduceBlockNow(); err != nil {
		t.Fatalf("ProduceBlockNow 2: %v", err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && n2.Pool().Height() < 2 {
		time.Sleep(15 * time.Millisecond)
	}
	if n2.Pool().Height() != 2 || n2.Pool().Root() != n1.Pool().Root() {
		t.Fatalf("Node 2 did not replicate Block #2 with ZK tx: h2=%d", n2.Pool().Height())
	}

	// Verify Bob discovers his 5 PQP scanning purely from Node 2!
	_, _ = bob.Scan(n2.Pool())
	if bob.Balance() != 5*monetary.AtomicUnitsPerCoin {
		t.Fatalf("bob balance on Node 2 mismatch: got %d", bob.Balance())
	}

	// Verify HTTP JSON-RPC /api/status works & /api/tx/send enforces Bearer token!
	resp, err := http.Get("http://" + n1.RPCAddr() + "/api/status")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET /api/status failed: err=%v resp=%v", err, resp)
	}
	var st map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&st)
	_ = resp.Body.Close()
	if int(st["height"].(float64)) != 2 {
		t.Fatalf("unexpected RPC height: %v", st["height"])
	}

	// Unauthenticated GET /api/wallet must return 401 when APIToken is set!
	unauthWal, err := http.Get("http://" + n1.RPCAddr() + "/api/wallet")
	if err != nil || unauthWal.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated GET /api/wallet, got err=%v status=%v", err, unauthWal)
	}
	_ = unauthWal.Body.Close()

	// Authenticated GET /api/wallet must return 200 with decrypted balance & stealth address!
	req, _ := http.NewRequest(http.MethodGet, "http://"+n1.RPCAddr()+"/api/wallet", nil)
	req.Header.Set("Authorization", "Bearer test-secret-token")
	authWal, err := http.DefaultClient.Do(req)
	if err != nil || authWal.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for authenticated GET /api/wallet, got err=%v status=%v", err, authWal)
	}
	_ = authWal.Body.Close()

	// Unauthenticated POST to /api/wallet/new must return 401 when APIToken is set!
	unauth, err := http.Post("http://"+n1.RPCAddr()+"/api/wallet/new", "application/json", nil)
	if err != nil || unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated POST, got err=%v status=%v", err, unauth)
	}
	_ = unauth.Body.Close()

	// Reboot Node 1 from disk and confirm exact Height=2 & Root survived restart!
	origRoot := n1.Pool().Root()
	n1.Stop()

	n1Rebooted, err := Start(Config{
		DataDir:     dir1,
		P2PListen:   "127.0.0.1:0",
		FounderAddr: founder.Address().Encode(),
		Policy:      monetary.DevnetStreamingPolicy(),
	})
	if err != nil {
		t.Fatalf("Reboot node 1: %v", err)
	}
	defer n1Rebooted.Stop()
	if n1Rebooted.Pool().Height() != 2 || n1Rebooted.Pool().Root() != origRoot {
		t.Fatalf("state lost across reboot: height=%d root=%s want=%s",
			n1Rebooted.Pool().Height(), n1Rebooted.Pool().Root().Short(), origRoot.Short())
	}
}

func TestHistoricalSnapshotZKVoteAndForklessUpgradeAfterNewBlocks(t *testing.T) {
	dir := t.TempDir()
	d, err := Start(Config{
		DataDir:      dir,
		P2PListen:    "127.0.0.1:0",
		Validator:    false,
		Policy:       monetary.DevnetFullEconomicsPolicy(),
		TimelockBlks: 2,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer d.Stop()

	// Block #1 mints shielded coinbase notes into the node wallet.
	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("ProduceBlockNow 1: %v", err)
	}

	// Open Proposal #1 anchored at Block #1's snapshot root.
	v2 := d.Host().ActiveRuntime()
	v2.Version = 2
	v2.Name = "pqpay-v2-live-ui-upgrade"
	v2.MinTxFee = 2_500
	prop, err := d.SubmitUpgradeProposal("Lower Min Fee to 2500", governance.TierStandard, v2)
	if err != nil {
		t.Fatalf("SubmitUpgradeProposal: %v", err)
	}

	// Advance 2 more blocks BEFORE voting (reproduces the exact 5-second block-interval bug!).
	for i := 0; i < 2; i++ {
		if _, err := d.ProduceBlockNow(); err != nil {
			t.Fatalf("ProduceBlockNow advance %d: %v", i, err)
		}
	}
	if d.Pool().Root() == prop.SnapshotRoot {
		t.Fatalf("expected live root to advance past proposal snapshot root")
	}

	// Cast private ZK quadratic vote at height 3 against height 1's historical snapshot -> MUST PASS!
	ballot, _, err := d.CastPrivateVote(prop.ID, stark.VoteYes)
	if err != nil {
		t.Fatalf("CastPrivateVote after subsequent blocks failed: %v", err)
	}
	if ballot.Public.SnapshotRoot != prop.SnapshotRoot {
		t.Fatalf("ballot snapshot root mismatch")
	}

	// Advance to EndHeight (1 + 6 = 7), tally -> QUEUED_TIMELOCK (activation at 7 + 2 = 9).
	for d.Pool().Height() < prop.EndHeight {
		if _, err := d.ProduceBlockNow(); err != nil {
			t.Fatalf("ProduceBlockNow to end: %v", err)
		}
	}
	st, err := d.Governance().TallyProposal(prop.ID, d.Pool().Height())
	if err != nil || st != governance.StatusQueued {
		t.Fatalf("expected QUEUED_TIMELOCK, got %s err=%v", st, err)
	}

	// Advance through timelock -> automatic forkless hot-swap to v2!
	for d.Pool().Height() < prop.ActivationHeight {
		if _, err := d.ProduceBlockNow(); err != nil {
			t.Fatalf("ProduceBlockNow to activate: %v", err)
		}
	}
	if got := d.Host().ActiveRuntime(); got.Version != 2 || got.MinTxFee != 2_500 {
		t.Fatalf("expected forkless runtime v2 (MinFee=2500), got v%d (MinFee=%d)", got.Version, got.MinTxFee)
	}
}

func TestPaginatedCatchUpSyncAcrossManyBlocks(t *testing.T) {
	dir1 := t.TempDir()
	dir2 := t.TempDir()
	founder, _ := zkpool.GenerateZKWallet()

	n1, err := Start(Config{
		DataDir:     dir1,
		P2PListen:   "127.0.0.1:0",
		FounderAddr: founder.Address().Encode(),
		Policy:      monetary.DevnetFullEconomicsPolicy(),
	})
	if err != nil {
		t.Fatalf("Start node 1: %v", err)
	}
	defer n1.Stop()

	// Mine 65 blocks (> MaxSyncBatchBlocks=50) before Node 2 joins.
	const totalBlocks = 65
	for i := 0; i < totalBlocks; i++ {
		if _, err := n1.ProduceBlockNow(); err != nil {
			t.Fatalf("ProduceBlockNow %d: %v", i+1, err)
		}
	}

	n2, err := Start(Config{
		DataDir:     dir2,
		P2PListen:   "127.0.0.1:0",
		Peers:       []string{n1.P2PAddr()},
		FounderAddr: founder.Address().Encode(),
		Policy:      monetary.DevnetFullEconomicsPolicy(),
	})
	if err != nil {
		t.Fatalf("Start node 2: %v", err)
	}
	defer n2.Stop()

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && n2.Pool().Height() < totalBlocks {
		time.Sleep(25 * time.Millisecond)
	}
	if n2.Pool().Height() != totalBlocks || n2.Pool().Root() != n1.Pool().Root() {
		t.Fatalf("Node 2 failed paginated catch-up: h2=%d want=%d r1=%s r2=%s",
			n2.Pool().Height(), totalBlocks, n1.Pool().Root().Short(), n2.Pool().Root().Short())
	}
}

func TestStateSnapshotFastSyncAfterPrunedHistory(t *testing.T) {
	dir1 := t.TempDir()
	dir2 := t.TempDir()
	founder, _ := zkpool.GenerateZKWallet()

	st1, err := storage.Open(dir1)
	if err != nil {
		t.Fatalf("storage.Open dir1: %v", err)
	}
	id1, _, err := st1.LoadOrCreateIdentity()
	if err != nil {
		t.Fatalf("LoadOrCreateIdentity dir1: %v", err)
	}
	trustedVal := []string{consensus.ValidatorID(id1).Hex()}
	_ = st1.Close()

	n1, err := Start(Config{
		DataDir:     dir1,
		P2PListen:   "127.0.0.1:0",
		Validators:  trustedVal,
		FounderAddr: founder.Address().Encode(),
		Policy:      monetary.DevnetFullEconomicsPolicy(),
	})
	if err != nil {
		t.Fatalf("Start node 1: %v", err)
	}

	// Mine 70 blocks (> 64 disk RecentBlocks retention) and reboot Node 1 so blocks 1..6 are pruned!
	const preRebootBlocks = 70
	for i := 0; i < preRebootBlocks; i++ {
		if _, err := n1.ProduceBlockNow(); err != nil {
			t.Fatalf("ProduceBlockNow %d: %v", i+1, err)
		}
	}
	n1.Stop()

	n1Rebooted, err := Start(Config{
		DataDir:     dir1,
		P2PListen:   "127.0.0.1:0",
		Validators:  trustedVal,
		FounderAddr: founder.Address().Encode(),
		Policy:      monetary.DevnetFullEconomicsPolicy(),
	})
	if err != nil {
		t.Fatalf("Reboot node 1: %v", err)
	}
	defer n1Rebooted.Stop()

	// Fresh Node 2 joins at height 0 -> must fast-sync QC-verified snapshot to height 70!
	n2, err := Start(Config{
		DataDir:     dir2,
		P2PListen:   "127.0.0.1:0",
		Peers:       []string{n1Rebooted.P2PAddr()},
		Validators:  trustedVal,
		FounderAddr: founder.Address().Encode(),
		Policy:      monetary.DevnetFullEconomicsPolicy(),
	})
	if err != nil {
		t.Fatalf("Start node 2: %v", err)
	}
	defer n2.Stop()

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) && n2.Pool().Height() < preRebootBlocks {
		time.Sleep(25 * time.Millisecond)
	}
	if n2.Pool().Height() != preRebootBlocks || n2.Pool().Root() != n1Rebooted.Pool().Root() {
		t.Fatalf("Node 2 failed snapshot fast-sync: h2=%d want=%d r1=%s r2=%s",
			n2.Pool().Height(), preRebootBlocks, n1Rebooted.Pool().Root().Short(), n2.Pool().Root().Short())
	}

	// Now verify live block #71 streams over PQ TLS 1.3 cleanly after snapshot fast-sync!
	if _, err := n1Rebooted.ProduceBlockNow(); err != nil {
		t.Fatalf("ProduceBlockNow 71: %v", err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && n2.Pool().Height() < preRebootBlocks+1 {
		time.Sleep(20 * time.Millisecond)
	}
	if n2.Pool().Height() != preRebootBlocks+1 || n2.Pool().Root() != n1Rebooted.Pool().Root() {
		t.Fatalf("Node 2 failed live follow-up block #71: h2=%d r1=%s r2=%s",
			n2.Pool().Height(), n1Rebooted.Pool().Root().Short(), n2.Pool().Root().Short())
	}
}

func TestStateSnapshotFastSyncPreservesAuxiliaryConsensusState(t *testing.T) {
	founder, _ := zkpool.GenerateZKWallet()
	founderAddr := founder.Address().Encode()

	genDirs := []string{t.TempDir(), t.TempDir(), t.TempDir()}
	roster := make([]string, 3)
	for i, dir := range genDirs {
		st, err := storage.Open(dir)
		if err != nil {
			t.Fatalf("storage.Open %d: %v", i, err)
		}
		id, _, err := st.LoadOrCreateIdentity()
		if err != nil {
			t.Fatalf("LoadOrCreateIdentity %d: %v", i, err)
		}
		roster[i] = consensus.ValidatorID(id).Hex()
		_ = st.Close()
	}

	stakePol := staking.Policy{
		MinStakeAtomic:    100 * monetary.AtomicUnitsPerCoin,
		EpochBlocks:       4,
		UnbondDelayBlocks: 8,
	}
	blkInt := 120 * time.Millisecond
	fastDelay := 60 * time.Millisecond

	vals := make([]*Daemon, 3)
	peerAddrs := make([]string, 0, 3)
	for i := 0; i < 3; i++ {
		d, err := Start(Config{
			DataDir:        genDirs[i],
			P2PListen:      "127.0.0.1:0",
			RPCListen:      "127.0.0.1:0",
			Peers:          peerAddrs,
			Validators:     roster,
			BlockInterval:  blkInt,
			FastBlockDelay: fastDelay,
			FounderAddr:    founderAddr,
			Policy:         monetary.DevnetFullEconomicsPolicy(),
			StakingPolicy:  stakePol,
		})
		if err != nil {
			t.Fatalf("start genesis validator %d: %v", i, err)
		}
		vals[i] = d
		peerAddrs = append(peerAddrs, d.P2PAddr())
	}
	defer func() {
		for _, v := range vals {
			if v != nil {
				v.Stop()
			}
		}
	}()

	// Start non-genesis validator ("Danbo") with only the genesis roster configured.
	danboDir := t.TempDir()
	danbo, err := Start(Config{
		DataDir:        danboDir,
		P2PListen:      "127.0.0.1:0",
		RPCListen:      "127.0.0.1:0",
		Peers:          []string{vals[0].P2PAddr()},
		Validators:     roster,
		BlockInterval:  blkInt,
		FastBlockDelay: fastDelay,
		FounderAddr:    founderAddr,
		Policy:         monetary.DevnetFullEconomicsPolicy(),
		StakingPolicy:  stakePol,
	})
	if err != nil {
		t.Fatalf("start danbo: %v", err)
	}
	defer danbo.Stop()

	waitUntil(t, 25*time.Second, func() bool {
		return danbo.Pool().Height() >= 2 && danbo.net.PeerCount() >= 1
	}, "danbo initial sync")

	// Register Danbo on-chain + register a @cafe directory handle on vals[0].
	regReq, err := staking.SignRegister(danbo.identity, "Danbo", danbo.P2PAddr(), danbo.Wallet().Address().Encode(), 500*monetary.AtomicUnitsPerCoin)
	if err != nil {
		t.Fatalf("SignRegister danbo: %v", err)
	}
	rb, _ := json.Marshal(regReq)
	resp, err := http.Post("http://"+danbo.RPCAddr()+"/api/validators/register", "application/json", bytes.NewReader(rb))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("register danbo: err=%v status=%v", err, resp)
	}
	_ = resp.Body.Close()

	merchantID, _ := pqcrypto.GenerateIdentity()
	merchantAddr := zkpool.NewZKWallet(merchantID).Address().Encode()
	dirReq, err := directory.SignRegisterRequest(merchantID, merchantAddr, "@cafe", "QuantaPay Cafe")
	if err != nil {
		t.Fatalf("SignRegisterRequest @cafe: %v", err)
	}
	db, _ := json.Marshal(dirReq)
	dResp, err := http.Post("http://"+vals[0].RPCAddr()+"/api/directory/register", "application/json", bytes.NewReader(db))
	if err != nil || dResp.StatusCode != http.StatusOK {
		t.Fatalf("register @cafe: err=%v status=%v", err, dResp)
	}
	_ = dResp.Body.Close()

	// Wait until height >= 70 (past 64 RecentBlocks pruning threshold), Danbo is ACTIVE + signing QC, and @cafe is indexed.
	waitUntil(t, 60*time.Second, func() bool {
		if vals[0].Pool().Height() < 70 {
			return false
		}
		if _, ok := vals[0].directory.Resolve("@cafe"); !ok {
			return false
		}
		w := vals[0].staking.ActiveWeights()
		if w[danbo.ValidatorID()] == 0 {
			return false
		}
		// Ensure ensureBFTLoopRunning started Danbo's BFT loop and Danbo appeared in a recent block QC!
		blocks := vals[0].Pool().BlocksSince(60)
		for _, b := range blocks {
			for _, v := range b.QuorumCert {
				if v != nil && v.VoterID == danbo.ValidatorID() {
					return true
				}
			}
		}
		return false
	}, "height >= 70 with ACTIVE Danbo signing QC and @cafe directory entry")

	// Gracefully stop all 4 nodes concurrently at height >= 70 so none advance extra blocks
	// while another is flushing, pruning RecentBlocks (> 64) cleanly across reboot.
	danboID := danbo.ValidatorID()
	var stopWG sync.WaitGroup
	for _, n := range []*Daemon{vals[0], vals[1], vals[2], danbo} {
		n := n
		stopWG.Add(1)
		go func() {
			defer stopWG.Done()
			n.Stop()
		}()
	}
	stopWG.Wait()
	for i := 0; i < 3; i++ {
		vals[i] = nil
	}

	peerAddrs = peerAddrs[:0]
	for i := 0; i < 3; i++ {
		d, err := Start(Config{
			DataDir:        genDirs[i],
			P2PListen:      "127.0.0.1:0",
			RPCListen:      "127.0.0.1:0",
			Peers:          peerAddrs,
			Validators:     roster,
			BlockInterval:  blkInt,
			FastBlockDelay: fastDelay,
			FounderAddr:    founderAddr,
			Policy:         monetary.DevnetFullEconomicsPolicy(),
			StakingPolicy:  stakePol,
		})
		if err != nil {
			t.Fatalf("reboot genesis validator %d: %v", i, err)
		}
		vals[i] = d
		peerAddrs = append(peerAddrs, d.P2PAddr())
	}

	danboRebooted, err := Start(Config{
		DataDir:        danboDir,
		P2PListen:      "127.0.0.1:0",
		RPCListen:      "127.0.0.1:0",
		Peers:          peerAddrs,
		Validators:     roster,
		BlockInterval:  blkInt,
		FastBlockDelay: fastDelay,
		FounderAddr:    founderAddr,
		Policy:         monetary.DevnetFullEconomicsPolicy(),
		StakingPolicy:  stakePol,
	})
	if err != nil {
		t.Fatalf("reboot danbo: %v", err)
	}
	defer danboRebooted.Stop()

	preRebootHeight := vals[0].Pool().Height()
	waitUntil(t, 45*time.Second, func() bool {
		return vals[0].net.PeerCount() >= 2 && vals[0].Pool().Height() >= preRebootHeight+1
	}, "rebooted 4-validator cluster advances cleanly")

	// Fresh late-joining node configured ONLY with the genesis roster peers into vals[0].
	joiner, err := Start(Config{
		DataDir:        t.TempDir(),
		P2PListen:      "127.0.0.1:0",
		Peers:          []string{vals[0].P2PAddr()},
		Validators:     roster,
		BlockInterval:  blkInt,
		FastBlockDelay: fastDelay,
		FounderAddr:    founderAddr,
		Policy:         monetary.DevnetFullEconomicsPolicy(),
		StakingPolicy:  stakePol,
	})
	if err != nil {
		t.Fatalf("start joiner: %v", err)
	}
	defer joiner.Stop()

	// Joiner MUST fast-sync full state (Pool + Staking + Directory + BFT weighted roster) and follow live Danbo-signed blocks!
	waitUntil(t, 45*time.Second, func() bool {
		if joiner.Pool().Height() < 72 {
			return false
		}
		if joiner.staking.ActiveWeights()[danboID] == 0 {
			return false
		}
		bftW, _, _ := joiner.bft.snapshotWeights()
		if bftW[danboID] == 0 {
			return false
		}
		rec, ok := joiner.directory.Resolve("@cafe")
		return ok && rec != nil && rec.Address == merchantAddr
	}, "joiner fast-synced AuxState (Danbo active + BFT roster + @cafe)")

	hAfterSync := joiner.Pool().Height()
	waitUntil(t, 45*time.Second, func() bool {
		return joiner.Pool().Height() >= hAfterSync+4
	}, "joiner follows live blocks signed by non-genesis validator after snapshot fast-sync")
}

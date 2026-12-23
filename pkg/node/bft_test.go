package node

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"pqpay/pkg/consensus"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
	"pqpay/pkg/storage"
	"pqpay/pkg/zkpool"
)

func TestThreeValidatorBFTRotationFailoverAndColdWallet(t *testing.T) {
	dirs := []string{t.TempDir(), t.TempDir(), t.TempDir()}
	valIDs := make([]string, 3)
	for i, dir := range dirs {
		st, err := storage.Open(dir)
		if err != nil {
			t.Fatalf("storage.Open %d: %v", i, err)
		}
		id, _, err := st.LoadOrCreateIdentity()
		if err != nil {
			t.Fatalf("LoadOrCreateIdentity %d: %v", i, err)
		}
		valIDs[i] = consensus.ValidatorID(id).Hex()
	}

	founder, _ := zkpool.GenerateZKWallet()
	founderAddr := founder.Address().Encode()
	pol := monetary.DevnetFullEconomicsPolicy()
	blkInt := 450 * time.Millisecond

	n1, err := Start(Config{
		DataDir:       dirs[0],
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validators:    valIDs,
		BlockInterval: blkInt,
		FounderAddr:   founderAddr,
		APIToken:      "node1-secret",
		Policy:        pol,
	})
	if err != nil {
		t.Fatalf("Start n1: %v", err)
	}
	defer n1.Stop()

	n2, err := Start(Config{
		DataDir:       dirs[1],
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Peers:         []string{n1.P2PAddr()},
		Validators:    valIDs,
		BlockInterval: blkInt,
		FounderAddr:   founderAddr,
		Policy:        pol,
	})
	if err != nil {
		t.Fatalf("Start n2: %v", err)
	}
	defer n2.Stop()

	n3, err := Start(Config{
		DataDir:       dirs[2],
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Peers:         []string{n1.P2PAddr(), n2.P2PAddr()},
		Validators:    valIDs,
		BlockInterval: blkInt,
		FounderAddr:   founderAddr,
		Policy:        pol,
	})
	if err != nil {
		t.Fatalf("Start n3: %v", err)
	}
	defer n3.Stop()

	// 1. Wait for at least 4 BFT blocks across all 3 rotating validators.
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if n1.Pool().Height() >= 4 && n2.Pool().Height() >= 4 && n3.Pool().Height() >= 4 {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if n1.Pool().Height() < 4 || n2.Pool().Height() < 4 || n3.Pool().Height() < 4 {
		t.Fatalf("3-validator BFT did not reach height 4: h1=%d h2=%d h3=%d",
			n1.Pool().Height(), n2.Pool().Height(), n3.Pool().Height())
	}

	// Verify all 3 distinct validators rotated block leadership and attached valid >=2/3 ML-DSA-65 QCs.
	rosterSet := map[pqcrypto.Hash]struct{}{
		n1.ValidatorID(): {},
		n2.ValidatorID(): {},
		n3.ValidatorID(): {},
	}
	proposers := make(map[pqcrypto.Hash]int)
	for _, blk := range n2.Pool().BlocksSince(0) {
		if err := zkpool.VerifyQuorumCert(blk, rosterSet, 2); err != nil {
			t.Fatalf("Block #%d failed ML-DSA-65 QuorumCert verification: %v", blk.Height, err)
		}
		proposers[blk.ProposerPKHash]++
	}
	if len(proposers) < 3 {
		t.Fatalf("expected all 3 validators to propose blocks via rotation, got %d unique proposers", len(proposers))
	}
	t.Logf("3-validator rotation verified: unique proposers=%d | heights=(%d,%d,%d)",
		len(proposers), n1.Pool().Height(), n2.Pool().Height(), n3.Pool().Height())

	// 2. End-to-End Cold Wallet test via public RPC (/api/outputs, /api/nullifiers/check, /api/tx/submit).
	coldID, _ := pqcrypto.GenerateIdentity()
	cold := zkpool.NewZKWallet(coldID)
	bob, _ := zkpool.GenerateZKWallet()

	// Fund cold wallet from n1 and wait for confirmation.
	if _, _, err := n1.SendPrivatePayment(cold.Address().Encode(), 5*monetary.AtomicUnitsPerCoin, []byte("fund-cold")); err != nil {
		t.Fatalf("fund cold wallet: %v", err)
	}
	fundWait := time.Now().Add(10 * time.Second)
	for time.Now().Before(fundWait) {
		_, _ = cold.Scan(n2.Pool())
		if cold.Balance() >= 5*monetary.AtomicUnitsPerCoin {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if cold.Balance() < 5*monetary.AtomicUnitsPerCoin {
		t.Fatalf("cold wallet did not receive funded 5 QTP: bal=%d", cold.Balance())
	}

	// Fetch public encrypted outputs over HTTP from n2 (zero auth required), rebuild local pool,
	// prove Goldilocks zk-STARK offline, and broadcast permissionlessly to n3 /api/tx/submit!
	resp, err := http.Get("http://" + n2.RPCAddr() + "/api/outputs?since=0&limit=1000")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/outputs failed: err=%v resp=%v", err, resp)
	}
	var outPage struct {
		Height    uint64                  `json:"height"`
		StateRoot stark.Digest            `json:"state_root"`
		MinTxFee  uint64                  `json:"min_tx_fee"`
		Outputs   []zkpool.ZKOutputRecord `json:"outputs"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&outPage); err != nil {
		t.Fatalf("decode /api/outputs: %v", err)
	}
	_ = resp.Body.Close()

	// Rebuild local pool & verify nullifiers via POST /api/nullifiers/check.
	localCold := zkpool.NewZKWallet(coldID)
	var nfs []stark.Digest
	for _, rec := range outPage.Outputs {
		if note, ok, _ := localCold.OpenZKNote(rec); ok {
			nfs = append(nfs, note.Nullifier)
		}
	}
	chkBody, _ := json.Marshal(map[string]any{"nullifiers": nfs})
	chkResp, err := http.Post("http://"+n2.RPCAddr()+"/api/nullifiers/check", "application/json", bytes.NewReader(chkBody))
	if err != nil || chkResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/nullifiers/check failed: err=%v resp=%v", err, chkResp)
	}
	_ = chkResp.Body.Close()

	localPool, err := zkpool.RestoreFromSnapshot(pol, nil, &zkpool.PoolSnapshot{
		Height:    outPage.Height,
		StateRoot: outPage.StateRoot,
		Outputs:   outPage.Outputs,
	})
	if err != nil {
		t.Fatalf("local cold-wallet Poseidon root verification failed: %v", err)
	}
	_, _ = localCold.Scan(localPool)
	rawTx, err := localCold.CreateZKPayment(localPool, bob.Address(), 2*monetary.AtomicUnitsPerCoin, outPage.MinTxFee, []byte("cold-wallet-tx"))
	if err != nil {
		t.Fatalf("cold wallet CreateZKTransaction: %v", err)
	}
	txJSON, _ := json.Marshal(rawTx)
	subResp, err := http.Post("http://"+n3.RPCAddr()+"/api/tx/submit", "application/json", bytes.NewReader(txJSON))
	if err != nil || subResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/tx/submit (permissionless cold wallet) failed: err=%v resp=%v", err, subResp)
	}
	_ = subResp.Body.Close()

	// Wait for Bob to receive exact 2 QTP on n2!
	bobWait := time.Now().Add(10 * time.Second)
	for time.Now().Before(bobWait) {
		_, _ = bob.Scan(n2.Pool())
		if bob.Balance() == 2*monetary.AtomicUnitsPerCoin {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if bob.Balance() != 2*monetary.AtomicUnitsPerCoin {
		t.Fatalf("Bob did not receive 2 QTP from cold-wallet tx: bal=%d", bob.Balance())
	}
	t.Logf("Permissionless cold-wallet zk-STARK transfer confirmed on multi-validator BFT mesh!")

	// 3. Real 1-Node Outage / View-Change Failover: KILL n1 and verify n2 + n3 keep finalizing!
	preFailHeight := n2.Pool().Height()
	n1.Stop()

	failWait := time.Now().Add(20 * time.Second)
	for time.Now().Before(failWait) {
		if n2.Pool().Height() >= preFailHeight+3 && n3.Pool().Height() >= preFailHeight+3 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if n2.Pool().Height() < preFailHeight+3 || n3.Pool().Height() < preFailHeight+3 {
		t.Fatalf("2-of-3 BFT failover stalled after n1 stopped: pre=%d h2=%d h3=%d",
			preFailHeight, n2.Pool().Height(), n3.Pool().Height())
	}
	t.Logf("2-of-3 view-change failover verified! After killing n1 at #%d, live nodes advanced to h2=#%d h3=#%d",
		preFailHeight, n2.Pool().Height(), n3.Pool().Height())
}

// TestBFTDualPolkaHigherRoundUnlockPreventsDeadlock directly tests the Tendermint higher-round
// Polka unlock rule: if n2 locked+committed round=0 right before n1 died while n3 formed a
// >=2/3 Polka at round=2, n2 MUST safely unlock to round=2 upon seeing Polka(r=2) so n2+n3 finalize.
func TestBFTDualPolkaHigherRoundUnlockPreventsDeadlock(t *testing.T) {
	id1, _ := pqcrypto.GenerateIdentity()
	id2, _ := pqcrypto.GenerateIdentity()
	id3, _ := pqcrypto.GenerateIdentity()
	valIDs := []string{
		consensus.ValidatorID(id1).Hex(),
		consensus.ValidatorID(id2).Hex(),
		consensus.ValidatorID(id3).Hex(),
	}
	d2, err := Start(Config{
		DataDir:       t.TempDir(),
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validators:    valIDs,
		BlockInterval: 10 * time.Second,
		Policy:        monetary.DevnetPolicy(),
	})
	if err != nil {
		t.Fatalf("start d2: %v", err)
	}
	defer d2.Stop()

	// Replace d2's identity with id2 in roster so d2 signs votes as validator 2.
	d2.identity = id2
	d2.bft.mu.Lock()
	d2.bft.selfID = consensus.ValidatorID(id2)
	d2.bft.selfInRoster = true
	d2.bft.mu.Unlock()

	w1 := zkpool.NewZKWallet(id1)
	w3 := zkpool.NewZKWallet(id3)
	cand0, err := d2.pool.BuildCandidateBlock(id1, w1.Address(), nil, 0)
	if err != nil {
		t.Fatalf("build cand0: %v", err)
	}
	cand2, err := d2.pool.BuildCandidateBlock(id3, w3.Address(), nil, 2)
	if err != nil {
		t.Fatalf("build cand2: %v", err)
	}
	hd0 := cand0.HeaderDigest()
	hd2 := cand2.HeaderDigest()

	// 1. d2 observes Polka(cand0, r=0) from {id1, id2} -> locks & commits r=0.
	pv1r0, _ := zkpool.SignZKPhaseVote(id1, cand0.Height, 0, zkpool.VotePhasePrevote, hd0)
	pv2r0, _ := zkpool.SignZKPhaseVote(id2, cand0.Height, 0, zkpool.VotePhasePrevote, hd0)
	d2.bft.mu.Lock()
	d2.bft.candidates[hd0] = cand0
	d2.recordVoteLocked(pv1r0)
	d2.recordVoteLocked(pv2r0)
	_, c0, fin0, _ := d2.advanceConsensusLocked(hd0, 0)
	d2.bft.mu.Unlock()
	if c0 == nil || fin0 != nil {
		t.Fatalf("expected d2 to commit r=0 without finalizing yet: c0=%v fin0=%v", c0 != nil, fin0 != nil)
	}

	// 2. Now id1 dies; d2 receives Polka(cand2, r=2) from {id1, id3} + Commit(id3, r=2).
	// d2 MUST unlock from r=0 -> r=2, sign Commit(id2, r=2), and immediately finalize cand2!
	pv1r2, _ := zkpool.SignZKPhaseVote(id1, cand2.Height, 2, zkpool.VotePhasePrevote, hd2)
	pv3r2, _ := zkpool.SignZKPhaseVote(id3, cand2.Height, 2, zkpool.VotePhasePrevote, hd2)
	cm3r2, _ := zkpool.SignZKPhaseVote(id3, cand2.Height, 2, zkpool.VotePhaseCommit, hd2)
	d2.bft.mu.Lock()
	d2.bft.candidates[hd2] = cand2
	d2.recordVoteLocked(pv1r2)
	d2.recordVoteLocked(pv3r2)
	d2.recordVoteLocked(cm3r2)
	_, c2, fin2, _ := d2.advanceConsensusLocked(hd2, 2)
	weights := make(map[pqcrypto.Hash]uint64, len(d2.bft.weights))
	for k, v := range d2.bft.weights {
		weights[k] = v
	}
	d2.bft.mu.Unlock()

	if c2 == nil || fin2 == nil {
		t.Fatalf("DEADLOCK: d2 failed to unlock from r=0 to higher-round Polka(r=2)! c2=%v fin2=%v", c2 != nil, fin2 != nil)
	}
	if err := zkpool.VerifyWeightedQuorumCert(fin2, weights); err != nil {
		t.Fatalf("finalized unlocked block failed VerifyWeightedQuorumCert: %v", err)
	}
}

// TestEventDrivenFastPathBFTAndCompactBlocks verifies Phase 9.2 end-to-end across a live 3-validator
// PQ TLS 1.3 BFT cluster: when a 128-bit zk-STARK payment enters the mempool, Round-0 triggers at
// FastBlockDelay (well below idle BlockInterval) and propagates via binary Compact Blocks!
func TestEventDrivenFastPathBFTAndCompactBlocks(t *testing.T) {
	dirs := []string{t.TempDir(), t.TempDir(), t.TempDir()}
	valIDs := make([]string, 3)
	for i, dir := range dirs {
		st, err := storage.Open(dir)
		if err != nil {
			t.Fatalf("storage.Open %d: %v", i, err)
		}
		id, _, err := st.LoadOrCreateIdentity()
		if err != nil {
			t.Fatalf("LoadOrCreateIdentity %d: %v", i, err)
		}
		valIDs[i] = consensus.ValidatorID(id).Hex()
	}

	founder, _ := zkpool.GenerateZKWallet()
	bob, _ := zkpool.GenerateZKWallet()
	founderAddr := founder.Address().Encode()
	pol := monetary.DevnetFullEconomicsPolicy()

	// Idle interval is 3.5s, but event-driven FastBlockDelay is 250ms when mempool is non-empty!
	const idleInterval = 3500 * time.Millisecond
	const fastDelay = 250 * time.Millisecond

	n1, err := Start(Config{
		DataDir:        dirs[0],
		P2PListen:      "127.0.0.1:0",
		RPCListen:      "127.0.0.1:0",
		Validators:     valIDs,
		BlockInterval:  idleInterval,
		FastBlockDelay: fastDelay,
		FounderAddr:    founderAddr,
		Policy:         pol,
	})
	if err != nil {
		t.Fatalf("Start n1: %v", err)
	}
	defer n1.Stop()

	n2, err := Start(Config{
		DataDir:        dirs[1],
		P2PListen:      "127.0.0.1:0",
		RPCListen:      "127.0.0.1:0",
		Peers:          []string{n1.P2PAddr()},
		Validators:     valIDs,
		BlockInterval:  idleInterval,
		FastBlockDelay: fastDelay,
		FounderAddr:    founderAddr,
		Policy:         pol,
	})
	if err != nil {
		t.Fatalf("Start n2: %v", err)
	}
	defer n2.Stop()

	n3, err := Start(Config{
		DataDir:        dirs[2],
		P2PListen:      "127.0.0.1:0",
		RPCListen:      "127.0.0.1:0",
		Peers:          []string{n1.P2PAddr(), n2.P2PAddr()},
		Validators:     valIDs,
		BlockInterval:  idleInterval,
		FastBlockDelay: fastDelay,
		FounderAddr:    founderAddr,
		Policy:         pol,
	})
	if err != nil {
		t.Fatalf("Start n3: %v", err)
	}
	defer n3.Stop()

	// Wait for Block #1 (idle block) to mint Founder's first spendable note.
	waitH1 := time.Now().Add(12 * time.Second)
	for time.Now().Before(waitH1) {
		if n1.Pool().Height() >= 1 && n2.Pool().Height() >= 1 && n3.Pool().Height() >= 1 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	if n1.Pool().Height() < 1 || n2.Pool().Height() < 1 || n3.Pool().Height() < 1 {
		t.Fatalf("did not finalize initial Block #1: h1=%d h2=%d h3=%d",
			n1.Pool().Height(), n2.Pool().Height(), n3.Pool().Height())
	}

	if _, err := founder.Scan(n1.Pool()); err != nil {
		t.Fatalf("founder scan: %v", err)
	}
	tx, err := founder.CreateZKPayment(n1.Pool(), bob.Address(), 2*monetary.AtomicUnitsPerCoin, 10_000, []byte("fast-pos"))
	if err != nil {
		t.Fatalf("CreateZKPayment: %v", err)
	}

	baseH := n1.Pool().Height()
	submitAt := time.Now()
	// Submit to n1 -> diffuses via binary Dandelion++ -> triggers event-driven Fast-Path BFT + Compact Blocks!
	if err := n1.SubmitRawZKTransaction(tx); err != nil {
		t.Fatalf("SubmitRawZKTransaction: %v", err)
	}

	confirmDeadline := time.Now().Add(10 * time.Second)
	var confirmedAt time.Time
	for time.Now().Before(confirmDeadline) {
		if n1.Pool().Height() > baseH && n2.Pool().Height() > baseH && n3.Pool().Height() > baseH {
			if _, err := bob.Scan(n3.Pool()); err == nil && bob.Balance() == 2*monetary.AtomicUnitsPerCoin {
				confirmedAt = time.Now()
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if confirmedAt.IsZero() {
		t.Fatalf("payment did not finalize across all 3 validators (baseH=%d h1=%d h2=%d h3=%d bobBal=%d)",
			baseH, n1.Pool().Height(), n2.Pool().Height(), n3.Pool().Height(), bob.Balance())
	}
	latency := confirmedAt.Sub(submitAt)
	if latency >= idleInterval {
		t.Fatalf("expected event-driven fast-path finality (< %v), took %v", idleInterval, latency)
	}

	s1, s2, s3 := n1.net.WireStats(), n2.net.WireStats(), n3.net.WireStats()
	totalCompactSent := s1.CompactBlocksSent + s2.CompactBlocksSent + s3.CompactBlocksSent
	totalBinaryRecv := s1.BinaryFramesRecv + s2.BinaryFramesRecv + s3.BinaryFramesRecv
	if totalBinaryRecv == 0 {
		t.Fatalf("expected binary P2P frames received > 0, got 0")
	}
	if totalCompactSent == 0 {
		t.Fatalf("expected Compact Blocks sent >= 1 for tx block, got 0")
	}
	t.Logf("Event-driven Fast-Path BFT confirmed 128-bit zk-STARK payment in %v (idle=%v) | compact_sent=%d | binary_recv=%d",
		latency.Round(time.Millisecond), idleInterval, totalCompactSent, totalBinaryRecv)
}

func TestBFTPersistentStatePreventsRestartDoubleSign(t *testing.T) {
	id1, _ := pqcrypto.GenerateIdentity()
	id2, _ := pqcrypto.GenerateIdentity()
	id3, _ := pqcrypto.GenerateIdentity()
	valIDs := []string{
		consensus.ValidatorID(id1).Hex(),
		consensus.ValidatorID(id2).Hex(),
		consensus.ValidatorID(id3).Hex(),
	}
	dir := t.TempDir()

	d, err := Start(Config{
		DataDir:       dir,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validators:    valIDs,
		BlockInterval: 10 * time.Second,
		Policy:        monetary.DevnetPolicy(),
	})
	if err != nil {
		t.Fatalf("start d: %v", err)
	}
	d.identity = id2
	d.bft.mu.Lock()
	d.bft.selfID = consensus.ValidatorID(id2)
	d.bft.selfInRoster = true
	d.bft.mu.Unlock()

	w1 := zkpool.NewZKWallet(id1)
	w3 := zkpool.NewZKWallet(id3)
	cand0, err := d.pool.BuildCandidateBlock(id1, w1.Address(), nil, 0)
	if err != nil {
		d.Stop()
		t.Fatalf("build cand0: %v", err)
	}
	hd0 := cand0.HeaderDigest()

	pv1r0, _ := zkpool.SignZKPhaseVote(id1, cand0.Height, 0, zkpool.VotePhasePrevote, hd0)
	pv2r0, _ := zkpool.SignZKPhaseVote(id2, cand0.Height, 0, zkpool.VotePhasePrevote, hd0)
	d.bft.mu.Lock()
	d.bft.candidates[hd0] = cand0
	d.recordVoteLocked(pv1r0)
	d.recordVoteLocked(pv2r0)
	_, c0, fin0, _ := d.advanceConsensusLocked(hd0, 0)
	d.bft.mu.Unlock()
	if c0 == nil || fin0 != nil {
		d.Stop()
		t.Fatalf("expected commit at r=0 without finalizing: c0=%v fin0=%v", c0 != nil, fin0 != nil)
	}
	// Stop BEFORE block #1 is finalized on disk -> simulates simultaneous node reboot across block boundary.
	d.Stop()

	dReboot, err := Start(Config{
		DataDir:       dir,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validators:    valIDs,
		BlockInterval: 10 * time.Second,
		Policy:        monetary.DevnetPolicy(),
	})
	if err != nil {
		t.Fatalf("restart dReboot: %v", err)
	}
	defer dReboot.Stop()
	dReboot.identity = id2
	dReboot.bft.mu.Lock()
	dReboot.bft.selfID = consensus.ValidatorID(id2)
	dReboot.bft.selfInRoster = true

	if dReboot.bft.lockedDigest[1] != hd0 || dReboot.bft.lockedBlock[1] == nil || dReboot.bft.committedRound[1] != 0 {
		dReboot.bft.mu.Unlock()
		t.Fatalf("failed to restore BFT lock/commit state across restart: lock=%s blk=%v commR=%d",
			dReboot.bft.lockedDigest[1].Short(), dReboot.bft.lockedBlock[1] != nil, dReboot.bft.committedRound[1])
	}

	candAlt, err := dReboot.pool.BuildCandidateBlock(id3, w3.Address(), nil, 0)
	if err != nil {
		dReboot.bft.mu.Unlock()
		t.Fatalf("build candAlt: %v", err)
	}
	hdAlt := candAlt.HeaderDigest()
	if hdAlt == hd0 {
		dReboot.bft.mu.Unlock()
		t.Fatalf("expected distinct conflicting digest")
	}
	if v, err := dReboot.bft.signVoteLocked(id2, 1, 0, zkpool.VotePhasePrevote, hdAlt); err != nil || v != nil {
		dReboot.bft.mu.Unlock()
		t.Fatalf("SECURITY FAILURE: double-prevoted at (h=1,r=0) after restart (v=%v err=%v)", v != nil, err)
	}
	if v, err := dReboot.bft.signVoteLocked(id2, 1, 0, zkpool.VotePhaseCommit, hdAlt); err != nil || v != nil {
		dReboot.bft.mu.Unlock()
		t.Fatalf("SECURITY FAILURE: double-committed at (h=1,r=0) after restart (v=%v err=%v)", v != nil, err)
	}
	dReboot.bft.mu.Unlock()

	// Higher-round Polka (r=2) for cand2 MUST still cleanly unlock and finalize!
	cand2, err := dReboot.pool.BuildCandidateBlock(id3, w3.Address(), nil, 2)
	if err != nil {
		t.Fatalf("build cand2: %v", err)
	}
	hd2 := cand2.HeaderDigest()
	pv1r2, _ := zkpool.SignZKPhaseVote(id1, cand2.Height, 2, zkpool.VotePhasePrevote, hd2)
	pv3r2, _ := zkpool.SignZKPhaseVote(id3, cand2.Height, 2, zkpool.VotePhasePrevote, hd2)
	cm3r2, _ := zkpool.SignZKPhaseVote(id3, cand2.Height, 2, zkpool.VotePhaseCommit, hd2)
	dReboot.bft.mu.Lock()
	dReboot.bft.candidates[hd2] = cand2
	dReboot.recordVoteLocked(pv1r2)
	dReboot.recordVoteLocked(pv3r2)
	dReboot.recordVoteLocked(cm3r2)
	_, c2, fin2, _ := dReboot.advanceConsensusLocked(hd2, 2)
	weights := make(map[pqcrypto.Hash]uint64, len(dReboot.bft.weights))
	for k, v := range dReboot.bft.weights {
		weights[k] = v
	}
	dReboot.bft.mu.Unlock()

	if c2 == nil || fin2 == nil {
		t.Fatalf("expected higher-round Polka unlock at r=2 after restart: c2=%v fin2=%v", c2 != nil, fin2 != nil)
	}
	if err := zkpool.VerifyWeightedQuorumCert(fin2, weights); err != nil {
		t.Fatalf("finalized block failed VerifyWeightedQuorumCert: %v", err)
	}
}

// TestBFTNoForkWhenHigherRoundPrevotePrecedesLowerRoundPolka verifies the monotonic round safety
// floor: once a validator signs Prevote(h=1, r=2, hd2), a delayed Polka(h=1, r=0, hd0) MUST NOT
// cause it to sign Commit(h=1, r=0, hd0), preventing two conflicting Commit QCs from finalizing
// at the same height across overlapping rounds. It must still cleanly finalize round 2 once Polka(r=2) arrives.
func TestBFTNoForkWhenHigherRoundPrevotePrecedesLowerRoundPolka(t *testing.T) {
	id1, _ := pqcrypto.GenerateIdentity()
	id2, _ := pqcrypto.GenerateIdentity()
	id3, _ := pqcrypto.GenerateIdentity()
	valIDs := []string{
		consensus.ValidatorID(id1).Hex(),
		consensus.ValidatorID(id2).Hex(),
		consensus.ValidatorID(id3).Hex(),
	}
	d, err := Start(Config{
		DataDir:       t.TempDir(),
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validators:    valIDs,
		BlockInterval: 10 * time.Second,
		Policy:        monetary.DevnetPolicy(),
	})
	if err != nil {
		t.Fatalf("start d: %v", err)
	}
	defer d.Stop()
	d.identity = id2
	d.bft.mu.Lock()
	d.bft.selfID = consensus.ValidatorID(id2)
	d.bft.selfInRoster = true
	d.bft.mu.Unlock()

	w1 := zkpool.NewZKWallet(id1)
	w3 := zkpool.NewZKWallet(id3)
	cand0, err := d.pool.BuildCandidateBlock(id1, w1.Address(), nil, 0)
	if err != nil {
		t.Fatalf("build cand0: %v", err)
	}
	cand2, err := d.pool.BuildCandidateBlock(id3, w3.Address(), nil, 2)
	if err != nil {
		t.Fatalf("build cand2: %v", err)
	}
	hd0 := cand0.HeaderDigest()
	hd2 := cand2.HeaderDigest()

	// 1. Overlapping view-change: d signs Prevote(h=1, r=2, hd2) BEFORE Polka(h=1, r=0, hd0) arrives.
	d.bft.mu.Lock()
	pv2r2, err := d.bft.signVoteLocked(id2, 1, 2, zkpool.VotePhasePrevote, hd2)
	if err != nil || pv2r2 == nil {
		d.bft.mu.Unlock()
		t.Fatalf("sign Prevote(r=2): pv=%v err=%v", pv2r2 != nil, err)
	}
	d.recordVoteLocked(pv2r2)
	d.bft.mu.Unlock()

	// 2. Delayed Polka(h=1, r=0, hd0) + Commit(id1, r=0, hd0) arrive. d MUST refuse to sign Commit(r=0).
	pv1r0, _ := zkpool.SignZKPhaseVote(id1, cand0.Height, 0, zkpool.VotePhasePrevote, hd0)
	pv2r0, _ := zkpool.SignZKPhaseVote(id2, cand0.Height, 0, zkpool.VotePhasePrevote, hd0)
	cm1r0, _ := zkpool.SignZKPhaseVote(id1, cand0.Height, 0, zkpool.VotePhaseCommit, hd0)
	d.bft.mu.Lock()
	d.bft.candidates[hd0] = cand0
	d.recordVoteLocked(pv1r0)
	d.recordVoteLocked(pv2r0)
	d.recordVoteLocked(cm1r0)
	_, c0, fin0, _ := d.advanceConsensusLocked(hd0, 0)
	d.bft.mu.Unlock()

	if c0 != nil || fin0 != nil {
		t.Fatalf("SAFETY FAILURE: signed lower-round Commit(r=0) after Prevote(r=2)! c0=%v fin0=%v", c0 != nil, fin0 != nil)
	}

	// 3. Polka(h=1, r=2, hd2) + Commit(id3, r=2, hd2) arrive. d MUST cleanly commit and finalize cand2!
	pv3r2, _ := zkpool.SignZKPhaseVote(id3, cand2.Height, 2, zkpool.VotePhasePrevote, hd2)
	cm3r2, _ := zkpool.SignZKPhaseVote(id3, cand2.Height, 2, zkpool.VotePhaseCommit, hd2)
	d.bft.mu.Lock()
	d.bft.candidates[hd2] = cand2
	d.recordVoteLocked(pv3r2)
	d.recordVoteLocked(cm3r2)
	_, c2, fin2, _ := d.advanceConsensusLocked(hd2, 2)
	weights := make(map[pqcrypto.Hash]uint64, len(d.bft.weights))
	for k, v := range d.bft.weights {
		weights[k] = v
	}
	d.bft.mu.Unlock()

	if c2 == nil || fin2 == nil {
		t.Fatalf("LIVENESS FAILURE: failed to commit and finalize round 2 after rejecting stale round 0: c2=%v fin2=%v", c2 != nil, fin2 != nil)
	}
	if err := zkpool.VerifyWeightedQuorumCert(fin2, weights); err != nil {
		t.Fatalf("finalized block failed VerifyWeightedQuorumCert: %v", err)
	}
}

func TestBFTRoundStallPrunesOldRoundsAndKeepsPersistStateBounded(t *testing.T) {
	id1, _ := pqcrypto.GenerateIdentity()
	id2, _ := pqcrypto.GenerateIdentity()
	id3, _ := pqcrypto.GenerateIdentity()
	valIDs := []string{
		consensus.ValidatorID(id1).Hex(),
		consensus.ValidatorID(id2).Hex(),
		consensus.ValidatorID(id3).Hex(),
	}
	dir := t.TempDir()
	d, err := Start(Config{
		DataDir:       dir,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validators:    valIDs,
		BlockInterval: 10 * time.Second,
		Policy:        monetary.DevnetPolicy(),
	})
	if err != nil {
		t.Fatalf("start d: %v", err)
	}
	defer d.Stop()
	d.identity = id2
	d.bft.mu.Lock()
	d.bft.selfID = consensus.ValidatorID(id2)
	d.bft.selfInRoster = true

	w1 := zkpool.NewZKWallet(id1)
	var cand200 *zkpool.ZKBlock
	var hd200 pqcrypto.Hash
	for r := uint64(0); r <= 200; r++ {
		cand, err := d.pool.BuildCandidateBlock(id1, w1.Address(), nil, r)
		if err != nil {
			d.bft.mu.Unlock()
			t.Fatalf("build cand r=%d: %v", r, err)
		}
		hd := cand.HeaderDigest()
		d.bft.candidates[hd] = cand
		d.bft.proposed[heightRoundKey{height: 1, round: r}] = true
		d.bft.prevotedRound[heightRoundKey{height: 1, round: r}] = hd
		v, err := d.bft.signVoteLocked(id2, 1, r, zkpool.VotePhasePrevote, hd)
		if err != nil || v == nil {
			d.bft.mu.Unlock()
			t.Fatalf("signVoteLocked r=%d: v=%v err=%v", r, v != nil, err)
		}
		d.recordVoteLocked(v)
		if r == 200 {
			cand200 = cand
			hd200 = hd
		}
		d.bft.pruneOldRoundsLocked(1, r)
	}
	candCount := len(d.bft.candidates)
	signedCount := len(d.bft.signedVotes)

	// Verify a locked block at round 200 is preserved even when pruning advances to round 300.
	d.bft.lockedDigest[1] = hd200
	d.bft.lockedRound[1] = 200
	d.bft.lockedBlock[1] = cand200
	d.bft.pruneOldRoundsLocked(1, 300)
	_, hasLockedCand := d.bft.candidates[hd200]
	d.bft.mu.Unlock()

	if candCount > int(MaxBFTRoundHistory)+2 {
		t.Fatalf("expected candidates bounded <= %d, got %d", MaxBFTRoundHistory+2, candCount)
	}
	if signedCount > 2 {
		t.Fatalf("expected signedVotes bounded <= 2, got %d", signedCount)
	}
	if !hasLockedCand {
		t.Fatal("expected locked block at round 200 to be preserved across round pruning to 300")
	}

	statePath := filepath.Join(dir, "bft_state.json")
	info, err := os.Stat(statePath)
	if err != nil {
		t.Fatalf("stat bft_state.json: %v", err)
	}
	if info.Size() >= 4096 {
		t.Fatalf("expected bounded bft_state.json (< 4096 bytes), got %d bytes", info.Size())
	}
}

// TestBFTNoDeadlockOn2vs2SplitLockRecoveryAtHigherRound verifies the exact Tendermint re-vote recovery:
// if validator d already signed Prevote(h=1, r=3, hd3) so maxSignedRound=3, and then sees a valid
// PolkaQC(h=1, r=2, hd2) for cand2(r=2), d MUST refuse Commit(r=2) (safety), record bestPolkaDigest=hd2,
// and cleanly commit & finalize cand2 when all validators re-vote hd2 at round 4 (qcRound=4 > cand2.Round=2).
func TestBFTNoDeadlockOn2vs2SplitLockRecoveryAtHigherRound(t *testing.T) {
	id1, _ := pqcrypto.GenerateIdentity()
	id2, _ := pqcrypto.GenerateIdentity()
	id3, _ := pqcrypto.GenerateIdentity()
	valIDs := []string{
		consensus.ValidatorID(id1).Hex(),
		consensus.ValidatorID(id2).Hex(),
		consensus.ValidatorID(id3).Hex(),
	}
	d, err := Start(Config{
		DataDir:       t.TempDir(),
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validators:    valIDs,
		BlockInterval: 10 * time.Second,
		Policy:        monetary.DevnetPolicy(),
	})
	if err != nil {
		t.Fatalf("start d: %v", err)
	}
	defer d.Stop()
	d.identity = id3
	d.bft.mu.Lock()
	d.bft.selfID = consensus.ValidatorID(id3)
	d.bft.selfInRoster = true
	d.bft.mu.Unlock()

	w1 := zkpool.NewZKWallet(id1)
	w2 := zkpool.NewZKWallet(id2)
	cand2, err := d.pool.BuildCandidateBlock(id1, w1.Address(), nil, 2)
	if err != nil {
		t.Fatalf("build cand2: %v", err)
	}
	cand3, err := d.pool.BuildCandidateBlock(id2, w2.Address(), nil, 3)
	if err != nil {
		t.Fatalf("build cand3: %v", err)
	}
	hd2 := cand2.HeaderDigest()
	hd3 := cand3.HeaderDigest()

	// 1. d advances early to round 3 and signs Prevote(h=1, r=3, hd3) -> maxSignedRound[1] = 3.
	d.bft.mu.Lock()
	pv3r3, err := d.bft.signVoteLocked(id3, 1, 3, zkpool.VotePhasePrevote, hd3)
	if err != nil || pv3r3 == nil {
		d.bft.mu.Unlock()
		t.Fatalf("sign Prevote(r=3): pv=%v err=%v", pv3r3 != nil, err)
	}
	d.recordVoteLocked(pv3r3)
	d.bft.mu.Unlock()

	// 2. Delayed Polka(h=1, r=2, hd2) arrives from {id1, id2}. d MUST refuse Commit(r=2) for safety
	//    yet still record bestPolkaDigest[1] == hd2 so it can converge at round 4!
	pv1r2, _ := zkpool.SignZKPhaseVote(id1, cand2.Height, 2, zkpool.VotePhasePrevote, hd2)
	pv2r2, _ := zkpool.SignZKPhaseVote(id2, cand2.Height, 2, zkpool.VotePhasePrevote, hd2)
	d.bft.mu.Lock()
	d.bft.candidates[hd2] = cand2
	d.recordVoteLocked(pv1r2)
	d.recordVoteLocked(pv2r2)
	_, c2, fin2, _ := d.advanceConsensusLocked(hd2, 2)
	bpDig := d.bft.bestPolkaDigest[1]
	bpR := d.bft.bestPolkaRound[1]
	d.bft.mu.Unlock()

	if c2 != nil || fin2 != nil {
		t.Fatalf("SAFETY FAILURE: signed Commit(r=2) after Prevote(r=3)! c2=%v fin2=%v", c2 != nil, fin2 != nil)
	}
	if bpDig != hd2 || bpR != 2 {
		t.Fatalf("expected bestPolka=(%s, r=2), got (%s, r=%d)", hd2.Short(), bpDig.Short(), bpR)
	}

	// 3. Re-vote recovery at round 4: {id1, id2, id3} prevote hd2 at round 4 and {id1, id3} commit at round 4.
	pv1r4, _ := zkpool.SignZKPhaseVote(id1, cand2.Height, 4, zkpool.VotePhasePrevote, hd2)
	pv2r4, _ := zkpool.SignZKPhaseVote(id2, cand2.Height, 4, zkpool.VotePhasePrevote, hd2)
	cm1r4, _ := zkpool.SignZKPhaseVote(id1, cand2.Height, 4, zkpool.VotePhaseCommit, hd2)
	d.bft.mu.Lock()
	d.recordVoteLocked(pv1r4)
	d.recordVoteLocked(pv2r4)
	d.recordVoteLocked(cm1r4)
	_, c4, fin4, _ := d.advanceConsensusLocked(hd2, 4)
	weights := make(map[pqcrypto.Hash]uint64, len(d.bft.weights))
	for k, v := range d.bft.weights {
		weights[k] = v
	}
	d.bft.mu.Unlock()

	if c4 == nil || fin4 == nil {
		t.Fatalf("LIVENESS FAILURE: failed to commit & finalize cand2(r=2) at recovery round 4: c4=%v fin4=%v", c4 != nil, fin4 != nil)
	}
	if fin4.Round != 2 || fin4.QuorumCert[0].Round != 4 {
		t.Fatalf("expected block.Round=2 and qcRound=4, got block.Round=%d qcRound=%d", fin4.Round, fin4.QuorumCert[0].Round)
	}
	if err := zkpool.VerifyWeightedQuorumCertStrict(fin4, weights, false); err != nil {
		t.Fatalf("higher-round recovery QC failed VerifyWeightedQuorumCertStrict: %v", err)
	}
	if err := zkpool.VerifySnapshotTipWeightedQCStrict(fin4, weights, false); err != nil {
		t.Fatalf("higher-round recovery QC failed VerifySnapshotTipWeightedQCStrict: %v", err)
	}
}

func TestBFTPacemakerFPlusOneCatchUpAndBackoffBreaksStaggeredClockLivelock(t *testing.T) {
	base := 3 * time.Second
	if got := bftRoundDuration(base, 0); got != base {
		t.Fatalf("round 0 duration: got %v want %v", got, base)
	}
	if got := bftRoundDuration(base, 1); got != base {
		t.Fatalf("round 1 duration: got %v want %v", got, base)
	}
	if got := bftRoundDuration(base, 2); got <= base {
		t.Fatalf("expected round 2 duration > %v, got %v", base, got)
	}
	if got := bftRoundDuration(base, 50); got != 6*base {
		t.Fatalf("expected capped round duration %v, got %v", 6*base, got)
	}
	if got := bftRoundForElapsed(base, base); got != 0 {
		t.Fatalf("elapsed=base: got round %d want 0", got)
	}
	if got := bftRoundForElapsed(base, 2*base); got != 1 {
		t.Fatalf("elapsed=2*base: got round %d want 1", got)
	}
	if got := bftRoundForElapsed(base, 3*base); got != 2 {
		t.Fatalf("elapsed=3*base: got round %d want 2", got)
	}

	id1, _ := pqcrypto.GenerateIdentity()
	id2, _ := pqcrypto.GenerateIdentity()
	id3, _ := pqcrypto.GenerateIdentity()
	id4, _ := pqcrypto.GenerateIdentity()
	valIDs := []string{
		consensus.ValidatorID(id1).Hex(),
		consensus.ValidatorID(id2).Hex(),
		consensus.ValidatorID(id3).Hex(),
		consensus.ValidatorID(id4).Hex(),
	}
	d, err := Start(Config{
		DataDir:       t.TempDir(),
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validators:    valIDs,
		BlockInterval: 10 * time.Second,
		Policy:        monetary.DevnetPolicy(),
	})
	if err != nil {
		t.Fatalf("start d: %v", err)
	}
	defer d.Stop()
	d.identity = id4
	d.bft.mu.Lock()
	d.bft.selfID = consensus.ValidatorID(id4)
	d.bft.selfInRoster = true
	d.bft.heightEnteredAt = time.Now()
	d.bft.mu.Unlock()

	w1 := zkpool.NewZKWallet(id1)
	cand7, err := d.pool.BuildCandidateBlock(id1, w1.Address(), nil, 7)
	if err != nil {
		t.Fatalf("build cand7: %v", err)
	}
	hd7 := cand7.HeaderDigest()

	// 1. Single validator (1/4 <= 1/3 stake) at round 10 MUST NOT trigger f+1 round catch-up.
	pv1r10, _ := zkpool.SignZKPhaseVote(id1, 1, 10, zkpool.VotePhasePrevote, hd7)
	d.bft.mu.Lock()
	d.bft.candidates[hd7] = cand7
	d.bft.lockedDigest[1] = hd7
	d.bft.lockedRound[1] = 7
	d.bft.lockedBlock[1] = cand7
	d.recordVoteLocked(pv1r10)
	if d.maybeSyncRoundFromVotesLocked(1) {
		d.bft.mu.Unlock()
		t.Fatal("SAFETY FAILURE: 1/4 (<= 1/3) stake triggered f+1 round catch-up")
	}
	d.bft.mu.Unlock()

	// 2. Second validator (2/4 > 1/3 stake) at round 10 MUST advance lagging node to round 10.
	pv2r10, _ := zkpool.SignZKPhaseVote(id2, 1, 10, zkpool.VotePhasePrevote, hd7)
	d.bft.mu.Lock()
	d.recordVoteLocked(pv2r10)
	if !d.maybeSyncRoundFromVotesLocked(1) {
		d.bft.mu.Unlock()
		t.Fatal("LIVENESS FAILURE: 2/4 (> 1/3) stake failed to trigger f+1 round catch-up")
	}
	srH := d.bft.syncedRoundHeight
	sr := d.bft.syncedRound
	srAt := d.bft.syncedRoundEnteredAt
	curR := d.currentBFTRoundLocked()
	d.bft.mu.Unlock()
	if srH != 1 || sr != 10 || srAt.IsZero() || curR != 10 {
		t.Fatalf("expected syncedRound=(h=1,r=10,non-zero time,cur=10), got (h=%d,r=%d,zero=%v,cur=%d)",
			srH, sr, srAt.IsZero(), curR)
	}

	// 3. Re-vote recovery at round 10 with id3 commit converges & finalizes cand7 cleanly.
	pv3r10, _ := zkpool.SignZKPhaseVote(id3, 1, 10, zkpool.VotePhasePrevote, hd7)
	cm1r10, _ := zkpool.SignZKPhaseVote(id1, 1, 10, zkpool.VotePhaseCommit, hd7)
	cm2r10, _ := zkpool.SignZKPhaseVote(id2, 1, 10, zkpool.VotePhaseCommit, hd7)
	d.bft.mu.Lock()
	d.recordVoteLocked(pv3r10)
	d.recordVoteLocked(cm1r10)
	d.recordVoteLocked(cm2r10)
	pv4r10, err := d.bft.signVoteLocked(id4, 1, 10, zkpool.VotePhasePrevote, hd7)
	if err != nil || pv4r10 == nil {
		d.bft.mu.Unlock()
		t.Fatalf("sign Prevote(r=10): pv=%v err=%v", pv4r10 != nil, err)
	}
	d.recordVoteLocked(pv4r10)
	_, c10, fin10, _ := d.advanceConsensusLocked(hd7, 10)
	weights := make(map[pqcrypto.Hash]uint64, len(d.bft.weights))
	for k, v := range d.bft.weights {
		weights[k] = v
	}
	d.bft.mu.Unlock()

	if c10 == nil || fin10 == nil {
		t.Fatalf("LIVENESS FAILURE: lagging validator failed to commit & finalize at caught-up round 10: c10=%v fin10=%v",
			c10 != nil, fin10 != nil)
	}
	if err := zkpool.VerifyWeightedQuorumCertStrict(fin10, weights, false); err != nil {
		t.Fatalf("caught-up finalized block failed VerifyWeightedQuorumCertStrict: %v", err)
	}
}

func TestBFTRestartWithLockedBlockAndHigherMaxSignedRoundResumesAtSyncedRound(t *testing.T) {
	id1, _ := pqcrypto.GenerateIdentity()
	id2, _ := pqcrypto.GenerateIdentity()
	id3, _ := pqcrypto.GenerateIdentity()
	valIDs := []string{
		consensus.ValidatorID(id1).Hex(),
		consensus.ValidatorID(id2).Hex(),
		consensus.ValidatorID(id3).Hex(),
	}
	dir := t.TempDir()
	d, err := Start(Config{
		DataDir:       dir,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validators:    valIDs,
		BlockInterval: 10 * time.Second,
		Policy:        monetary.DevnetPolicy(),
	})
	if err != nil {
		t.Fatalf("start d: %v", err)
	}
	w1 := zkpool.NewZKWallet(id1)
	cand7, err := d.pool.BuildCandidateBlock(id1, w1.Address(), nil, 7)
	if err != nil {
		d.Stop()
		t.Fatalf("build cand7: %v", err)
	}
	hd7 := cand7.HeaderDigest()
	d.Stop()

	st := bftPersistState{
		FinalizedHeight: 0,
		MaxSignedHeight: 1,
		MaxSignedRound:  500,
		SignedVotes: []bftSignedVoteRecord{
			{Height: 1, Round: 500, Phase: zkpool.VotePhasePrevote, Digest: hd7},
		},
		LockedHeight: 1,
		LockedRound:  7,
		LockedDigest: hd7,
		LockedBlock:  cand7,
	}
	raw, err := json.Marshal(&st)
	if err != nil {
		t.Fatalf("marshal bft_state.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bft_state.json"), raw, 0o600); err != nil {
		t.Fatalf("write bft_state.json: %v", err)
	}

	dReboot, err := Start(Config{
		DataDir:       dir,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validators:    valIDs,
		BlockInterval: 10 * time.Second,
		Policy:        monetary.DevnetPolicy(),
	})
	if err != nil {
		t.Fatalf("restart dReboot: %v", err)
	}
	defer dReboot.Stop()
	dReboot.identity = id2
	dReboot.bft.mu.Lock()
	dReboot.bft.selfID = consensus.ValidatorID(id2)
	dReboot.bft.selfInRoster = true
	sr := dReboot.bft.syncedRound
	srAt := dReboot.bft.syncedRoundEnteredAt
	curR := dReboot.currentBFTRoundLocked()
	dReboot.bft.mu.Unlock()

	if sr != 501 || srAt.IsZero() || curR < 501 {
		t.Fatalf("expected locked restart to resume at syncedRound=501 (non-zero time, cur>=501), got sr=%d zero=%v curR=%d",
			sr, srAt.IsZero(), curR)
	}

	pv1r501, _ := zkpool.SignZKPhaseVote(id1, 1, 501, zkpool.VotePhasePrevote, hd7)
	cm1r501, _ := zkpool.SignZKPhaseVote(id1, 1, 501, zkpool.VotePhaseCommit, hd7)
	dReboot.bft.mu.Lock()
	pv2r501, err := dReboot.bft.signVoteLocked(id2, 1, 501, zkpool.VotePhasePrevote, hd7)
	if err != nil || pv2r501 == nil {
		dReboot.bft.mu.Unlock()
		t.Fatalf("sign Prevote(r=501): pv=%v err=%v", pv2r501 != nil, err)
	}
	dReboot.recordVoteLocked(pv1r501)
	dReboot.recordVoteLocked(pv2r501)
	dReboot.recordVoteLocked(cm1r501)
	_, c501, fin501, _ := dReboot.advanceConsensusLocked(hd7, 501)
	weights := make(map[pqcrypto.Hash]uint64, len(dReboot.bft.weights))
	for k, v := range dReboot.bft.weights {
		weights[k] = v
	}
	dReboot.bft.mu.Unlock()

	if c501 == nil || fin501 == nil {
		t.Fatalf("LIVENESS FAILURE: restarted locked node failed to finalize at round 501: c501=%v fin501=%v",
			c501 != nil, fin501 != nil)
	}
	if err := zkpool.VerifyWeightedQuorumCertStrict(fin501, weights, false); err != nil {
		t.Fatalf("post-restart finalized block failed VerifyWeightedQuorumCertStrict: %v", err)
	}
}

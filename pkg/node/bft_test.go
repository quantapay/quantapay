package node

import (
	"bytes"
	"encoding/json"
	"net/http"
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
	blkInt := 350 * time.Millisecond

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

	failWait := time.Now().Add(15 * time.Second)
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

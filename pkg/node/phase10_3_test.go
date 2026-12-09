package node

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

func TestPhase10_3_BlockAggWitnessPruningWALReplayAndForgeryRejection(t *testing.T) {
	dir := t.TempDir()
	pol := monetary.DevnetFullEconomicsPolicy()
	d, err := Start(Config{
		DataDir:       dir,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validator:     false,
		Policy:        pol,
		ArchiveProofs: false,
	})
	if err != nil {
		t.Fatalf("start node: %v", err)
	}

	// Produce 4 coinbase blocks so the node wallet has 4 distinct spendable notes.
	for i := 0; i < 4; i++ {
		blk, err := d.pool.ProduceBlock(d.identity, d.rewardAddr, nil)
		if err != nil {
			t.Fatalf("produce coinbase block %d: %v", i, err)
		}
		d.onBlockCommitted(blk)
	}
	if _, err := d.wallet.Scan(d.pool); err != nil {
		t.Fatalf("wallet scan: %v", err)
	}

	// Create 3 independent shielded 128-bit STARK v4 transactions to a fresh recipient.
	recipient, err := zkpool.GenerateZKWallet()
	if err != nil {
		t.Fatalf("generate recipient: %v", err)
	}
	txs := make([]*zkpool.ZKTransaction, 0, 3)
	for i := 0; i < 3; i++ {
		tx, err := d.wallet.CreateZKPayment(d.pool, recipient.Address(), 100_000_000, 10_000, []byte(fmt.Sprintf("p10.3-tx-%d", i)))
		if err != nil {
			t.Fatalf("create tx %d: %v", i, err)
		}
		// Submit through mempool so the verified-tx cache is warmed before block assembly.
		if err := d.SubmitRawZKTransaction(tx); err != nil {
			t.Fatalf("submit tx %d: %v", i, err)
		}
		// Mark selected note spent locally so next payment selects a disjoint note.
		for _, n := range d.wallet.UnspentNotes() {
			for _, nf := range tx.Nullifiers {
				if n.Nullifier == nf {
					// Next CreateZKPayment will pick another note once we track spent or produce sequentially;
					// instead create from separate wallets below if needed.
				}
			}
		}
		txs = append(txs, tx)
		break // 1 tx from validator wallet + 2 more from funded fresh wallets below for truly disjoint notes!
	}

	// Fund 2 separate wallets in block #5 so we have 3 disjoint senders in block #6.
	w1, _ := zkpool.GenerateZKWallet()
	w2, _ := zkpool.GenerateZKWallet()
	txFund1, err := d.wallet.CreateZKPayment(d.pool, w1.Address(), 500_000_000, 10_000, []byte("fund-1"))
	if err != nil {
		t.Fatalf("fund w1: %v", err)
	}
	b5, err := d.pool.ProduceBlock(d.identity, d.rewardAddr, []*zkpool.ZKTransaction{txFund1})
	if err != nil {
		t.Fatalf("produce b5: %v", err)
	}
	d.onBlockCommitted(b5)
	if _, err := d.wallet.Scan(d.pool); err != nil {
		t.Fatalf("rescan validator wallet: %v", err)
	}
	txFund2, err := d.wallet.CreateZKPayment(d.pool, w2.Address(), 500_000_000, 10_000, []byte("fund-2"))
	if err != nil {
		t.Fatalf("fund w2: %v", err)
	}
	b6, err := d.pool.ProduceBlock(d.identity, d.rewardAddr, []*zkpool.ZKTransaction{txFund2})
	if err != nil {
		t.Fatalf("produce b6: %v", err)
	}
	d.onBlockCommitted(b6)
	_, _ = d.wallet.Scan(d.pool)
	_, _ = w1.Scan(d.pool)
	_, _ = w2.Scan(d.pool)

	// Build 3 disjoint 128-bit STARK v4 transactions in ONE block!
	txA, err := d.wallet.CreateZKPayment(d.pool, recipient.Address(), 100_000_000, 10_000, []byte("pay-A"))
	if err != nil {
		t.Fatalf("txA: %v", err)
	}
	txB, err := w1.CreateZKPayment(d.pool, recipient.Address(), 200_000_000, 12_000, []byte("pay-B"))
	if err != nil {
		t.Fatalf("txB: %v", err)
	}
	txC, err := w2.CreateZKPayment(d.pool, recipient.Address(), 300_000_000, 15_000, []byte("pay-C"))
	if err != nil {
		t.Fatalf("txC: %v", err)
	}
	txs = []*zkpool.ZKTransaction{txA, txB, txC}
	for i, tx := range txs {
		if err := d.SubmitRawZKTransaction(tx); err != nil {
			t.Fatalf("submit disjoint tx %d: %v", i, err)
		}
	}

	// BuildCandidateBlock should hit the verified-tx cache for all 3 txs and attach a real 128-bit BlockAggProof!
	t0 := time.Now()
	cand, err := d.pool.BuildCandidateBlock(d.identity, d.rewardAddr, txs, 0)
	buildDur := time.Since(t0)
	if err != nil {
		t.Fatalf("BuildCandidateBlock: %v", err)
	}
	if len(cand.Txs) != 3 {
		t.Fatalf("expected 3 txs in candidate block, got %d", len(cand.Txs))
	}
	if cand.WitnessRoot.IsZero() {
		t.Fatalf("expected non-zero WitnessRoot on non-empty block")
	}
	if len(cand.BlockAggProof) == 0 {
		t.Fatalf("expected non-empty 128-bit BlockAggProof on non-empty block")
	}
	if err := zkpool.VerifyBlockAggProof(cand); err != nil {
		t.Fatalf("VerifyBlockAggProof failed: %v", err)
	}

	// Verify Witness Pruning keeps HeaderDigest 100% invariant and shrinks per-tx witness bytes!
	origDigest := cand.HeaderDigest()
	prunedCand, savedBytes := zkpool.PruneBlockWitnesses(cand)
	if savedBytes < 200_000 {
		t.Fatalf("expected > 200 KB witness savings across 3 STARK txs, got %d bytes", savedBytes)
	}
	if prunedCand.HeaderDigest() != origDigest {
		t.Fatalf("PruneBlockWitnesses altered HeaderDigest!")
	}
	if err := zkpool.VerifyBlockAggProof(prunedCand); err != nil {
		t.Fatalf("pruned block failed 128-bit BlockAggProof verification: %v", err)
	}

	// Security check 1: untrusted P2P ApplyReplicatedBlock MUST reject witness-pruned blocks!
	if err := d.pool.ApplyReplicatedBlock(prunedCand); err == nil {
		t.Fatalf("SECURITY FAILURE: ApplyReplicatedBlock accepted witness-pruned block from remote peer")
	}

	// Verify local ApplyWALBlock cleanly replays a witness-pruned block via its 128-bit BlockAggProof!
	snapBefore7 := d.pool.Snapshot()
	walPool, err := zkpool.RestoreFromSnapshot(pol, d.pool.FounderAddress(), snapBefore7)
	if err != nil {
		t.Fatalf("RestoreFromSnapshot before #7: %v", err)
	}
	if err := walPool.ApplyWALBlock(prunedCand); err != nil {
		t.Fatalf("ApplyWALBlock rejected valid witness-pruned block: %v", err)
	}
	if walPool.Height() != cand.Height || walPool.Root() != cand.NewRoot {
		t.Fatalf("ApplyWALBlock state mismatch: got h=%d root=%s, want h=%d root=%s",
			walPool.Height(), walPool.Root().Short(), cand.Height, cand.NewRoot.Short())
	}
	// Verify ApplyWALBlock still rejects a witness-pruned block with tampered BlockAggProof!
	badPrunedWAL := *prunedCand
	badPrunedWAL.BlockAggProof = append([]byte(nil), prunedCand.BlockAggProof...)
	badPrunedWAL.BlockAggProof[len(badPrunedWAL.BlockAggProof)/2] ^= 0x02
	walPool2, _ := zkpool.RestoreFromSnapshot(pol, d.pool.FounderAddress(), snapBefore7)
	if err := walPool2.ApplyWALBlock(&badPrunedWAL); err == nil {
		t.Fatalf("SECURITY FAILURE: ApplyWALBlock accepted witness-pruned block with forged BlockAggProof")
	}

	// Security check 2: tampered WitnessRoot MUST be rejected!
	tamperedWit := *cand
	tamperedWit.WitnessRoot[0] ^= 0xFF
	if err := d.pool.VerifyCandidateBlock(&tamperedWit); err == nil {
		t.Fatalf("SECURITY FAILURE: VerifyCandidateBlock accepted tampered WitnessRoot")
	}

	// Security check 3: corrupted BlockAggProof MUST be rejected!
	tamperedAgg := *cand
	tamperedAgg.BlockAggProof = append([]byte(nil), cand.BlockAggProof...)
	tamperedAgg.BlockAggProof[len(tamperedAgg.BlockAggProof)/2] ^= 0x01
	if err := d.pool.VerifyCandidateBlock(&tamperedAgg); err == nil {
		t.Fatalf("SECURITY FAILURE: VerifyCandidateBlock accepted corrupted BlockAggProof")
	}

	// Commit valid block & persist witness-pruned record to blocks.wal!
	if err := d.pool.ApplyReplicatedBlock(cand); err != nil {
		t.Fatalf("ApplyReplicatedBlock valid cand: %v", err)
	}
	d.onBlockCommitted(cand)

	aggStats := d.pool.BlockAggStats(d.cfg.MaxBlockTxs)
	if aggStats.MaxBlockTxs != 512 {
		t.Fatalf("expected default MaxBlockTxs=512, got %d", aggStats.MaxBlockTxs)
	}
	if aggStats.VerifiedTxCacheHits < 3 {
		t.Fatalf("expected >= 3 verified-tx cache hits, got %d", aggStats.VerifiedTxCacheHits)
	}
	if aggStats.WitnessBlocksPruned == 0 || aggStats.WitnessBytesPruned < 200_000 {
		t.Fatalf("expected WAL witness pruning telemetry, got %+v", aggStats)
	}
	wantHeight := d.pool.Height()
	wantRoot := d.pool.Root()
	t.Logf("Phase 10.3 block #%d: 3 txs built in %v, BlockAggProof=%.1f KB, WAL witness pruned=%d bytes (hits=%d)",
		wantHeight, buildDur.Round(time.Millisecond), float64(len(cand.BlockAggProof))/1024.0,
		aggStats.WitnessBytesPruned, aggStats.VerifiedTxCacheHits)

	// Shut down and restart from witness-pruned blocks.wal!
	d.Stop()

	d2, err := Start(Config{
		DataDir:       dir,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validator:     false,
		Policy:        pol,
		ArchiveProofs: false,
	})
	if err != nil {
		t.Fatalf("restart from witness-pruned WAL failed: %v", err)
	}
	defer d2.Stop()

	if d2.pool.Height() != wantHeight || d2.pool.Root() != wantRoot {
		t.Fatalf("WAL restart state mismatch: got h=%d root=%s, want h=%d root=%s",
			d2.pool.Height(), d2.pool.Root().Short(), wantHeight, wantRoot.Short())
	}
	if _, err := recipient.Scan(d2.pool); err != nil {
		t.Fatalf("recipient scan after WAL restart: %v", err)
	}
	if got := recipient.Balance(); got != 600_000_000 {
		t.Fatalf("recipient balance after witness-pruned WAL restart = %d, want 600000000", got)
	}
}

func TestPhase10_3_ParallelVerificationAndWarmCacheThroughput(t *testing.T) {
	pol := monetary.DevnetFullEconomicsPolicy()
	founder, _ := zkpool.GenerateZKWallet()
	pool := zkpool.NewZKPool(pol, founder.Address())
	id, _ := pqcrypto.GenerateIdentity()
	valW := zkpool.NewZKWallet(id)

	// Create 12 independent wallets funded in a single setup phase so we can build 12 disjoint txs.
	const batchN = 12
	wallets := make([]*zkpool.ZKWallet, batchN)
	recipient, _ := zkpool.GenerateZKWallet()

	// Mine enough coinbase notes for validator, then fund each sender wallet.
	for i := 0; i < batchN; i++ {
		wallets[i], _ = zkpool.GenerateZKWallet()
		if _, err := pool.ProduceBlock(id, wallets[i].Address(), nil); err != nil {
			t.Fatalf("mine funding block %d: %v", i, err)
		}
		if _, err := wallets[i].Scan(pool); err != nil {
			t.Fatalf("scan sender %d: %v", i, err)
		}
	}
	_ = valW

	txs := make([]*zkpool.ZKTransaction, batchN)
	for i := 0; i < batchN; i++ {
		tx, err := wallets[i].CreateZKPayment(pool, recipient.Address(), 50_000_000, 10_000, nil)
		if err != nil {
			t.Fatalf("create tx %d: %v", i, err)
		}
		txs[i] = tx
	}

	// 1. Cold parallel multi-core verification (all cache misses).
	tCold := time.Now()
	if err := pool.VerifyBatchParallel(txs, 0); err != nil {
		t.Fatalf("cold VerifyBatchParallel: %v", err)
	}
	coldDur := time.Since(tCold)
	coldTPS := float64(batchN) / coldDur.Seconds()

	// 2. Warm verified-tx cache verification (mempool-admitted BFT fast path).
	tWarm := time.Now()
	if err := pool.VerifyBatchParallel(txs, 0); err != nil {
		t.Fatalf("warm VerifyBatchParallel: %v", err)
	}
	warmDur := time.Since(tWarm)
	warmTPS := float64(batchN) / warmDur.Seconds()

	stats := pool.BlockAggStats(DefaultMaxBlockTxs)
	if stats.VerifiedTxCacheHits != batchN {
		t.Fatalf("expected %d cache hits on warm pass, got %d", batchN, stats.VerifiedTxCacheHits)
	}
	t.Logf("Phase 10.3 %d-tx STARK v4 batch: COLD parallel=%v (%.0f verified TPS) | WARM cache=%v (%.0f BFT TPS)",
		batchN, coldDur.Round(time.Microsecond), coldTPS, warmDur.Round(time.Microsecond), warmTPS)
}

func TestPhase10_3_FleetUpgradeObservabilityMultiValidator(t *testing.T) {
	dirs := []string{t.TempDir(), t.TempDir(), t.TempDir()}
	ids := make([]*pqcrypto.Identity, 3)
	roster := make([]string, 3)
	for i := 0; i < 3; i++ {
		d, err := Start(Config{
			DataDir:       dirs[i],
			P2PListen:     "127.0.0.1:0",
			RPCListen:     "127.0.0.1:0",
			Validator:     false,
			BlockInterval: 600 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("init id %d: %v", i, err)
		}
		ids[i] = d.identity
		roster[i] = d.ValidatorID().Hex()
		d.Stop()
	}

	nodes := make([]*Daemon, 3)
	var err error
	nodes[0], err = Start(Config{
		DataDir:       dirs[0],
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validators:    roster,
		BlockInterval: 600 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("start node 0: %v", err)
	}
	defer nodes[0].Stop()

	nodes[1], err = Start(Config{
		DataDir:       dirs[1],
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Peers:         []string{nodes[0].P2PAddr()},
		Validators:    roster,
		BlockInterval: 600 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("start node 1: %v", err)
	}
	defer nodes[1].Stop()

	nodes[2], err = Start(Config{
		DataDir:       dirs[2],
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Peers:         []string{nodes[0].P2PAddr(), nodes[1].P2PAddr()},
		Validators:    roster,
		BlockInterval: 600 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("start node 2: %v", err)
	}
	defer nodes[2].Stop()

	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		if nodes[0].Pool().Height() >= 3 && nodes[0].FleetUpgradeStatus().AllUpgraded {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}

	resp, err := http.Get("http://" + nodes[0].RPCAddr() + "/api/status")
	if err != nil {
		t.Fatalf("GET /api/status: %v", err)
	}
	defer resp.Body.Close()

	var payload struct {
		NodeVersion      string               `json:"node_version"`
		BlockAggregation zkpool.BlockAggStats `json:"block_aggregation"`
		FleetUpgrade     FleetUpgradeStatus   `json:"fleet_upgrade"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		t.Fatalf("decode /api/status: %v", err)
	}
	if payload.NodeVersion == "" {
		t.Fatalf("expected non-empty node_version in /api/status")
	}
	if !payload.BlockAggregation.Enabled || payload.BlockAggregation.MaxBlockTxs != 512 {
		t.Fatalf("unexpected block_aggregation stats: %+v", payload.BlockAggregation)
	}
	fu := payload.FleetUpgrade
	if fu.ActiveValidators != 3 || fu.UpgradedValidators != 3 || fu.UpgradedStakePct != 100 || !fu.SupermajorityReady || !fu.AllUpgraded || !fu.AllSigningQC {
		t.Fatalf("unexpected fleet_upgrade status: %+v", fu)
	}
	t.Logf("Fleet upgrade observability verified via /api/status: version=%s active=%d upgraded=%d (%.0f%%) all_signing_qc=%v",
		fu.TargetVersion, fu.ActiveValidators, fu.UpgradedValidators, fu.UpgradedStakePct, fu.AllSigningQC)
}

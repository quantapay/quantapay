package node

import (
	"sync/atomic"
	"testing"
	"time"

	"pqpay/pkg/consensus"
	"pqpay/pkg/monetary"
	"pqpay/pkg/p2p"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/staking"
	"pqpay/pkg/zkpool"
)

// TestBFTNetworkPartitionSafetyPacketLossAndCrashRecovery exercises Phase 11.3
// Byzantine fault-tolerance invariants under live chaos:
//   1. 2-vs-2 network partition across 4 rotating-leader BFT validators (3/4 quorum):
//      proves strict BFT safety (zero split-brain / zero conflicting finalized blocks).
//   2. Partition heal: proves automatic liveness recovery & 4/4 root convergence.
//   3. 20% random P2P packet loss + 1 validator crash (f=1) under live 128-bit zk-STARK
//      shielded payment traffic: proves real private payment finality on 3/4 survivors.
//   4. Crashed validator restart from disk WAL/DiskKV + catch-up sync: proves 4/4 identical
//      state root & verified shielded note reception on the restarted node.
func TestBFTNetworkPartitionSafetyPacketLossAndCrashRecovery(t *testing.T) {
	dirs := []string{t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()}
	roster := make([]string, 4)
	valIDs := make([]pqcrypto.Hash, 4)
	for i := 0; i < 4; i++ {
		d, err := Start(Config{
			DataDir:       dirs[i],
			P2PListen:     "127.0.0.1:0",
			RPCListen:     "127.0.0.1:0",
			Validator:     false,
			BlockInterval: 400 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("init validator %d: %v", i, err)
		}
		valIDs[i] = d.ValidatorID()
		roster[i] = valIDs[i].Hex()
		d.Stop()
	}

	nodes := make([]*Daemon, 4)
	startNode := func(i int, peers []string) *Daemon {
		d, err := Start(Config{
			DataDir:        dirs[i],
			P2PListen:      "127.0.0.1:0",
			RPCListen:      "127.0.0.1:0",
			Peers:          peers,
			Validators:     roster,
			BlockInterval:  400 * time.Millisecond,
			FastBlockDelay: 120 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("start validator %d: %v", i, err)
		}
		return d
	}

	nodes[0] = startNode(0, nil)
	defer nodes[0].Stop()
	nodes[1] = startNode(1, []string{nodes[0].P2PAddr()})
	defer nodes[1].Stop()
	nodes[2] = startNode(2, []string{nodes[0].P2PAddr(), nodes[1].P2PAddr()})
	defer nodes[2].Stop()
	nodes[3] = startNode(3, []string{nodes[0].P2PAddr(), nodes[1].P2PAddr(), nodes[2].P2PAddr()})
	defer func() {
		if nodes[3] != nil {
			nodes[3].Stop()
		}
	}()

	waitFor := func(desc string, timeout time.Duration, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			if cond() {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("timeout waiting for: %s (heights=%d,%d,%d,%d)",
			desc,
			nodes[0].Pool().Height(),
			nodes[1].Pool().Height(),
			nodes[2].Pool().Height(),
			func() uint64 {
				if nodes[3] == nil {
					return 0
				}
				return nodes[3].Pool().Height()
			}(),
		)
	}

	// 0. Wait for full 4-node mesh convergence at Height >= 3.
	waitFor("initial 4-validator BFT convergence >= #3", 15*time.Second, func() bool {
		h0 := nodes[0].Pool().Height()
		if h0 < 3 {
			return false
		}
		r0 := nodes[0].Pool().Root()
		for i := 1; i < 4; i++ {
			if nodes[i].Pool().Height() != h0 || nodes[i].Pool().Root() != r0 {
				return false
			}
		}
		return true
	})

	// 1. PHASE A: 2-vs-2 Asymmetric Network Partition ({V0, V1} vs {V2, V3}) — neither side has 3/4 quorum!
	inGroupA := func(id pqcrypto.Hash) bool { return id == valIDs[0] || id == valIDs[1] }
	for i := 0; i < 4; i++ {
		selfA := i < 2
		nodes[i].net.SetChaosDropFilter(func(from pqcrypto.Hash, _ p2p.MsgType) bool {
			return inGroupA(from) != selfA
		})
	}

	// Wait briefly for any pre-partition in-flight block to finish committing, then snapshot heights.
	time.Sleep(150 * time.Millisecond)
	snapH := make([]uint64, 4)
	for i := 0; i < 4; i++ {
		snapH[i] = nodes[i].Pool().Height()
	}
	// Hold partition across >5 block intervals (2.0s); BFT MUST HALT SAFELY with ZERO split-brain forks!
	time.Sleep(2000 * time.Millisecond)

	var maxH uint64
	for i := 0; i < 4; i++ {
		h := nodes[i].Pool().Height()
		if h > snapH[i]+1 {
			t.Fatalf("BFT SAFETY VIOLATION: validator %d finalized blocks during 2-vs-2 partition (%d -> %d)", i, snapH[i], h)
		}
		if h > maxH {
			maxH = h
		}
	}
	// Cross-check every overlapping finalized block across all 4 nodes has identical StateRoot!
	blks0 := nodes[0].Pool().BlocksSince(0)
	blks2 := nodes[2].Pool().BlocksSince(0)
	minLen := len(blks0)
	if len(blks2) < minLen {
		minLen = len(blks2)
	}
	for k := 0; k < minLen; k++ {
		if blks0[k].NewRoot != blks2[k].NewRoot {
			t.Fatalf("BFT FORK DETECTED at height #%d: partition A root=%s != partition B root=%s",
				blks0[k].Height, blks0[k].NewRoot.Short(), blks2[k].NewRoot.Short())
		}
	}
	t.Logf("Chaos Phase A (2-vs-2 Partition): ZERO fork, safely halted at maxHeight=#%d", maxH)

	// 2. PHASE B: Heal Partition -> ALL 4 validators MUST resume liveness and converge identically!
	for i := 0; i < 4; i++ {
		nodes[i].net.SetChaosDropFilter(nil)
	}
	targetHealH := maxH + 3
	waitFor("4-validator liveness recovery after partition heal", 25*time.Second, func() bool {
		h0 := nodes[0].Pool().Height()
		if h0 < targetHealH {
			return false
		}
		r0 := nodes[0].Pool().Root()
		for i := 1; i < 4; i++ {
			if nodes[i].Pool().Height() != h0 || nodes[i].Pool().Root() != r0 {
				return false
			}
		}
		return true
	})
	t.Logf("Chaos Phase B (Partition Healed): 4/4 converged at Height=#%d root=%s",
		nodes[0].Pool().Height(), nodes[0].Pool().Root().Short())

	// 3. PHASE C: Crash V3 (f=1 fault tolerance) + inject 20% packet loss on V0..V2 + send live 128-bit zk-STARK tx!
	// Select a surviving validator (V0..V2) that has mined coinbase notes — rotating leader order is
	// sorted by random ValidatorID, so nodes[0] is not guaranteed to have proposed a block in the first 6 heights.
	sendAmt := uint64(500_000_000) // 5 QTP
	senderIdx := -1
	waitFor("at least one surviving validator (V0..V2) holds coinbase balance >= 5 QTP", 15*time.Second, func() bool {
		for i := 0; i < 3; i++ {
			_, _ = nodes[i].Wallet().Scan(nodes[i].Pool())
			if nodes[i].Wallet().Balance() >= sendAmt+nodes[i].EffectiveMinFee() {
				senderIdx = i
				return true
			}
		}
		return false
	})

	nodes[3].Stop()
	nodes[3] = nil

	var pktSeq atomic.Uint64
	for i := 0; i < 3; i++ {
		nodes[i].net.SetChaosDropFilter(func(_ pqcrypto.Hash, mt p2p.MsgType) bool {
			// Drop 20% of consensus/gossip frames to stress HotStuff retries & compact block recovery.
			if mt == p2p.MsgZKBlockProposal || mt == p2p.MsgZKCompactProposal || mt == p2p.MsgZKVoteDirect || mt == p2p.MsgZKQuorumCert || mt == p2p.MsgZKBlock || mt == p2p.MsgZKCompactBlock {
				return pktSeq.Add(1)%5 == 0
			}
			return false
		})
	}

	recipientID, _ := pqcrypto.GenerateIdentity()
	recipientWallet := zkpool.NewZKWallet(recipientID)
	tx, proveDur, err := nodes[senderIdx].SendPrivatePayment(recipientWallet.Address().Encode(), sendAmt, []byte("chaos-128bit-stark"))
	if err != nil {
		t.Fatalf("SendPrivatePayment under chaos (sender V%d): %v", senderIdx, err)
	}
	t.Logf("Broadcast 128-bit zk-STARK tx %s from V%d (proved in %v) under 20%% packet loss + 1 crashed validator", pqcrypto.Hash(tx.SigHash()).Short(), senderIdx, proveDur)

	// Wait until ALL 3 surviving validators (V0, V1, V2) finalize the shielded tx block!
	waitFor("3/4 surviving validators finalizing 128-bit zk-STARK tx under 20% packet loss", 30*time.Second, func() bool {
		for i := 0; i < 3; i++ {
			if !nodes[i].Pool().HasNullifier(tx.Nullifiers[0]) {
				return false
			}
		}
		return true
	})
	hAfterTx := nodes[0].Pool().Height()
	t.Logf("Chaos Phase C (20%% Loss + f=1 Crash): 128-bit zk-STARK finalized at Height=#%d across 3/4 survivors!", hAfterTx)

	// 4. PHASE D: Clear packet loss & restart crashed V3 from disk -> verify 4/4 convergence & decrypted balance!
	for i := 0; i < 3; i++ {
		nodes[i].net.SetChaosDropFilter(nil)
	}
	nodes[3] = startNode(3, []string{nodes[0].P2PAddr(), nodes[1].P2PAddr(), nodes[2].P2PAddr()})

	waitFor("restarted V3 catch-up sync & 4/4 state root convergence", 30*time.Second, func() bool {
		h3 := nodes[3].Pool().Height()
		if h3 < hAfterTx+1 {
			return false
		}
		r3 := nodes[3].Pool().Root()
		return nodes[0].Pool().Height() == h3 && nodes[0].Pool().Root() == r3 &&
			nodes[3].Pool().HasNullifier(tx.Nullifiers[0])
	})

	// Confirm recipient decrypts the exact 5 QTP note directly from restarted V3's synced shielded pool!
	if _, err := recipientWallet.Scan(nodes[3].Pool()); err != nil {
		t.Fatalf("recipient scan on restarted V3: %v", err)
	}
	if got := recipientWallet.Balance(); got != sendAmt {
		t.Fatalf("recipient balance on restarted V3 = %d, want %d", got, sendAmt)
	}
	t.Logf("Chaos Phase D (Crash-Restart Catch-Up): 4/4 converged at Height=#%d root=%s | recipient verified %d atomic on restarted V3!",
		nodes[3].Pool().Height(), nodes[3].Pool().Root().Short(), recipientWallet.Balance())
}

// TestBFTCrashRecoveryWatermarkAndByzantineEquivocationSlashing verifies persist-before-vote
// crash-restart double-sign prevention alongside live 50% Byzantine equivocation slashing.
func TestBFTCrashRecoveryWatermarkAndByzantineEquivocationSlashing(t *testing.T) {
	id1, _ := pqcrypto.GenerateIdentity()
	id2, _ := pqcrypto.GenerateIdentity()
	id3, _ := pqcrypto.GenerateIdentity()
	id4, _ := pqcrypto.GenerateIdentity()
	roster := []string{
		consensus.ValidatorID(id1).Hex(),
		consensus.ValidatorID(id2).Hex(),
		consensus.ValidatorID(id3).Hex(),
		consensus.ValidatorID(id4).Hex(),
	}
	dir := t.TempDir()
	d, err := Start(Config{
		DataDir:       dir,
		ChainID:       zkpool.MainnetChainID,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validators:    roster,
		BlockInterval: time.Hour,
		Policy:        monetary.MainnetPolicy(),
	})
	if err != nil {
		t.Fatalf("start daemon: %v", err)
	}

	// Sign one vote at height=1, round=0, phase=Commit and persist before closing.
	digA := pqcrypto.HashDomain("chaos.watermark", []byte("blk-A"))
	digB := pqcrypto.HashDomain("chaos.watermark", []byte("blk-B"))
	d.bft.mu.Lock()
	v1, err := d.bft.signVoteLocked(id1, 1, 0, zkpool.VotePhaseCommit, digA)
	d.bft.mu.Unlock()
	if err != nil || v1 == nil {
		t.Fatalf("initial signVoteLocked failed: err=%v v=%v", err, v1)
	}
	d.Stop()

	// Re-open daemon on same DataDir: persisted bft_state.json MUST reject equivocating digB at same (h=1,r=0,Commit)!
	d2, err := Start(Config{
		DataDir:       dir,
		ChainID:       zkpool.MainnetChainID,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validators:    roster,
		BlockInterval: time.Hour,
		Policy:        monetary.MainnetPolicy(),
	})
	if err != nil {
		t.Fatalf("restart daemon: %v", err)
	}
	defer d2.Stop()

	d2.bft.mu.Lock()
	eqVote, eqErr := d2.bft.signVoteLocked(id1, 1, 0, zkpool.VotePhaseCommit, digB)
	d2.bft.mu.Unlock()
	if eqErr == nil && eqVote != nil {
		t.Fatal("SECURITY FAILURE: persisted BFT watermark permitted double-signing conflicting digest after restart")
	}

	// Simulate Byzantine equivocation sighting against id2 and confirm automatic 50% slashing + active roster update.
	valID2 := consensus.ValidatorID(id2)
	d2.staking.AccrueGenesisAutoBond(valID2, 100*monetary.AtomicUnitsPerCoin)
	var preStake uint64
	for _, vr := range d2.staking.List() {
		if vr.ValidatorID == valID2 {
			preStake = vr.StakeAtomic
			break
		}
	}
	bvA, _ := zkpool.SignZKVote(id2, 2, 0, digA)
	bvB, _ := zkpool.SignZKVote(id2, 2, 0, digB)
	d2.bft.mu.Lock()
	ev1, ev2 := d2.recordVoteLocked(bvA)
	if ev1 != nil || ev2 != nil {
		d2.bft.mu.Unlock()
		t.Fatal("unexpected equivocation evidence on first vote")
	}
	ev1, ev2 = d2.recordVoteLocked(bvB)
	eqCount := d2.bft.equivocations
	d2.bft.mu.Unlock()
	if eqCount == 0 || ev1 == nil || ev2 == nil {
		t.Fatalf("expected Byzantine equivocation counter > 0 and evidence pair, got count=%d ev1=%v ev2=%v", eqCount, ev1, ev2)
	}
	// P1-01 invariant: local vote receipt MUST NOT slash outside block consensus!
	for _, vr := range d2.staking.List() {
		if vr.ValidatorID == valID2 && vr.StakeAtomic != preStake {
			t.Fatalf("SECURITY FAILURE (P1-01): local recordVoteLocked mutated staking outside block execution (%d -> %d)", preStake, vr.StakeAtomic)
		}
	}
	// Consensus-replicated StateOpStakeSlashEquivocation MUST slash 50% deterministically upon block apply.
	slashOp, err := staking.EncodeSlashEquivocationOp(ev1, ev2)
	if err != nil {
		t.Fatalf("EncodeSlashEquivocationOp: %v", err)
	}
	if _, err := d2.staking.ApplyStateOp(slashOp, 2, d2.pool); err != nil {
		t.Fatalf("ApplyStateOp(StateOpStakeSlashEquivocation): %v", err)
	}
	var postRec *staking.ValidatorRecord
	for _, vr := range d2.staking.List() {
		if vr.ValidatorID == valID2 {
			postRec = vr
			break
		}
	}
	if postRec == nil || postRec.StakeAtomic != preStake/2 || postRec.SlashedCount != 1 {
		t.Fatalf("expected 50%% slash (%d -> %d, SlashedCount=1), got %+v",
			preStake, preStake/2, postRec)
	}
}

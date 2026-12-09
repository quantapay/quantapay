package node

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"pqpay/pkg/consensus"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/storage"
	"pqpay/pkg/zkpool"
)

// TestHotStuffLinearBFT64ValidatorParallelQCAndForgeryRejection verifies Phase 10.1
// multi-core parallel ML-DSA-65 QuorumCert verification at mainnet scale (64 validators,
// 43 quorum votes) and confirms forged, under-quorum, phase-mismatched, and unauthorized QCs
// are strictly rejected.
func TestHotStuffLinearBFT64ValidatorParallelQCAndForgeryRejection(t *testing.T) {
	const numVals = 64
	ids := make([]*pqcrypto.Identity, numVals)
	weights := make(map[pqcrypto.Hash]uint64, numVals)
	for i := 0; i < numVals; i++ {
		id, err := pqcrypto.GenerateIdentity()
		if err != nil {
			t.Fatalf("GenerateIdentity %d: %v", i, err)
		}
		ids[i] = id
		weights[consensus.ValidatorID(id)] = 1000 * monetary.AtomicUnitsPerCoin
	}

	quorum := zkpool.QuorumThreshold(numVals) // 43
	blockDigest := pqcrypto.HashDomain("pqpay.test.block.v1", []byte("height-100-round-0"))

	prevotes := make([]*zkpool.ZKVote, quorum)
	commits := make([]*zkpool.ZKVote, quorum)
	for i := 0; i < quorum; i++ {
		pv, err := zkpool.SignZKPhaseVote(ids[i], 100, 0, zkpool.VotePhasePrevote, blockDigest)
		if err != nil {
			t.Fatalf("SignZKPhaseVote prevote %d: %v", i, err)
		}
		cm, err := zkpool.SignZKPhaseVote(ids[i], 100, 0, zkpool.VotePhaseCommit, blockDigest)
		if err != nil {
			t.Fatalf("SignZKPhaseVote commit %d: %v", i, err)
		}
		prevotes[i] = pv
		commits[i] = cm
	}

	polkaQC := zkpool.BuildZKQuorumCert(100, 0, zkpool.VotePhasePrevote, blockDigest, prevotes)
	start := time.Now()
	if err := zkpool.VerifyZKQuorumCert(polkaQC, weights); err != nil {
		t.Fatalf("64-validator parallel VerifyZKQuorumCert failed: %v", err)
	}
	polkaElapsed := time.Since(start)

	commitQC := zkpool.BuildZKQuorumCert(100, 0, zkpool.VotePhaseCommit, blockDigest, commits)
	startCommit := time.Now()
	if err := zkpool.VerifyZKQuorumCert(commitQC, weights); err != nil {
		t.Fatalf("64-validator parallel CommitQC verification failed: %v", err)
	}
	commitElapsed := time.Since(startCommit)
	t.Logf("64-validator (%d ML-DSA-65 votes) parallel QC verify: PolkaQC=%v | CommitQC=%v",
		quorum, polkaElapsed, commitElapsed)

	// 1. Insufficient quorum (42 of 64 votes) must be rejected.
	underQC := zkpool.BuildZKQuorumCert(100, 0, zkpool.VotePhasePrevote, blockDigest, prevotes[:quorum-1])
	if err := zkpool.VerifyZKQuorumCert(underQC, weights); err == nil {
		t.Fatalf("expected under-quorum (42/64) QC to be rejected")
	}

	// 2. Forged signature (1-bit flip inside vote #21's ML-DSA-65 signature) must be rejected.
	tampered := make([]*zkpool.ZKVote, len(prevotes))
	copy(tampered, prevotes)
	badVote := *prevotes[21]
	badSig := *prevotes[21].Sig
	badSigBytes := append([]byte(nil), prevotes[21].Sig.Sig...)
	badSigBytes[0] ^= 0x01
	badSig.Sig = badSigBytes
	badVote.Sig = &badSig
	tampered[21] = &badVote
	forgedQC := zkpool.BuildZKQuorumCert(100, 0, zkpool.VotePhasePrevote, blockDigest, tampered)
	if err := zkpool.VerifyZKQuorumCert(forgedQC, weights); err == nil {
		t.Fatalf("expected 1-bit tampered ML-DSA-65 vote inside 64-validator QC to be rejected")
	}

	// 3. Unauthorized 65th validator vote must be rejected.
	rogueID, _ := pqcrypto.GenerateIdentity()
	rogueVote, _ := zkpool.SignZKPhaseVote(rogueID, 100, 0, zkpool.VotePhasePrevote, blockDigest)
	withRogue := append([]*zkpool.ZKVote(nil), prevotes[:quorum-1]...)
	withRogue = append(withRogue, rogueVote)
	rogueQC := zkpool.BuildZKQuorumCert(100, 0, zkpool.VotePhasePrevote, blockDigest, withRogue)
	if err := zkpool.VerifyZKQuorumCert(rogueQC, weights); err == nil {
		t.Fatalf("expected QC containing unauthorized validator vote to be rejected")
	}

	// 4. Phase mismatch (commit vote smuggled into prevote QC) must be rejected.
	mixed := append([]*zkpool.ZKVote(nil), prevotes[:quorum-1]...)
	mixed = append(mixed, commits[quorum-1])
	mixedQC := zkpool.BuildZKQuorumCert(100, 0, zkpool.VotePhasePrevote, blockDigest, mixed)
	if err := zkpool.VerifyZKQuorumCert(mixedQC, weights); err == nil {
		t.Fatalf("expected phase-mismatched QC to be rejected")
	}
}

// TestHotStuffLinearBFTFullMeshUnicastAndZeroDuplicateQC spins up a live 4-validator PQ TLS 1.3
// full-mesh cluster and verifies true O(N) linear consensus:
//   - All 4 validators authenticate ML-DSA-65 ValidatorSig and negotiate CapHotStuffLinear.
//   - Followers unicast votes directly to the round leader with ZERO O(N^2) broadcast fallback.
//   - Round leaders fan out PolkaQCs with relayTTL=0 (zero follower QC re-gossip).
//   - /api/status reports hotstuff_linear_bft=true and linear consensus telemetry.
func TestHotStuffLinearBFTFullMeshUnicastAndZeroDuplicateQC(t *testing.T) {
	const numNodes = 4
	dirs := make([]string, numNodes)
	valIDs := make([]string, numNodes)
	for i := 0; i < numNodes; i++ {
		dirs[i] = t.TempDir()
		st, err := storage.Open(dirs[i])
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
	blkInt := 600 * time.Millisecond

	nodes := make([]*Daemon, numNodes)
	for i := 0; i < numNodes; i++ {
		peers := make([]string, 0, i)
		for j := 0; j < i; j++ {
			peers = append(peers, nodes[j].P2PAddr())
		}
		d, err := Start(Config{
			DataDir:        dirs[i],
			P2PListen:      "127.0.0.1:0",
			RPCListen:      "127.0.0.1:0",
			Peers:          peers,
			Validators:     valIDs,
			BlockInterval:  blkInt,
			FastBlockDelay: 150 * time.Millisecond,
			FounderAddr:    founderAddr,
			Policy:         pol,
		})
		if err != nil {
			t.Fatalf("Start node %d: %v", i, err)
		}
		defer d.Stop()
		nodes[i] = d
	}

	// Wait for full mesh handshake (every node sees 3 ML-DSA-65 verified CapHotStuffLinear peers).
	meshWait := time.Now().Add(8 * time.Second)
	for time.Now().Before(meshWait) {
		ready := true
		for _, d := range nodes {
			if d.net.WireStats().HotStuffPeers < numNodes-1 {
				ready = false
				break
			}
		}
		if ready {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	for i, d := range nodes {
		ws := d.net.WireStats()
		if ws.HotStuffPeers != numNodes-1 {
			t.Fatalf("node %d HotStuffPeers=%d, want %d", i, ws.HotStuffPeers, numNodes-1)
		}
	}

	// Wait for at least 6 finalized BFT blocks across all 4 rotating leaders.
	targetH := uint64(6)
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		ok := true
		for _, d := range nodes {
			if d.Pool().Height() < targetH {
				ok = false
				break
			}
		}
		if ok {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	for i, d := range nodes {
		if d.Pool().Height() < targetH {
			t.Fatalf("node %d reached height %d < %d", i, d.Pool().Height(), targetH)
		}
	}

	var totalUnicast, totalFallback, totalQCsSent, totalQCsRecv uint64
	var maxH uint64
	for i, d := range nodes {
		ws := d.net.WireStats()
		h := d.Pool().Height()
		if h > maxH {
			maxH = h
		}
		totalUnicast += ws.UnicastVotesSent
		totalFallback += ws.BroadcastVotesFallback
		totalQCsSent += ws.LinearQCsSent
		totalQCsRecv += ws.LinearQCsRecv
		t.Logf("node %d (h=%d): hotstuff_peers=%d unicast_votes=%d fallback=%d qc_sent=%d qc_recv=%d",
			i, h, ws.HotStuffPeers, ws.UnicastVotesSent, ws.BroadcastVotesFallback, ws.LinearQCsSent, ws.LinearQCsRecv)
	}

	if totalUnicast == 0 {
		t.Fatalf("expected direct HotStuff unicast votes > 0 in full mesh")
	}
	if totalFallback != 0 {
		t.Fatalf("expected ZERO broadcast vote fallbacks in full upgraded mesh, got %d", totalFallback)
	}
	if totalQCsSent == 0 || totalQCsRecv == 0 {
		t.Fatalf("expected leader-aggregated PolkaQC fan-out (sent=%d, recv=%d)", totalQCsSent, totalQCsRecv)
	}
	// In a 4-node full mesh with relayTTL=0, ONLY the round leader sends 3 PolkaQC frames per block
	// (no follower re-gossip!). Allow tiny headroom for in-flight height+1.
	maxExpectedLinearQCs := (maxH + 3) * uint64(numNodes-1)
	if totalQCsSent > maxExpectedLinearQCs {
		t.Fatalf("unexpected QC re-gossip amplification: totalQCsSent=%d > linear bound %d (maxH=%d)",
			totalQCsSent, maxExpectedLinearQCs, maxH)
	}

	// Verify /api/status surfaces HotStuff linear BFT telemetry.
	resp, err := http.Get("http://" + nodes[0].RPCAddr() + "/api/status")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/status failed: err=%v resp=%v", err, resp)
	}
	defer resp.Body.Close()
	var status struct {
		HotStuffLinearBFT bool   `json:"hotstuff_linear_bft"`
		ConsensusMode     string `json:"consensus_mode"`
		WireStats         struct {
			HotStuffLinearEnabled bool   `json:"hotstuff_linear_enabled"`
			HotStuffPeers         int    `json:"hotstuff_peers"`
			UnicastVotesSent      uint64 `json:"unicast_votes_sent"`
		} `json:"p2p_wire_stats"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
		t.Fatalf("decode /api/status: %v", err)
	}
	if !status.HotStuffLinearBFT || !status.WireStats.HotStuffLinearEnabled {
		t.Fatalf("expected hotstuff_linear_bft=true in /api/status: %+v", status)
	}
	if !strings.Contains(status.ConsensusMode, "HotStuff Linear O(N) BFT") {
		t.Fatalf("unexpected consensus_mode %q", status.ConsensusMode)
	}

	// Also verify forged QC is rejected cleanly with (valid=false, relay=false).
	forged := &zkpool.ZKQuorumCert{
		Height:      nodes[0].Pool().Height() + 1,
		Round:       0,
		Phase:       zkpool.VotePhasePrevote,
		BlockDigest: pqcrypto.HashDomain("pqpay.forged", []byte("bad")),
		Votes:       nil,
	}
	if valid, relay := nodes[0].handleRemoteQuorumCert(forged); valid || relay {
		t.Fatalf("expected forged/empty QC to return (false, false), got (%v, %v)", valid, relay)
	}
}

// TestHotStuffLinearBFTPartialMeshStarTopologyAndFailover models Tor/firewalled validators
// in a star topology (nodes 1, 2, 3 connect ONLY to hub node 0 — NOT directly to each other).
// Confirms multi-hop PolkaQC relay (TTL=2) + hybrid unicast/fallback voting achieves full
// liveness across all 4 leaders AND survives killing one validator mid-flight!
func TestHotStuffLinearBFTPartialMeshStarTopologyAndFailover(t *testing.T) {
	const numNodes = 4
	dirs := make([]string, numNodes)
	valIDs := make([]string, numNodes)
	for i := 0; i < numNodes; i++ {
		dirs[i] = t.TempDir()
		st, err := storage.Open(dirs[i])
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
	blkInt := 300 * time.Millisecond

	nodes := make([]*Daemon, numNodes)
	// Node 0 is the hub; nodes 1, 2, 3 ONLY connect to Node 0 (2-hop star topology).
	for i := 0; i < numNodes; i++ {
		var peers []string
		if i > 0 {
			peers = []string{nodes[0].P2PAddr()}
		}
		d, err := Start(Config{
			DataDir:        dirs[i],
			P2PListen:      "127.0.0.1:0",
			RPCListen:      "127.0.0.1:0",
			Peers:          peers,
			Validators:     valIDs,
			BlockInterval:  blkInt,
			FastBlockDelay: 120 * time.Millisecond,
			FounderAddr:    founderAddr,
			Policy:         pol,
		})
		if err != nil {
			t.Fatalf("Start star node %d: %v", i, err)
		}
		defer d.Stop()
		nodes[i] = d
	}

	// Wait for >= 5 finalized blocks across all 4 validators despite non-hub leaders being 2 hops apart.
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		ok := true
		for _, d := range nodes {
			if d.Pool().Height() < 5 {
				ok = false
				break
			}
		}
		if ok {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	for i, d := range nodes {
		if d.Pool().Height() < 5 {
			t.Fatalf("star topology node %d stalled at height %d < 5", i, d.Pool().Height())
		}
	}

	var totalUnicast, totalFallback uint64
	for i, d := range nodes {
		ws := d.net.WireStats()
		totalUnicast += ws.UnicastVotesSent
		totalFallback += ws.BroadcastVotesFallback
		t.Logf("star node %d (h=%d, peers=%d): unicast=%d fallback=%d qc_sent=%d qc_recv=%d",
			i, d.Pool().Height(), ws.HotStuffPeers, ws.UnicastVotesSent, ws.BroadcastVotesFallback, ws.LinearQCsSent, ws.LinearQCsRecv)
	}
	if totalUnicast == 0 || totalFallback == 0 {
		t.Fatalf("expected hybrid unicast (%d) + partial-mesh fallback (%d) both > 0 in star topology",
			totalUnicast, totalFallback)
	}

	// Kill leaf validator node 3 and verify 3/4 quorum keeps finalizing cleanly!
	preKillH := nodes[0].Pool().Height()
	nodes[3].Stop()

	failWait := time.Now().Add(15 * time.Second)
	for time.Now().Before(failWait) {
		if nodes[0].Pool().Height() >= preKillH+3 &&
			nodes[1].Pool().Height() >= preKillH+3 &&
			nodes[2].Pool().Height() >= preKillH+3 {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if nodes[0].Pool().Height() < preKillH+3 || nodes[1].Pool().Height() < preKillH+3 || nodes[2].Pool().Height() < preKillH+3 {
		t.Fatalf("star topology 3/4 failover stalled after stopping node 3 at #%d: h0=%d h1=%d h2=%d",
			preKillH, nodes[0].Pool().Height(), nodes[1].Pool().Height(), nodes[2].Pool().Height())
	}
	t.Logf("Star topology 3/4 failover verified! preKill=#%d -> h0=#%d h1=#%d h2=#%d",
		preKillH, nodes[0].Pool().Height(), nodes[1].Pool().Height(), nodes[2].Pool().Height())
}

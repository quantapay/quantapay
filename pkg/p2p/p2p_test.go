package p2p

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"pqpay/pkg/ledger"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
	"pqpay/pkg/zkpool"
)

func TestPQTLSHandshakeAndDandelionDiffusion(t *testing.T) {
	const count = 4
	nodes := make([]*Node, count)
	var received [count]atomic.Int32

	for i := 0; i < count; i++ {
		id, err := pqcrypto.GenerateIdentity()
		if err != nil {
			t.Fatalf("GenerateIdentity %d: %v", i, err)
		}
		idx := i
		n, err := NewNode(id, "127.0.0.1:0", Handlers{
			OnTx: func(tx *ledger.Transaction, fromStem bool) {
				received[idx].Add(1)
			},
		})
		if err != nil {
			t.Fatalf("NewNode %d: %v", i, err)
		}
		defer n.Close()
		nodes[i] = n
	}

	// Build a connected mesh (ring + chords).
	for i := 0; i < count; i++ {
		for j := i + 1; j < count; j++ {
			if err := nodes[i].Connect(nodes[j].Addr()); err != nil {
				t.Fatalf("connect %d->%d: %v", i, j, err)
			}
		}
	}

	// Verify TLS 1.3 negotiated Post-Quantum ML-KEM hybrid key exchange.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		allConnected := true
		for i := 0; i < count; i++ {
			if nodes[i].PeerCount() < count-1 {
				allConnected = false
				break
			}
		}
		if allConnected {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	for i := 0; i < count; i++ {
		curves := nodes[i].NegotiatedCurves()
		if len(curves) < count-1 {
			t.Fatalf("node %d only connected to %d peers", i, len(curves))
		}
		for _, c := range curves {
			if c != tls.SecP384r1MLKEM1024 && c != tls.X25519MLKEM768 {
				t.Fatalf("expected post-quantum ML-KEM TLS curve, got %v", c)
			}
		}
	}

	// Originate a tx from node 0 via Dandelion++ stem phase and confirm all peers receive it.
	dummyTx := &ledger.Transaction{
		Version:    1,
		AnchorRoot: pqcrypto.HashDomain("dummy.anchor"),
		Fee:        42,
	}
	if err := nodes[0].SubmitTxDandelion(dummyTx); err != nil {
		t.Fatalf("SubmitTxDandelion: %v", err)
	}

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if received[1].Load() == 1 && received[2].Load() == 1 && received[3].Load() == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("Dandelion++ tx did not reach all peers: counts=[%d,%d,%d,%d]",
		received[0].Load(), received[1].Load(), received[2].Load(), received[3].Load())
}

func TestP2PWireRejectsNilTxAndUnsolicitedSyncResp(t *testing.T) {
	idA, _ := pqcrypto.GenerateIdentity()
	idB, _ := pqcrypto.GenerateIdentity()

	var syncBatches atomic.Int32
	var gotBlocks atomic.Int32

	nA, err := NewNode(idA, "127.0.0.1:0", Handlers{
		OnZKSyncBatch: func(_ []*zkpool.ZKBlock, _ bool) {
			syncBatches.Add(1)
		},
		OnZKBlock: func(_ *zkpool.ZKBlock) {
			gotBlocks.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("NewNode A: %v", err)
	}
	defer nA.Close()

	nB, err := NewNode(idB, "127.0.0.1:0", Handlers{})
	if err != nil {
		t.Fatalf("NewNode B: %v", err)
	}
	defer nB.Close()

	if err := nB.Connect(nA.Addr()); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && (nA.PeerCount() == 0 || nB.PeerCount() == 0) {
		time.Sleep(15 * time.Millisecond)
	}
	if nA.PeerCount() == 0 {
		t.Fatal("peers failed to connect")
	}

	// 1. GHSA-366f-2wcp-278v: Unsolicited MsgZKSyncResp without RequestZKSync MUST be rejected.
	respPayload, _ := json.Marshal(&ZKSyncResponse{
		Blocks: []*zkpool.ZKBlock{{Height: 1, ChainID: "quantapay-testnet-1"}},
	})
	nB.broadcastExcept(pqcrypto.Hash{}, &Envelope{Type: MsgZKSyncResp, Payload: respPayload})

	// 2. GHSA-96xr-cr7f-4mj7: MsgZKBlock containing a nil transaction MUST NOT panic or deliver.
	badBlkPayload := []byte(`{"height":2,"txs":[null]}`)
	nB.broadcastExcept(pqcrypto.Hash{}, &Envelope{Type: MsgZKBlock, Payload: badBlkPayload})

	time.Sleep(200 * time.Millisecond)
	if syncBatches.Load() != 0 {
		t.Fatalf("SECURITY FAILURE: node accepted %d unsolicited MsgZKSyncResp batches", syncBatches.Load())
	}
	if gotBlocks.Load() != 0 {
		t.Fatalf("SECURITY FAILURE: node accepted %d MsgZKBlock frames containing nil tx", gotBlocks.Load())
	}
}

func TestP2PPipelinedSyncReqAllowsMatchingResponsesAndRejectsExtra(t *testing.T) {
	idA, _ := pqcrypto.GenerateIdentity()
	idB, _ := pqcrypto.GenerateIdentity()

	var syncBatches atomic.Int32
	nA, err := NewNode(idA, "127.0.0.1:0", Handlers{
		OnZKSyncBatch: func(_ []*zkpool.ZKBlock, _ bool) {
			syncBatches.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("NewNode A: %v", err)
	}
	defer nA.Close()

	nB, err := NewNode(idB, "127.0.0.1:0", Handlers{})
	if err != nil {
		t.Fatalf("NewNode B: %v", err)
	}
	defer nB.Close()

	if err := nB.Connect(nA.Addr()); err != nil {
		t.Fatalf("Connect: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && (nA.PeerCount() == 0 || nB.PeerCount() == 0) {
		time.Sleep(15 * time.Millisecond)
	}
	if nA.PeerCount() == 0 {
		t.Fatal("peers failed to connect")
	}

	const N = 3
	for i := 0; i < N; i++ {
		if err := nA.RequestZKSync(uint64(i)); err != nil {
			t.Fatalf("RequestZKSync %d: %v", i, err)
		}
	}

	respPayload, _ := json.Marshal(&ZKSyncResponse{
		Blocks: []*zkpool.ZKBlock{{Height: 1, ChainID: "quantapay-testnet-1"}},
	})
	for i := 0; i < N; i++ {
		nB.broadcastExcept(pqcrypto.Hash{}, &Envelope{Type: MsgZKSyncResp, Payload: respPayload})
	}

	waitDeadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(waitDeadline) && syncBatches.Load() < N {
		time.Sleep(15 * time.Millisecond)
	}
	if got := syncBatches.Load(); got != N {
		t.Fatalf("expected all %d pipelined MsgZKSyncResp batches to be accepted, got %d", N, got)
	}
	if nA.PeerCount() == 0 {
		t.Fatal("peer was unexpectedly disconnected/banned after matching pipelined sync responses")
	}

	// Unsolicited (N+1)-th response MUST still be rejected.
	nB.broadcastExcept(pqcrypto.Hash{}, &Envelope{Type: MsgZKSyncResp, Payload: respPayload})
	time.Sleep(200 * time.Millisecond)
	if got := syncBatches.Load(); got != N {
		t.Fatalf("SECURITY FAILURE: node accepted unsolicited (N+1)-th MsgZKSyncResp (%d > %d)", got, N)
	}
}

func TestP2PAuditHardeningPreAuthGzipVotesAndCompactBounds(t *testing.T) {
	// 1. readEnvelopeMax MUST reject frames above MaxPeerAuthPayloadBytes before reading body.
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(MaxPeerAuthPayloadBytes+1))
	if _, err := readEnvelopeMax(bytes.NewReader(hdr[:]), MaxPeerAuthPayloadBytes); err == nil {
		t.Fatal("expected pre-auth readEnvelopeMax to reject oversized frame header")
	}

	// 2. decodeEnvelopePayload MUST enforce per-message gunzip ceiling (gzip bomb on MsgZKBlockVote).
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	_, _ = gz.Write(bytes.Repeat([]byte("A"), MaxVotePayloadBytes+1024))
	_ = gz.Close()
	bombEnv := &Envelope{
		Type:      MsgZKBlockVote,
		wireFlags: wireFlagGobGzip,
		Payload:   gzBuf.Bytes(),
	}
	var dstVote zkpool.ZKVote
	if err := decodeEnvelopePayload(bombEnv, &dstVote); err == nil {
		t.Fatal("expected decodeEnvelopePayload to reject gzip bomb exceeding MaxVotePayloadBytes")
	}
	if _, err := (*zkpool.ZKVote)(nil).VoteDigest(), decodeEnvelopePayload(nil, &dstVote); err == nil {
		t.Fatal("expected decodeEnvelopePayload(nil) error")
	}

	// 3. Spin up 2 live nodes over PQ TLS 1.3 to test forged vote / QC / compact block / nil-arg hardening.
	idA, _ := pqcrypto.GenerateIdentity()
	idB, _ := pqcrypto.GenerateIdentity()
	idC, _ := pqcrypto.GenerateIdentity()

	var gotVotes atomic.Int32
	var gotBlocks atomic.Int32
	nA, err := NewNode(idA, "127.0.0.1:0", Handlers{
		OnZKVote:  func(_ *zkpool.ZKVote) { gotVotes.Add(1) },
		OnZKBlock: func(_ *zkpool.ZKBlock) { gotBlocks.Add(1) },
	})
	if err != nil {
		t.Fatalf("NewNode A: %v", err)
	}
	defer nA.Close()
	rlCfg := DefaultRateLimitConfig()
	rlCfg.BanThreshold = 500 // Keep peer connected to inspect InvalidSTARKDrops cleanly across multiple vectors
	rlCfg.BanDuration = time.Minute
	nA.SetRateLimitConfig(rlCfg)

	nB, err := NewNode(idB, "127.0.0.1:0", Handlers{})
	if err != nil {
		t.Fatalf("NewNode B: %v", err)
	}
	defer nB.Close()

	var relayedVotes atomic.Int32
	nC, err := NewNode(idC, "127.0.0.1:0", Handlers{
		OnZKVote: func(_ *zkpool.ZKVote) { relayedVotes.Add(1) },
	})
	if err != nil {
		t.Fatalf("NewNode C: %v", err)
	}
	defer nC.Close()

	if err := nB.Connect(nA.Addr()); err != nil {
		t.Fatalf("Connect B->A: %v", err)
	}
	if err := nC.Connect(nA.Addr()); err != nil {
		t.Fatalf("Connect C->A: %v", err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && nA.PeerCount() < 2 {
		time.Sleep(15 * time.Millisecond)
	}
	if nA.PeerCount() < 2 {
		t.Fatalf("expected A to have 2 peers, got %d", nA.PeerCount())
	}

	// Nil guards on outbound helpers must never panic and must return errors where typed.
	if err := nB.SubmitZKTxDandelion(nil); err == nil {
		t.Fatal("expected error from SubmitZKTxDandelion(nil)")
	}
	if err := nB.BroadcastZKBlock(nil); err == nil {
		t.Fatal("expected error from BroadcastZKBlock(nil)")
	}
	if err := nB.BroadcastZKProposal(nil); err == nil {
		t.Fatal("expected error from BroadcastZKProposal(nil)")
	}
	if err := nB.BroadcastZKVote(nil); err == nil {
		t.Fatal("expected error from BroadcastZKVote(nil)")
	}
	nB.BroadcastZKVoteToLegacyOnly(nil)

	// 4. Forged/unsigned MsgZKBlockVote and MsgZKVoteDirect MUST NOT reach OnZKVote or relay to C.
	unsignedVote, _ := json.Marshal(&zkpool.ZKVote{Height: 1, Round: 0})
	nB.broadcastExcept(pqcrypto.Hash{}, &Envelope{Type: MsgZKBlockVote, Payload: unsignedVote})
	nB.broadcastExcept(pqcrypto.Hash{}, &Envelope{Type: MsgZKVoteDirect, Payload: unsignedVote})

	// Tampered signed vote MUST also be dropped + counted in InvalidSTARKDrops.
	signedVote, err := zkpool.SignZKVote(idB, 1, 0, pqcrypto.Hash{0x11})
	if err != nil {
		t.Fatalf("SignZKVote: %v", err)
	}
	signedVote.Height = 999 // breaks signature
	tamperedVotePayload, _ := json.Marshal(signedVote)
	nB.broadcastExcept(pqcrypto.Hash{}, &Envelope{Type: MsgZKBlockVote, Payload: tamperedVotePayload})

	// 5. ZKQuorumCert with nil vote or > MaxQCVotesPerCert MUST be dropped before OnZKQuorumCert.
	qcNilVote, _ := json.Marshal(&zkpool.ZKQuorumCert{
		Height: 1,
		Votes:  []*zkpool.ZKVote{nil},
	})
	nB.broadcastExcept(pqcrypto.Hash{}, &Envelope{Type: MsgZKQuorumCert, Payload: qcNilVote})

	// 6. Compact block with > MaxBlockAggTxs hashes MUST be dropped without panic or delivery.
	oversizedHashes := make([]pqcrypto.Hash, stark.MaxBlockAggTxs+1)
	cbPayload, _ := json.Marshal(&CompactZKBlock{
		HeaderOnly: &zkpool.ZKBlock{Height: 5},
		TxHashes:   oversizedHashes,
	})
	nB.broadcastExcept(pqcrypto.Hash{}, &Envelope{Type: MsgZKCompactBlock, Payload: cbPayload})

	// CompactBlockTxReq with > MaxBlockAggTxs indices MUST be rejected cleanly.
	txReqPayload, _ := json.Marshal(&CompactBlockTxReq{
		BlockDigest:    pqcrypto.Hash{0x22},
		MissingIndices: make([]uint32, stark.MaxBlockAggTxs+1),
	})
	nB.broadcastExcept(pqcrypto.Hash{}, &Envelope{Type: MsgZKBlockTxReq, Payload: txReqPayload})

	// 7. Wait briefly and verify forged votes dropped & InvalidSTARKDrops >= 3.
	time.Sleep(250 * time.Millisecond)
	if gotVotes.Load() != 0 || relayedVotes.Load() != 0 {
		t.Fatalf("SECURITY FAILURE: forged votes reached handler/relay (gotVotes=%d relayed=%d)", gotVotes.Load(), relayedVotes.Load())
	}
	if gotBlocks.Load() != 0 {
		t.Fatalf("SECURITY FAILURE: malformed compact block delivered (%d)", gotBlocks.Load())
	}
	if gs := nA.GuardStats(); gs.InvalidSTARKDrops < 3 {
		t.Fatalf("expected >= 3 InvalidSTARKDrops for forged votes, got %d", gs.InvalidSTARKDrops)
	}

	// 8. Valid signed MsgZKBlockVote sent twice MUST invoke OnZKVote only once (peekVoteSeen dedup).
	validVote, err := zkpool.SignZKVote(idB, 2, 0, pqcrypto.Hash{0x33})
	if err != nil {
		t.Fatalf("SignZKVote valid: %v", err)
	}
	validVotePayload, _ := json.Marshal(validVote)
	nB.broadcastExcept(pqcrypto.Hash{}, &Envelope{Type: MsgZKBlockVote, Payload: validVotePayload})
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && (gotVotes.Load() < 1 || relayedVotes.Load() < 1) {
		time.Sleep(15 * time.Millisecond)
	}
	if gotVotes.Load() != 1 || relayedVotes.Load() != 1 {
		t.Fatalf("expected 1 valid vote delivery and 1 relay, got votes=%d relayed=%d", gotVotes.Load(), relayedVotes.Load())
	}
	nC.broadcastExcept(pqcrypto.Hash{}, &Envelope{Type: MsgZKBlockVote, Payload: validVotePayload})
	time.Sleep(150 * time.Millisecond)
	if gotVotes.Load() != 1 {
		t.Fatalf("expected duplicate vote to be suppressed before OnZKVote, got count=%d", gotVotes.Load())
	}

	// 9. Concurrent compact block announcements must keep original pc.from & never penalize honest peers.
	cbHdr := &zkpool.ZKBlock{Height: 10, ChainID: "quantapay-testnet-1"}
	txHashA := pqcrypto.Hash{0x44}
	cbDup := &CompactZKBlock{HeaderOnly: cbHdr, TxHashes: []pqcrypto.Hash{txHashA}}
	nA.handleCompactBlock(nB.PeerID(), cbDup, false)
	nA.handleCompactBlock(nC.PeerID(), cbDup, false)
	digest := cbHdr.HeaderDigestWithTxHashes(cbDup.TxHashes)
	nA.compact.mu.Lock()
	origin := nA.compact.pending[pendingCompactKey{digest: digest, isProposal: false}].from
	nA.compact.mu.Unlock()
	if origin != nB.PeerID() {
		t.Fatalf("expected first compact block announcer %s to remain pending origin, got %s", nB.PeerID().Short(), origin.Short())
	}
	beforeC := nA.IsPeerBanned(nC.PeerID())
	nA.handleCompactTxResp(nC.PeerID(), &CompactBlockTxResp{
		BlockDigest: digest,
		Indices:     []uint32{0},
		Txs:         []*zkpool.ZKTransaction{{}},
	})
	if nA.IsPeerBanned(nC.PeerID()) != beforeC {
		t.Fatal("unexpected ban from non-originating CompactBlockTxResp")
	}
	_ = net.IP{}
}

func TestDuplicatePeerDialRecordsAliasInPeerAddrs(t *testing.T) {
	id1, _ := pqcrypto.GenerateIdentity()
	id2, _ := pqcrypto.GenerateIdentity()
	n1, err := NewNode(id1, "127.0.0.1:0", Handlers{})
	if err != nil {
		t.Fatalf("NewNode 1: %v", err)
	}
	defer n1.Close()
	n2, err := NewNode(id2, "127.0.0.1:0", Handlers{})
	if err != nil {
		t.Fatalf("NewNode 2: %v", err)
	}
	defer n2.Close()

	// n2 connects inbound to n1; n1 records n2's ephemeral remote address.
	if err := n2.Connect(n1.Addr()); err != nil {
		t.Fatalf("n2 connect n1: %v", err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && n1.PeerCount() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if n1.PeerCount() == 0 {
		t.Fatal("n1 did not register inbound peer n2")
	}

	// n1 now dials n2 by its distinct listen address (e.g. DNS name in production).
	_, port, err := net.SplitHostPort(n2.Addr())
	if err != nil {
		t.Fatalf("split n2 addr: %v", err)
	}
	alias := "localhost:" + port
	if err := n1.Connect(alias); err != nil {
		t.Fatalf("n1 duplicate connect alias %s: %v", alias, err)
	}

	found := false
	for _, a := range n1.PeerAddrs() {
		if a == alias {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected PeerAddrs() to record alias %q, got %v", alias, n1.PeerAddrs())
	}
}

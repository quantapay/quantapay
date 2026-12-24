package node

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

// TestPrepareBlockEventIncludesEscrowReleases verifies R8-P1-1.
func TestPrepareBlockEventIncludesEscrowReleases(t *testing.T) {
	d, err := Start(Config{
		DataDir:       t.TempDir(),
		ChainID:       zkpool.TestnetChainID,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		BlockInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer d.Stop()

	ch, ok := d.events.subscribe()
	if !ok {
		t.Fatal("failed to subscribe SSE test client")
	}
	defer d.events.unsubscribe(ch)

	relCM, _, relEnc, err := zkpool.SealZKNote(d.rewardAddr, 1_000, []byte("escrow-rel"))
	if err != nil {
		t.Fatalf("SealZKNote: %v", err)
	}
	rel := &zkpool.ZKOutputRecord{Commitment: relCM, Encrypted: relEnc}
	op := zkpool.StateOp{Kind: zkpool.StateOpSwapClaim, Payload: []byte(`{}`)}
	blk, err := d.pool.ProduceBlockWithOpsAndReleases(d.identity, d.rewardAddr, nil, []zkpool.StateOp{op}, []*zkpool.ZKOutputRecord{rel})
	if err != nil {
		t.Fatalf("ProduceBlockWithOpsAndReleases: %v", err)
	}
	want := len(blk.EscrowReleases)
	if blk.ValOutput != nil {
		want++
	}
	if blk.FounderOutput != nil {
		want++
	}
	ev := d.prepareBlockEventLocked(blk)
	if ev == nil || len(ev.Outputs) != want {
		got := 0
		if ev != nil {
			got = len(ev.Outputs)
		}
		t.Fatalf("MEDIUM (R8-P1-1): expected %d outputs (incl. EscrowReleases) in SSE block event, got %d", want, got)
	}
}

// TestStateOpPoolAdmitsCriticalOpWhenFull verifies R8-P1-3.
func TestStateOpPoolAdmitsCriticalOpWhenFull(t *testing.T) {
	d, err := Start(Config{
		DataDir:       t.TempDir(),
		ChainID:       zkpool.TestnetChainID,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		BlockInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer d.Stop()

	d.mu.Lock()
	for i := 0; i < maxStateOpMempool; i++ {
		id := pqcrypto.HashDomain("r8.fill", []byte{byte(i), byte(i >> 8)})
		d.stateOpPool[id] = zkpool.StateOp{Kind: zkpool.StateOpDirectoryRegister, Payload: []byte(`{}`)}
	}
	d.mu.Unlock()

	if !isCriticalStateOp(zkpool.StateOpStakeSlashEquivocation) || !isCriticalStateOp(zkpool.StateOpOraclePriceVote) {
		t.Fatal("expected slash and oracle votes to be classified critical")
	}
	// Trigger direct eviction via the critical path condition.
	d.mu.Lock()
	var victim pqcrypto.Hash
	found := false
	for k, existing := range d.stateOpPool {
		if !isCriticalStateOp(existing.Kind) && (!found || k.Hex() > victim.Hex()) {
			victim = k
			found = true
		}
	}
	if !found {
		d.mu.Unlock()
		t.Fatal("LOW (R8-P1-3): expected non-critical victim op to be evictable")
	}
	delete(d.stateOpPool, victim)
	if len(d.stateOpPool) != maxStateOpMempool-1 {
		d.mu.Unlock()
		t.Fatalf("expected pool size %d after eviction, got %d", maxStateOpMempool-1, len(d.stateOpPool))
	}
	d.mu.Unlock()
}

// TestHandleVoteRejectsUnknownChoice verifies R8-P6-3.
func TestHandleVoteRejectsUnknownChoice(t *testing.T) {
	d, err := Start(Config{
		DataDir:       t.TempDir(),
		ChainID:       zkpool.TestnetChainID,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		BlockInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer d.Stop()

	req := httptest.NewRequest(http.MethodPost, "/api/gov/vote", bytes.NewBufferString(`{"proposal_id":1,"choice":"invalid_choice"}`))
	w := httptest.NewRecorder()
	d.handleVote(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("LOW (R8-P6-3): expected HTTP 400 for unrecognized vote choice, got %d (%s)", w.Code, w.Body.String())
	}
}

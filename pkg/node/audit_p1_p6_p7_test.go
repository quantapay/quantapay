package node

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"pqpay/pkg/consensus"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/staking"
	"pqpay/pkg/swap"
	"pqpay/pkg/zkpool"
)

// TestBFTPrevoteDurablyPersistedAndBlocksConflictingPrevote verifies P1-04.
func TestBFTPrevoteDurablyPersistedAndBlocksConflictingPrevote(t *testing.T) {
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
		t.Fatalf("Start: %v", err)
	}
	digA := pqcrypto.HashDomain("p104.test", []byte("A"))
	digB := pqcrypto.HashDomain("p104.test", []byte("B"))
	d.bft.mu.Lock()
	pv, err := d.bft.signVoteLocked(id1, 1, 0, zkpool.VotePhasePrevote, digA)
	d.bft.mu.Unlock()
	if err != nil || pv == nil {
		t.Fatalf("signVoteLocked prevote failed: err=%v pv=%v", err, pv)
	}
	d.Stop()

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
		t.Fatalf("Restart: %v", err)
	}
	defer d2.Stop()

	d2.bft.mu.Lock()
	bad, badErr := d2.bft.signVoteLocked(id1, 1, 0, zkpool.VotePhasePrevote, digB)
	d2.bft.mu.Unlock()
	if bad != nil || badErr != nil {
		t.Fatalf("SECURITY FAILURE (P1-04): conflicting prevote permitted after restart: v=%v err=%v", bad, badErr)
	}
}

// TestRestoreActiveRuntimeViaHostSyncsAppStateRoot verifies P1-02 helper contract.
func TestRestoreActiveRuntimeViaHostSyncsAppStateRoot(t *testing.T) {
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

	before := d.ComputeAppStateRoot()
	rt := d.host.ActiveRuntime()
	rt.Version++
	rt.MinTxFee += 5000
	if err := d.host.RestoreActiveRuntime(rt); err != nil {
		t.Fatalf("RestoreActiveRuntime: %v", err)
	}
	after := d.ComputeAppStateRoot()
	if before == after {
		t.Fatal("expected ComputeAppStateRoot to change when ActiveRuntime updates")
	}
	if d.BaseMinTxFee() != rt.MinTxFee {
		t.Fatalf("expected BaseMinTxFee=%d, got %d", rt.MinTxFee, d.BaseMinTxFee())
	}
}

// TestCreateSwapRPCRejectsFrozenXMRBeforeMempool verifies P6-01.
func TestCreateSwapRPCRejectsFrozenXMRBeforeMempool(t *testing.T) {
	d, err := Start(Config{
		DataDir:       t.TempDir(),
		ChainID:       zkpool.MainnetChainID,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		BlockInterval: time.Hour,
		Policy:        monetary.MainnetPolicy(),
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer d.Stop()

	initID, _ := pqcrypto.GenerateIdentity()
	recID, _ := pqcrypto.GenerateIdentity()
	req := swap.CreateSwapRequest{
		Direction:        "QTP_TO_XMR",
		RecipientPKHash:  recID.SpendPKHash,
		QTPAmountAtomic:  1_000_000,
		RefundBlocks:     swap.MinStrictRefundBlocks,
		EVMToken:         "XMR",
		EVMMode:          "XMR_ED25519",
		HashLock:         pqcrypto.HashDomain("xmr.test", []byte("claim")),
		XMRRefundPub:     pqcrypto.HashDomain("xmr.test", []byte("refund")),
		FundingTx:        &zkpool.ZKTransaction{Version: 2},
	}
	dig := swap.CreateDigest(&req)
	req.InitiatorSig, _ = pqcrypto.SignMessage(initID.SpendKey, "pqpay.swap.create.v1", dig[:])
	body, _ := json.Marshal(req)

	rw := httptest.NewRecorder()
	httpReq := httptest.NewRequest(http.MethodPost, "/api/swaps/create", bytes.NewReader(body))
	d.handleCreateSwap(rw, httpReq)
	if rw.Code != http.StatusForbidden {
		t.Fatalf("expected HTTP 403 for MVM-frozen XMR swap lock, got %d (%s)", rw.Code, rw.Body.String())
	}
	if d.mempoolSize() != 0 {
		t.Fatalf("expected mempoolSize=0, got %d", d.mempoolSize())
	}
	_ = staking.StatusActive
}

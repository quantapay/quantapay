package node

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"pqpay/pkg/consensus"
	"pqpay/pkg/monetary"
	"pqpay/pkg/oracle"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/subscription"
	"pqpay/pkg/zkpool"
)

// TestProduceBlockNowSyncsWithRemoteBlock verifies R3-P1-1 under -race.
func TestProduceBlockNowSyncsWithRemoteBlock(t *testing.T) {
	v1, _ := pqcrypto.GenerateIdentity()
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

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = d.ProduceBlockNow()
	}()
	go func() {
		defer wg.Done()
		blk, _ := d.pool.BuildCandidateBlockWithOpsAndReleases(v1, zkpool.NewZKWallet(v1).Address(), nil, nil, nil, 0)
		_, _ = d.handleRemoteBlock(blk)
	}()
	wg.Wait()
}

// TestHandleRemoteVotePrunesOldRounds verifies R3-P1-3.
func TestHandleRemoteVotePrunesOldRounds(t *testing.T) {
	v1, _ := pqcrypto.GenerateIdentity()
	v2, _ := pqcrypto.GenerateIdentity()
	v3, _ := pqcrypto.GenerateIdentity()
	d, err := Start(Config{
		DataDir:       t.TempDir(),
		ChainID:       zkpool.TestnetChainID,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validators:    []string{consensus.ValidatorID(v1).Hex(), consensus.ValidatorID(v2).Hex(), consensus.ValidatorID(v3).Hex()},
		BlockInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer d.Stop()

	for r := uint64(0); r < MaxBFTRoundLookahead-2; r++ {
		v, err := zkpool.SignZKPhaseVote(v1, 1, r, zkpool.VotePhasePrevote, pqcrypto.HashDomain("r3.prune", []byte{byte(r)}))
		if err != nil {
			t.Fatalf("SignZKPhaseVote: %v", err)
		}
		d.handleRemoteVote(v)
	}
	d.bft.mu.Lock()
	nPrev := len(d.bft.prevotesByDigest)
	d.bft.mu.Unlock()
	if uint64(nPrev) > MaxBFTRoundHistory+2 {
		t.Fatalf("expected handleRemoteVote to prune old rounds <= %d, got %d (R3-P1-3)", MaxBFTRoundHistory, nPrev)
	}
}

// TestBuildFullPoolSnapshotDefersStrictUpgradeTip verifies R3-P1-4.
func TestBuildFullPoolSnapshotDefersStrictUpgradeTip(t *testing.T) {
	v1, _ := pqcrypto.GenerateIdentity()
	v2, _ := pqcrypto.GenerateIdentity()
	v3, _ := pqcrypto.GenerateIdentity()
	d, err := Start(Config{
		DataDir:       t.TempDir(),
		ChainID:       zkpool.MainnetChainID,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validators:    []string{consensus.ValidatorID(v1).Hex(), consensus.ValidatorID(v2).Hex(), consensus.ValidatorID(v3).Hex()},
		BlockInterval: time.Hour,
		Policy:        monetary.MainnetPolicy(),
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer d.Stop()

	preAux, _ := d.captureAuxSnapshot(false)
	d.persistMu.Lock()
	d.preTipAux = preAux
	d.preTipAuxHeight = d.pool.Height()
	d.persistMu.Unlock()

	nextRT := d.host.ActiveRuntime()
	nextRT.Version++
	if err := d.host.RestoreActiveRuntime(nextRT); err != nil {
		t.Fatalf("RestoreActiveRuntime: %v", err)
	}
	if snap := d.buildFullPoolSnapshot(); snap != nil {
		t.Fatal("expected strict buildFullPoolSnapshot to return nil when runtime upgraded at tip (R3-P1-4)")
	}
}

// TestFaucetClientIPIgnoresCFConnectingIP verifies R3-P6-1.
func TestFaucetClientIPIgnoresCFConnectingIP(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/api/faucet", nil)
	req.RemoteAddr = "127.0.0.1:54321"
	req.Header.Set("CF-Connecting-IP", "1.2.3.4")
	req.Header.Set("X-Forwarded-For", "198.51.100.42")
	got := clientIPFromRequest(req)
	if got != "198.51.100.42" {
		t.Fatalf("expected X-Forwarded-For IP 198.51.100.42 (ignoring spoofed CF-Connecting-IP), got %s (R3-P6-1)", got)
	}
}

// TestOracleAndSubscriptionRPCReturn429WhenStateOpPoolFull verifies R3-P6-2.
func TestOracleAndSubscriptionRPCReturn429WhenStateOpPoolFull(t *testing.T) {
	v1, _ := pqcrypto.GenerateIdentity()
	v2, _ := pqcrypto.GenerateIdentity()
	v3, _ := pqcrypto.GenerateIdentity()
	d, err := Start(Config{
		DataDir:       t.TempDir(),
		ChainID:       zkpool.TestnetChainID,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validators:    []string{consensus.ValidatorID(v1).Hex(), consensus.ValidatorID(v2).Hex(), consensus.ValidatorID(v3).Hex()},
		BlockInterval: time.Hour,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer d.Stop()

	d.mu.Lock()
	for i := 0; i < maxStateOpMempool; i++ {
		id := pqcrypto.HashDomain("r3.fill", []byte{byte(i), byte(i >> 8)})
		// Fill with critical ops so even critical oracle votes cannot evict and MUST return 429 (R3-P6-2 + R8-P1-3).
		d.stateOpPool[id] = zkpool.StateOp{Kind: zkpool.StateOpOraclePriceVote, Payload: id[:]}
	}
	d.mu.Unlock()

	vote, err := oracle.SignPriceVote(v1, d.oracle.EpochForHeight(d.pool.Height()+1), 100*oracle.MicroUSDPerUSD)
	if err != nil {
		t.Fatalf("SignVote: %v", err)
	}
	vBody, _ := json.Marshal(vote)
	rr := httptest.NewRecorder()
	d.handleOracleVote(rr, httptest.NewRequest(http.MethodPost, "/api/oracle/vote", bytes.NewReader(vBody)))
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("expected HTTP 429 from handleOracleVote when stateOpPool full, got %d: %s (R3-P6-2)", rr.Code, rr.Body.String())
	}

	subID, _ := pqcrypto.GenerateIdentity()
	merchID, _ := pqcrypto.GenerateIdentity()
	cReq, err := subscription.SignCreate(subID, &subscription.CreateRequest{
		MerchantPKHash:      merchID.SpendPKHash,
		MerchantAddress:     zkpool.NewZKWallet(merchID).Address().Encode(),
		PlanName:            "Pro",
		Denom:               subscription.DenomQTP,
		MaxQTPPerPullAtomic: 100_000,
		PeriodBlocks:        10,
		FundingMode:         subscription.FundingDeposit,
		SettlementAsset:     "QTP",
		InitialDeposit:      1_000_000,
		Nonce:               1,
	})
	if err != nil {
		t.Fatalf("SignCreate: %v", err)
	}
	cBody, _ := json.Marshal(cReq)
	rr2 := httptest.NewRecorder()
	d.handleCreateSubscription(rr2, httptest.NewRequest(http.MethodPost, "/api/subscriptions/create", bytes.NewReader(cBody)))
	if rr2.Code != http.StatusTooManyRequests {
		t.Fatalf("expected HTTP 429 from handleCreateSubscription when stateOpPool full, got %d: %s (R3-P6-2)", rr2.Code, rr2.Body.String())
	}
}

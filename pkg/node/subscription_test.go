package node

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/oracle"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/subscription"
	"pqpay/pkg/zkpool"
)

func postJSONExpect(t *testing.T, url string, payload any, wantStatus int) []byte {
	t.Helper()
	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal %s: %v", url, err)
	}
	resp, err := http.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	raw, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != wantStatus {
		t.Fatalf("POST %s: got HTTP %d, want %d: %s", url, resp.StatusCode, wantStatus, string(raw))
	}
	return raw
}

func TestSubscriptionBFTConsensusUSDOraclePullYieldTopUpCancelAndRestart(t *testing.T) {
	dirs := []string{t.TempDir(), t.TempDir(), t.TempDir()}
	roster := make([]string, 3)
	for i := 0; i < 3; i++ {
		d, err := Start(Config{
			DataDir:           dirs[i],
			P2PListen:         "127.0.0.1:0",
			RPCListen:         "127.0.0.1:0",
			Validator:         false,
			BlockInterval:     400 * time.Millisecond,
			OracleEpochBlocks: 4,
		})
		if err != nil {
			t.Fatalf("init id %d: %v", i, err)
		}
		roster[i] = d.ValidatorID().Hex()
		d.Stop()
	}

	price500 := 500 * oracle.MicroUSDPerUSD // $500 / QTP
	nodes := make([]*Daemon, 3)
	var err error
	nodes[0], err = Start(Config{
		DataDir:             dirs[0],
		P2PListen:           "127.0.0.1:0",
		RPCListen:           "127.0.0.1:0",
		Validators:          roster,
		BlockInterval:       400 * time.Millisecond,
		OracleEpochBlocks:   4,
		OraclePriceMicroUSD: price500,
	})
	if err != nil {
		t.Fatalf("start node 0: %v", err)
	}
	defer nodes[0].Stop()

	nodes[1], err = Start(Config{
		DataDir:             dirs[1],
		P2PListen:           "127.0.0.1:0",
		RPCListen:           "127.0.0.1:0",
		Peers:               []string{nodes[0].P2PAddr()},
		Validators:          roster,
		BlockInterval:       400 * time.Millisecond,
		OracleEpochBlocks:   4,
		OraclePriceMicroUSD: price500,
	})
	if err != nil {
		t.Fatalf("start node 1: %v", err)
	}
	defer nodes[1].Stop()

	nodes[2], err = Start(Config{
		DataDir:             dirs[2],
		P2PListen:           "127.0.0.1:0",
		RPCListen:           "127.0.0.1:0",
		Peers:               []string{nodes[0].P2PAddr(), nodes[1].P2PAddr()},
		Validators:          roster,
		BlockInterval:       400 * time.Millisecond,
		OracleEpochBlocks:   4,
		OraclePriceMicroUSD: price500,
	})
	if err != nil {
		t.Fatalf("start node 2: %v", err)
	}
	defer func() {
		if nodes[2] != nil {
			nodes[2].Stop()
		}
	}()

	waitFor := func(desc string, fn func() bool) {
		t.Helper()
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			if fn() {
				return
			}
			time.Sleep(120 * time.Millisecond)
		}
		t.Fatalf("timeout waiting for: %s", desc)
	}

	// 1. Wait for 3-validator BFT 2/3 TWAP oracle to converge at $500/QTP.
	waitFor("BFT oracle TWAP convergence at $500/QTP", func() bool {
		for _, n := range nodes {
			if n.oracle.TWAPPriceMicroUSD() != price500 {
				return false
			}
		}
		return true
	})

	// 2. Subscriber creates a $10.00 USD-denominated, YIELD_ONLY, USDC-settled subscription on node 0.
	subscriber, _ := pqcrypto.GenerateIdentity()
	merchant, _ := pqcrypto.GenerateIdentity()
	attacker, _ := pqcrypto.GenerateIdentity()
	merchantAddr := zkpool.NewZKWallet(merchant).Address().Encode()

	createReq, err := subscription.SignCreate(subscriber, &subscription.CreateRequest{
		MerchantPKHash:      merchant.SpendPKHash,
		MerchantAddress:     merchantAddr,
		MerchantLabel:       "@pro-saas",
		PlanName:            "Pro SaaS Monthly ($10)",
		Denom:               subscription.DenomUSD,
		AmountMicroUSD:      10 * oracle.MicroUSDPerUSD, // $10.00
		MaxQTPPerPullAtomic: 10_000_000,                 // 0.10 QTP safety crash cap
		PeriodBlocks:        50,
		FundingMode:         subscription.FundingYieldOnly,
		SettlementAsset:     "USDC",
		InitialDeposit:      5_000_000, // 0.05 QTP initial buffer
		Nonce:               7,
	})
	if err != nil {
		t.Fatalf("SignCreate: %v", err)
	}
	subID := subscription.ComputeSubscriptionID(subscriber.SpendPKHash, merchant.SpendPKHash, 7)

	postJSONExpect(t, "http://"+nodes[0].RPCAddr()+"/api/subscriptions/create", createReq, http.StatusOK)

	// Wait until ALL 3 validators replicate the ACTIVE subscription via BFT consensus!
	waitFor("3-validator subscription creation replication", func() bool {
		for _, n := range nodes {
			rec, ok := n.subscriptions.Get(subID)
			if !ok || rec.Status != subscription.StatusActive || rec.BalanceAtomic != 5_000_000 {
				return false
			}
		}
		return true
	})

	// 3. Adversarial: attacker cannot pull or cancel via RPC!
	badPull, _ := subscription.SignPull(attacker, subID, 1)
	postJSONExpect(t, "http://"+nodes[1].RPCAddr()+"/api/subscriptions/pull", badPull, http.StatusBadRequest)
	badCancel, _ := subscription.SignCancel(attacker, subID)
	postJSONExpect(t, "http://"+nodes[1].RPCAddr()+"/api/subscriptions/cancel", badCancel, http.StatusBadRequest)

	// 4. Merchant executes Cycle #1 pull on node 1 -> exact $10 / $500 = 0.02 QTP (2,000,000 atomic)!
	pullReq, err := subscription.SignPull(merchant, subID, 1)
	if err != nil {
		t.Fatalf("SignPull: %v", err)
	}
	postJSONExpect(t, "http://"+nodes[1].RPCAddr()+"/api/subscriptions/pull", pullReq, http.StatusOK)

	waitFor("3-validator Cycle #1 USD->QTP pull replication", func() bool {
		for _, n := range nodes {
			rec, ok := n.subscriptions.Get(subID)
			if !ok || rec.PullCount != 1 || rec.TotalPulledAtomic != 2_000_000 || rec.BalanceAtomic != 3_000_000 {
				return false
			}
		}
		return true
	})

	// 5. Adversarial: merchant tries to early double-charge Cycle #2 before NextPullHeight -> HTTP 400!
	earlyPull, _ := subscription.SignPull(merchant, subID, 2)
	postJSONExpect(t, "http://"+nodes[0].RPCAddr()+"/api/subscriptions/pull", earlyPull, http.StatusBadRequest)

	// 6. Subscriber routes real staking yield (+0.02 QTP) on node 2 -> replicated to all 3!
	topUpReq, err := subscription.SignTopUp(subscriber, subID, 2_000_000, true, 1)
	if err != nil {
		t.Fatalf("SignTopUp: %v", err)
	}
	postJSONExpect(t, "http://"+nodes[2].RPCAddr()+"/api/subscriptions/topup", topUpReq, http.StatusOK)

	waitFor("3-validator staking yield top-up replication", func() bool {
		for _, n := range nodes {
			rec, ok := n.subscriptions.Get(subID)
			if !ok || rec.BalanceAtomic != 5_000_000 || rec.YieldFundedAtomic != 2_000_000 {
				return false
			}
		}
		return true
	})

	// 7. Verify GET /api/subscriptions returns live USD-to-QTP view and zero-custody metadata.
	lResp, err := http.Get("http://" + nodes[0].RPCAddr() + "/api/subscriptions?subscriber_pk_hash=" + subscriber.SpendPKHash.Hex())
	if err != nil {
		t.Fatalf("GET /api/subscriptions: %v", err)
	}
	defer lResp.Body.Close()
	var listDTO struct {
		Count         int    `json:"count"`
		Custody       string `json:"custody"`
		L2Required    bool   `json:"l2_required"`
		OracleTWAPUSD string `json:"oracle_twap_usd"`
		Subscriptions []struct {
			Status           string `json:"status"`
			NextDueAtomic    uint64 `json:"next_due_atomic"`
			YieldFundedAtomic uint64 `json:"yield_funded_atomic"`
		} `json:"subscriptions"`
	}
	if err := json.NewDecoder(lResp.Body).Decode(&listDTO); err != nil {
		t.Fatalf("decode /api/subscriptions: %v", err)
	}
	if listDTO.Count != 1 || listDTO.Custody != "ZERO_CUSTODY_L1_VAULT" || listDTO.L2Required || listDTO.Subscriptions[0].NextDueAtomic != 2_000_000 {
		t.Fatalf("unexpected /api/subscriptions response: %+v", listDTO)
	}

	// 8. Unconditional 1-click subscriber cancel -> instant remaining 0.05 QTP refund & replicated across all 3!
	cancelReq, err := subscription.SignCancel(subscriber, subID)
	if err != nil {
		t.Fatalf("SignCancel: %v", err)
	}
	postJSONExpect(t, "http://"+nodes[0].RPCAddr()+"/api/subscriptions/cancel", cancelReq, http.StatusOK)

	waitFor("3-validator unconditional cancel replication", func() bool {
		for _, n := range nodes {
			rec, ok := n.subscriptions.Get(subID)
			if !ok || rec.Status != subscription.StatusCanceled || rec.BalanceAtomic != 0 || rec.RefundedAtomic != 5_000_000 {
				return false
			}
		}
		return true
	})

	// 9. Restart node 2 from disk and confirm WAL/checkpoint restores exact canceled + yield-funded record!
	nodes[2].Stop()
	nodes[2] = nil
	restarted, err := Start(Config{
		DataDir:           dirs[2],
		P2PListen:         "127.0.0.1:0",
		RPCListen:         "127.0.0.1:0",
		Peers:             []string{nodes[0].P2PAddr(), nodes[1].P2PAddr()},
		Validators:        roster,
		BlockInterval:     400 * time.Millisecond,
		OracleEpochBlocks: 4,
	})
	if err != nil {
		t.Fatalf("restart node 2: %v", err)
	}
	nodes[2] = restarted
	rec, ok := nodes[2].subscriptions.Get(subID)
	if !ok || rec.Status != subscription.StatusCanceled || rec.TotalPulledAtomic != 2_000_000 || rec.YieldFundedAtomic != 2_000_000 || rec.RefundedAtomic != 5_000_000 {
		t.Fatalf("subscription state not restored after restart: ok=%v rec=%+v", ok, rec)
	}
	t.Logf("Phase 10.5C BFT Subscription E2E verified: $10/cycle @ $500/QTP = %s pulled, %s staking-yield funded, %s refunded on unconditional 1-click cancel",
		monetary.FormatQTP(rec.TotalPulledAtomic), monetary.FormatQTP(rec.YieldFundedAtomic), monetary.FormatQTP(rec.RefundedAtomic))
}

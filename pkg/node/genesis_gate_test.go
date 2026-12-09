package node

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/zkpool"
)

func TestGenesisFairLaunchGateChainIDIsolationAndHTTPRateLimit(t *testing.T) {
	// 1. Future GenesisTimeUnix MUST block premature Block #1 production, then unlock cleanly.
	gateTS := time.Now().Unix() + 2
	mainNode, err := Start(Config{
		DataDir:            t.TempDir(),
		ChainID:            zkpool.MainnetChainID,
		GenesisTimeUnix:    gateTS,
		P2PListen:          "127.0.0.1:0",
		RPCListen:          "127.0.0.1:0",
		Validator:          true,
		BlockInterval:      250 * time.Millisecond,
		Policy:             monetary.MainnetPolicy(),
		RPCRateLimitPerSec: 2.0,
		RPCRateLimitBurst:  3,
	})
	if err != nil {
		t.Fatalf("start mainnet gated node: %v", err)
	}
	defer mainNode.Stop()

	if _, err := mainNode.ProduceBlockNow(); err == nil {
		t.Fatal("SECURITY FAILURE: ProduceBlockNow allowed premature Genesis Block #1 before GenesisTimeUnix")
	}
	if mainNode.Pool().Height() != 0 {
		t.Fatalf("expected height 0 while genesis gate active, got %d", mainNode.Pool().Height())
	}

	// Wait for GenesisTimeUnix + Block #1 production.
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if mainNode.Pool().Height() >= 1 {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if mainNode.Pool().Height() < 1 {
		t.Fatalf("expected Genesis Block #1 after GenesisTimeUnix passed, still height %d", mainNode.Pool().Height())
	}
	blocks := mainNode.Pool().RecentBlocks(5)
	if len(blocks) == 0 || blocks[len(blocks)-1].ChainID != zkpool.MainnetChainID {
		t.Fatalf("expected Mainnet ChainID stamped on Genesis Block #1, got %+v", blocks)
	}

	// 2. Cross-network isolation: a Testnet node attempting to peer with Mainnet MUST be rejected.
	testNode, err := Start(Config{
		DataDir:       t.TempDir(),
		ChainID:       zkpool.TestnetChainID,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validator:     false,
		BlockInterval: 500 * time.Millisecond,
		Policy:        monetary.DevnetFullEconomicsPolicy(),
	})
	if err != nil {
		t.Fatalf("start testnet node: %v", err)
	}
	defer testNode.Stop()

	if err := testNode.net.Connect(mainNode.P2PAddr()); err == nil {
		t.Fatal("SECURITY FAILURE: Testnet daemon peered with Mainnet daemon across ChainID boundary")
	}
	if mainNode.net.PeerCount() != 0 || testNode.net.PeerCount() != 0 {
		t.Fatalf("expected 0 peers after cross-network rejection, got main=%d test=%d",
			mainNode.net.PeerCount(), testNode.net.PeerCount())
	}

	// 3. HTTP RPC per-IP Rate Limiter + /api/status telemetry.
	baseURL := "http://" + mainNode.RPCAddr()
	client := &http.Client{Timeout: 3 * time.Second}

	// Direct loopback request (no X-Forwarded-For) MUST expose chain_id & genesis_time_unix and never be throttled.
	for i := 0; i < 6; i++ {
		resp, err := client.Get(baseURL + "/api/status")
		if err != nil {
			t.Fatalf("loopback status %d: %v", i, err)
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			t.Fatalf("expected direct loopback status 200, got %d", resp.StatusCode)
		}
		if i == 0 {
			var st map[string]any
			if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
				_ = resp.Body.Close()
				t.Fatalf("decode status: %v", err)
			}
			if st["chain_id"] != zkpool.MainnetChainID {
				t.Fatalf("expected chain_id=%q in /api/status, got %v", zkpool.MainnetChainID, st["chain_id"])
			}
			if int64(st["genesis_time_unix"].(float64)) != gateTS {
				t.Fatalf("expected genesis_time_unix=%d in /api/status, got %v", gateTS, st["genesis_time_unix"])
			}
		}
		_ = resp.Body.Close()
	}

	// Simulated external IP via reverse proxy X-Forwarded-For MUST hit 429 after burst=3!
	got429 := false
	for i := 0; i < 8; i++ {
		req, _ := http.NewRequest(http.MethodGet, baseURL+"/api/status", nil)
		req.Header.Set("X-Forwarded-For", "198.51.100.42")
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("proxied req %d: %v", i, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			if resp.Header.Get("Retry-After") == "" {
				t.Fatal("expected Retry-After header on 429 response")
			}
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("SECURITY FAILURE: HTTP RPC per-IP rate limiter did not return 429 Too Many Requests on external flood")
	}

	// Different external IP MUST still succeed immediately (per-IP isolation).
	reqOther, _ := http.NewRequest(http.MethodGet, baseURL+"/api/status", nil)
	reqOther.Header.Set("X-Forwarded-For", "203.0.113.99")
	respOther, err := client.Do(reqOther)
	if err != nil {
		t.Fatalf("other IP request: %v", err)
	}
	_ = respOther.Body.Close()
	if respOther.StatusCode != http.StatusOK {
		t.Fatalf("expected unaffected external IP to get 200, got %d", respOther.StatusCode)
	}

	// /healthz MUST remain exempt even for the throttled IP.
	reqHealth, _ := http.NewRequest(http.MethodGet, baseURL+"/healthz", nil)
	reqHealth.Header.Set("X-Forwarded-For", "198.51.100.42")
	respHealth, err := client.Do(reqHealth)
	if err != nil {
		t.Fatalf("healthz request: %v", err)
	}
	_ = respHealth.Body.Close()
	if respHealth.StatusCode != http.StatusOK {
		t.Fatalf("expected /healthz to stay 200 for throttled IP, got %d", respHealth.StatusCode)
	}
	if st := mainNode.rpcLimiter.Stats(); st.RejectedTotal == 0 {
		t.Fatalf("expected RejectedTotal > 0, got %+v", st)
	}
}

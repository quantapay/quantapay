package node

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/swap"
	"pqpay/pkg/zkpool"
)

func TestPhase6CrossChainHTLCAtomicSwapRPCAndPersistence(t *testing.T) {
	dir := t.TempDir()
	d, err := Start(Config{
		DataDir:                 dir,
		P2PListen:               "127.0.0.1:0",
		RPCListen:               "127.0.0.1:0",
		Validator:               false,
		BlockInterval:           time.Hour,
		Policy:                  monetary.DevnetStreamingPolicy(),
		EnableExperimentalSwaps: true,
	})
	if err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	base := "http://" + d.RPCAddr()

	// Produce 1 initial block so height = 1.
	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("produce block: %v", err)
	}

	alice, _ := pqcrypto.GenerateIdentity()
	bob, _ := pqcrypto.GenerateIdentity()
	bobAddr := zkpool.NewZKWallet(bob).Address().Encode()

	// 1. Alice generates a 32-byte NIST SHA-256 preimage & hashLock (Solidity sha256 compatible).
	preimage, hashLock, err := swap.GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret: %v", err)
	}

	// 2. Alice signs and creates a QTP -> USDC (Base) HTLC via public CORS RPC.
	createReq, err := swap.SignCreateSwap(alice, &swap.CreateSwapRequest{
		Direction:        "QTP_TO_EVM",
		RecipientPKHash:  bob.SpendPKHash,
		RecipientAddress: bobAddr,
		QTPAmountAtomic:  25 * monetary.AtomicUnitsPerCoin,
		HashLock:         hashLock,
		EVMChain:         "Base",
		EVMToken:         "USDC",
		EVMAmount:        "50.00",
		EVMTokenContract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
		RefundBlocks:     4,
		Nonce:            101,
	})
	if err != nil {
		t.Fatalf("SignCreateSwap: %v", err)
	}
	raw, _ := json.Marshal(createReq)
	resp, err := http.Post(base+"/api/swaps/create", "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST /api/swaps/create: %v", err)
	}
	var createRes struct {
		Status string     `json:"status"`
		Swap   *swap.Swap `json:"swap"`
		Error  string     `json:"error"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&createRes)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || createRes.Swap == nil || createRes.Swap.Status != swap.StatusLocked {
		t.Fatalf("unexpected create response: code=%d err=%s status=%s", resp.StatusCode, createRes.Error, createRes.Status)
	}
	if createRes.Swap.Status == "LOCKED" || createRes.Swap.EscrowBacked {
		t.Fatalf("GHSA-w724-mmcx-95fc regression: unescrowed swap reported Status=%q EscrowBacked=%v",
			createRes.Swap.Status, createRes.Swap.EscrowBacked)
	}
	swapID := createRes.Swap.ID

	// 3. Wrong preimage MUST be rejected by OpSHA256 contracts VM.
	badPre := make([]byte, 32)
	badPre[0] = 0x99
	badClaim, _ := swap.SignClaimSwap(bob, swapID, badPre)
	badRaw, _ := json.Marshal(badClaim)
	badResp, err := http.Post(base+"/api/swaps/claim", "application/json", bytes.NewReader(badRaw))
	if err != nil {
		t.Fatalf("POST bad claim: %v", err)
	}
	badResp.Body.Close()
	if badResp.StatusCode == http.StatusOK {
		t.Fatalf("expected OpSHA256 VM to reject wrong preimage")
	}

	// 4. Valid claim reveals exact 0x-prefixed 32-byte preimage on-chain for EVM settlement.
	claimReq, err := swap.SignClaimSwap(bob, swapID, preimage[:])
	if err != nil {
		t.Fatalf("SignClaimSwap: %v", err)
	}
	claimRaw, _ := json.Marshal(claimReq)
	claimResp, err := http.Post(base+"/api/swaps/claim", "application/json", bytes.NewReader(claimRaw))
	if err != nil {
		t.Fatalf("POST /api/swaps/claim: %v", err)
	}
	var claimRes struct {
		Status           string     `json:"status"`
		RevealedPreimage string     `json:"revealed_preimage"`
		VMGas            uint64     `json:"vm_gas"`
		Swap             *swap.Swap `json:"swap"`
	}
	_ = json.NewDecoder(claimResp.Body).Decode(&claimRes)
	claimResp.Body.Close()
	wantPre := "0x" + hex.EncodeToString(preimage[:])
	if claimResp.StatusCode != http.StatusOK || claimRes.RevealedPreimage != wantPre || claimRes.VMGas == 0 {
		t.Fatalf("unexpected claim response: code=%d revealed=%s want=%s gas=%d",
			claimResp.StatusCode, claimRes.RevealedPreimage, wantPre, claimRes.VMGas)
	}
	if claimRes.Status == "swap_claimed" || (claimRes.Swap != nil && claimRes.Swap.Status == "CLAIMED") {
		t.Fatalf("GHSA-w724-mmcx-95fc regression: unescrowed claim reported misleading status=%q", claimRes.Status)
	}

	// 5. Create a second swap (QTP -> USDT on Arbitrum) and verify timelock Refund + restart persistence!
	_, hashLock2, _ := swap.GenerateSecret()
	createReq2, _ := swap.SignCreateSwap(alice, &swap.CreateSwapRequest{
		Direction:       "QTP_TO_EVM",
		RecipientPKHash: bob.SpendPKHash,
		QTPAmountAtomic: 10 * monetary.AtomicUnitsPerCoin,
		HashLock:        hashLock2,
		EVMChain:        "Arbitrum",
		EVMToken:        "USDT",
		EVMAmount:       "20.00",
		RefundBlocks:    4,
		Nonce:           202,
	})
	raw2, _ := json.Marshal(createReq2)
	resp2, err := http.Post(base+"/api/swaps/create", "application/json", bytes.NewReader(raw2))
	if err != nil {
		t.Fatalf("POST second swap: %v", err)
	}
	var createRes2 struct {
		Swap *swap.Swap `json:"swap"`
	}
	_ = json.NewDecoder(resp2.Body).Decode(&createRes2)
	resp2.Body.Close()
	swap2 := createRes2.Swap

	// Early refund before RefundHeight must fail!
	earlyRefund, _ := swap.SignRefundSwap(alice, swap2.ID, swap2.RefundHeight)
	earlyRaw, _ := json.Marshal(earlyRefund)
	earlyResp, _ := http.Post(base+"/api/swaps/refund", "application/json", bytes.NewReader(earlyRaw))
	earlyResp.Body.Close()
	if earlyResp.StatusCode == http.StatusOK {
		t.Fatalf("expected timelock VM to reject early refund")
	}

	// Restart daemon from disk and confirm both swaps persisted across reboot!
	d.Stop()
	d2, err := Start(Config{
		DataDir:                 dir,
		P2PListen:               "127.0.0.1:0",
		RPCListen:               "127.0.0.1:0",
		Validator:               false,
		BlockInterval:           time.Hour,
		Policy:                  monetary.DevnetStreamingPolicy(),
		EnableExperimentalSwaps: true,
	})
	if err != nil {
		t.Fatalf("restart daemon: %v", err)
	}
	defer d2.Stop()
	base2 := "http://" + d2.RPCAddr()

	// Advance 4 blocks so height >= swap2.RefundHeight.
	for i := 0; i < 4; i++ {
		if _, err := d2.ProduceBlockNow(); err != nil {
			t.Fatalf("advance block %d: %v", i, err)
		}
	}

	// Refund now succeeds via OpCheckLockTime!
	refundResp, err := http.Post(base2+"/api/swaps/refund", "application/json", bytes.NewReader(earlyRaw))
	if err != nil {
		t.Fatalf("POST /api/swaps/refund: %v", err)
	}
	var refundRes struct {
		Status string     `json:"status"`
		Swap   *swap.Swap `json:"swap"`
	}
	_ = json.NewDecoder(refundResp.Body).Decode(&refundRes)
	refundResp.Body.Close()
	if refundResp.StatusCode != http.StatusOK || refundRes.Swap == nil || refundRes.Swap.Status != swap.StatusRefunded {
		t.Fatalf("expected refund success after timelock, got code=%d status=%s", refundResp.StatusCode, refundRes.Status)
	}

	// Verify GET /api/swaps and GET /api/status report both persisted swaps!
	listResp, err := http.Get(base2 + "/api/swaps")
	if err != nil {
		t.Fatalf("GET /api/swaps: %v", err)
	}
	var listRes struct {
		Count int          `json:"count"`
		Swaps []*swap.Swap `json:"swaps"`
	}
	_ = json.NewDecoder(listResp.Body).Decode(&listRes)
	listResp.Body.Close()
	if listRes.Count != 2 {
		t.Fatalf("expected 2 persisted swaps after reboot, got %d", listRes.Count)
	}

	stResp, err := http.Get(base2 + "/api/status")
	if err != nil {
		t.Fatalf("GET /api/status: %v", err)
	}
	var st map[string]any
	_ = json.NewDecoder(stResp.Body).Decode(&st)
	stResp.Body.Close()
	if int(st["swap_count"].(float64)) != 2 {
		t.Fatalf("expected swap_count=2 in /api/status, got %v", st["swap_count"])
	}
}

func TestExperimentalSwapsDisabledByDefaultAndMainnetRejected(t *testing.T) {
	// Default Config must return HTTP 501 for mutating unescrowed swap endpoints.
	dDefault, err := Start(Config{
		DataDir:       t.TempDir(),
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		BlockInterval: time.Hour,
		Policy:        monetary.DevnetStreamingPolicy(),
	})
	if err != nil {
		t.Fatalf("start default daemon: %v", err)
	}
	defer dDefault.Stop()

	// Even if explicitly enabled, MainnetChainID must forcibly disable experimental unescrowed swaps.
	dMainnet, err := Start(Config{
		DataDir:                 t.TempDir(),
		ChainID:                 zkpool.MainnetChainID,
		P2PListen:               "127.0.0.1:0",
		RPCListen:               "127.0.0.1:0",
		BlockInterval:           time.Hour,
		Policy:                  monetary.MainnetPolicy(),
		EnableExperimentalSwaps: true,
	})
	if err != nil {
		t.Fatalf("start mainnet daemon: %v", err)
	}
	defer dMainnet.Stop()

	for _, base := range []string{"http://" + dDefault.RPCAddr(), "http://" + dMainnet.RPCAddr()} {
		for _, ep := range []string{"/api/swaps/create", "/api/swaps/claim", "/api/swaps/refund", "/api/swaps/punish"} {
			resp, err := http.Post(base+ep, "application/json", bytes.NewReader([]byte(`{}`)))
			if err != nil {
				t.Fatalf("POST %s%s: %v", base, ep, err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusNotImplemented {
				t.Fatalf("expected 501 Not Implemented for %s%s, got %d", base, ep, resp.StatusCode)
			}
		}
	}
}

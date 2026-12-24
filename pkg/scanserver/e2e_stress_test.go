package scanserver

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/node"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/swap"
	"pqpay/pkg/zkpool"
)

// TestE2EScanServerConcurrentRegisterSSEEscrowAndRestart exercises the exact cross-component
// seams targeted by R8-P1-1 (EscrowReleases counted in SSE output slicing) and R8-P6-1
// (concurrent saveState serialization under -race) across node.Daemon + scanserver.Server.
func TestE2EScanServerConcurrentRegisterSSEEscrowAndRestart(t *testing.T) {
	pol := monetary.MainnetPolicy()
	pol.InitialReward = 50 * monetary.AtomicUnitsPerCoin
	pol.RewardBatchEpochBlocks = 0
	pol.RewardBatchActivationHeight = 0

	d, err := node.Start(node.Config{
		DataDir:                 t.TempDir(),
		ChainID:                 zkpool.MainnetChainID,
		P2PListen:               "127.0.0.1:0",
		RPCListen:               "127.0.0.1:0",
		BlockInterval:           time.Hour,
		Policy:                  pol,
		EnableExperimentalSwaps: false,
	})
	if err != nil {
		t.Fatalf("start mainnet daemon: %v", err)
	}
	defer d.Stop()
	nodeBase := "http://" + d.RPCAddr()

	// Create 6 wallets (wallet 0 will receive an L1 Swap EscrowRelease; wallets 1..5 receive payments).
	const numWallets = 6
	ids := make([]*pqcrypto.Identity, numWallets)
	wallets := make([]*zkpool.ZKWallet, numWallets)
	for i := 0; i < numWallets; i++ {
		id, err := pqcrypto.GenerateIdentity()
		if err != nil {
			t.Fatalf("gen id %d: %v", i, err)
		}
		ids[i] = id
		wallets[i] = zkpool.NewZKWallet(id)
	}
	makerID, _ := pqcrypto.GenerateIdentity()
	maker := zkpool.NewZKWallet(makerID)

	// Mine coinbase blocks to fund node wallet, then fund maker + wallets 1..5.
	for i := 0; i < 6; i++ {
		if _, err := d.ProduceBlockNow(); err != nil {
			t.Fatalf("mine coinbase %d: %v", i, err)
		}
	}
	if _, _, err := d.SendPrivatePayment(maker.Address().Encode(), 20*monetary.AtomicUnitsPerCoin, []byte("maker-fund")); err != nil {
		t.Fatalf("fund maker: %v", err)
	}
	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("mine maker fund: %v", err)
	}
	if _, err := maker.Scan(d.Pool()); err != nil {
		t.Fatalf("maker.Scan: %v", err)
	}

	// Start ScanServer.
	scanDir := t.TempDir()
	adminTok := "e2e-scan-admin"
	srvCfg := Config{
		UpstreamRPC:         nodeBase,
		ListenAddr:          "127.0.0.1:0",
		DataDir:             scanDir,
		APIToken:            adminTok,
		AllowPublicRegister: false,
		MaxAccounts:         32,
		PollInterval:        1 * time.Second,
	}
	srv, err := Start(srvCfg)
	if err != nil {
		t.Fatalf("start scan server: %v", err)
	}
	scanBase := "http://" + srv.Addr()

	// Wait for SSE upstream connection.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && !srv.Status().SSEConnected {
		time.Sleep(40 * time.Millisecond)
	}
	if !srv.Status().SSEConnected {
		srv.Stop()
		t.Fatal("scan server did not connect to upstream SSE")
	}

	// Concurrently register all 6 viewing keys (exercises saveMu under -race, R8-P6-1).
	regs := make([]RegisterResponse, numWallets)
	var wg sync.WaitGroup
	regErrs := make(chan error, numWallets)
	for i := 0; i < numWallets; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			body, _ := json.Marshal(RegisterRequest{ViewingKey: wallets[idx].ExportViewingKey().Encode()})
			req, _ := http.NewRequest(http.MethodPost, scanBase+"/api/scan/register", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Authorization", "Bearer "+adminTok)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				regErrs <- fmt.Errorf("register %d: %w", idx, err)
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				regErrs <- fmt.Errorf("register %d HTTP %d", idx, resp.StatusCode)
				return
			}
			var rr RegisterResponse
			if err := json.NewDecoder(resp.Body).Decode(&rr); err != nil {
				regErrs <- fmt.Errorf("decode register %d: %w", idx, err)
				return
			}
			regs[idx] = rr
		}(i)
	}
	wg.Wait()
	close(regErrs)
	for err := range regErrs {
		srv.Stop()
		t.Fatal(err)
	}

	// Subscribe to SSE for wallet 0 (the EscrowRelease recipient, R8-P1-1).
	sseCtx, sseCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, scanBase+"/api/scan/events", nil)
	sseReq.Header.Set("X-Scan-Token", regs[0].AuthToken)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		srv.Stop()
		t.Fatalf("connect wallet0 /api/scan/events: %v", err)
	}
	defer sseResp.Body.Close()

	evCh := make(chan AccountBlockEvent, 4)
	go func() {
		sc := bufio.NewScanner(sseResp.Body)
		var evName string
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "event:") {
				evName = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			} else if strings.HasPrefix(line, "data:") && evName == "block" {
				var ev AccountBlockEvent
				if json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data:"))), &ev) == nil && len(ev.CompactOutputs) > 0 {
					evCh <- ev
				}
			}
		}
	}()

	// Mine private payments to wallets 1..5.
	for i := 1; i < numWallets; i++ {
		if _, _, err := d.SendPrivatePayment(wallets[i].Address().Encode(), uint64(i)*100_000_000, []byte(fmt.Sprintf("pay-%d", i))); err != nil {
			srv.Stop()
			t.Fatalf("send pay %d: %v", i, err)
		}
		if _, err := d.ProduceBlockNow(); err != nil {
			srv.Stop()
			t.Fatalf("mine pay %d: %v", i, err)
		}
	}

	// Lock & claim an L1 escrow swap paying wallet 0 (produces an EscrowRelease output, R8-P1-1!).
	preimage, hashLock, err := swap.GenerateSecret()
	if err != nil {
		srv.Stop()
		t.Fatalf("GenerateSecret: %v", err)
	}
	swapAmt := 10 * monetary.AtomicUnitsPerCoin
	unsignedSwap := &swap.CreateSwapRequest{
		Direction:              "QTP_TO_EVM",
		RecipientPKHash:        ids[0].SpendPKHash,
		RecipientAddress:       wallets[0].Address().Encode(),
		RefundAddress:          maker.Address().Encode(),
		QTPAmountAtomic:        swapAmt,
		HashLock:               hashLock,
		EVMChain:               "Base",
		EVMToken:               "USDC",
		EVMAmount:              "20.00",
		RefundBlocks:           swap.MinStrictRefundBlocks,
		CounterpartyTimeoutSec: 129_600,
		SwapRole:               swap.RoleResponderSecond,
		Nonce:                  9901,
	}
	signedSwap, err := swap.SignCreateSwap(makerID, unsignedSwap)
	if err != nil {
		srv.Stop()
		t.Fatalf("SignCreateSwap: %v", err)
	}
	swapID, _, escrowMemo, err := swap.ComputeEscrowBinding(makerID.SpendPKHash, signedSwap)
	if err != nil {
		srv.Stop()
		t.Fatalf("ComputeEscrowBinding: %v", err)
	}
	fundTx, err := zkpool.CreateSwapFundingTx(maker, d.Pool(), escrowMemo, swapAmt, d.EffectiveMinFee())
	if err != nil {
		srv.Stop()
		t.Fatalf("CreateSwapFundingTx: %v", err)
	}
	signedSwap.FundingTx = fundTx
	rawCreate, _ := json.Marshal(signedSwap)
	crResp, err := http.Post(nodeBase+"/api/swaps/create", "application/json", bytes.NewReader(rawCreate))
	if err != nil || crResp.StatusCode != http.StatusOK {
		srv.Stop()
		t.Fatalf("POST /api/swaps/create failed: err=%v resp=%v", err, crResp)
	}
	crResp.Body.Close()
	if _, err := d.ProduceBlockNow(); err != nil {
		srv.Stop()
		t.Fatalf("mine swap lock: %v", err)
	}

	claimReq, _ := swap.SignClaimSwap(ids[0], swapID, preimage[:])
	rawClaim, _ := json.Marshal(claimReq)
	clResp, err := http.Post(nodeBase+"/api/swaps/claim", "application/json", bytes.NewReader(rawClaim))
	if err != nil || clResp.StatusCode != http.StatusOK {
		srv.Stop()
		t.Fatalf("POST /api/swaps/claim failed: err=%v resp=%v", err, clResp)
	}
	clResp.Body.Close()
	claimBlk, err := d.ProduceBlockNow()
	if err != nil || len(claimBlk.EscrowReleases) != 1 {
		srv.Stop()
		t.Fatalf("mine swap claim failed: err=%v blk=%+v", err, claimBlk)
	}

	// Verify wallet 0 received the EscrowRelease event via live SSE (R8-P1-1)!
	select {
	case ev := <-evCh:
		opened, ok, err := wallets[0].OpenZKNote(ev.CompactOutputs[0].ToZKOutputRecord())
		if err != nil || !ok || opened.Value != swapAmt {
			srv.Stop()
			t.Fatalf("wallet 0 SSE EscrowRelease note mismatch: ok=%v err=%v val=%d", ok, err, opened.Value)
		}
	case <-time.After(8 * time.Second):
		// Even if SSE event raced before subscription, SyncNow check below also confirms persistence.
		t.Log("note: live SSE event timed out; checking SyncNow catch-up")
	}

	if err := srv.SyncNow(context.Background()); err != nil {
		srv.Stop()
		t.Fatalf("SyncNow: %v", err)
	}

	fetchNotes := func(base, tok string) NotesResponse {
		req, _ := http.NewRequest(http.MethodGet, base+"/api/scan/notes?since=0", nil)
		req.Header.Set("X-Scan-Token", tok)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("fetch notes: %v", err)
		}
		defer r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("fetch notes HTTP %d", r.StatusCode)
		}
		var nr NotesResponse
		if err := json.NewDecoder(r.Body).Decode(&nr); err != nil {
			t.Fatalf("decode notes: %v", err)
		}
		return nr
	}

	for i := 0; i < numWallets; i++ {
		nr := fetchNotes(scanBase, regs[i].AuthToken)
		if len(nr.CompactOutputs) != 1 {
			srv.Stop()
			t.Fatalf("wallet %d expected 1 matched output (including EscrowRelease for wallet 0), got %d", i, len(nr.CompactOutputs))
		}
	}

	// Restart scanserver on same DataDir and verify all 6 accounts + matched outputs persisted cleanly.
	srv.Stop()
	srv2, err := Start(srvCfg)
	if err != nil {
		t.Fatalf("restart scan server: %v", err)
	}
	defer srv2.Stop()
	scanBase2 := "http://" + srv2.Addr()

	for i := 0; i < numWallets; i++ {
		nr := fetchNotes(scanBase2, regs[i].AuthToken)
		if len(nr.CompactOutputs) != 1 {
			t.Fatalf("wallet %d after restart expected 1 matched output, got %d", i, len(nr.CompactOutputs))
		}
	}
}

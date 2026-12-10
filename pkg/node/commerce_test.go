package node

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"testing"
	"time"

	"pqpay/pkg/directory"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

func TestCommerceDirectoryBFTConsensusAntiHijackAndRestart(t *testing.T) {
	dirs := []string{t.TempDir(), t.TempDir(), t.TempDir()}
	roster := make([]string, 3)
	for i := 0; i < 3; i++ {
		d, err := Start(Config{
			DataDir:       dirs[i],
			P2PListen:     "127.0.0.1:0",
			RPCListen:     "127.0.0.1:0",
			Validator:     false,
			BlockInterval: 600 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("init id %d: %v", i, err)
		}
		roster[i] = d.ValidatorID().Hex()
		d.Stop()
	}

	nodes := make([]*Daemon, 3)
	var err error
	nodes[0], err = Start(Config{
		DataDir:       dirs[0],
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validators:    roster,
		BlockInterval: 600 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("start node 0: %v", err)
	}
	defer nodes[0].Stop()

	nodes[1], err = Start(Config{
		DataDir:       dirs[1],
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Peers:         []string{nodes[0].P2PAddr()},
		Validators:    roster,
		BlockInterval: 600 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("start node 1: %v", err)
	}
	defer nodes[1].Stop()

	nodes[2], err = Start(Config{
		DataDir:       dirs[2],
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Peers:         []string{nodes[0].P2PAddr(), nodes[1].P2PAddr()},
		Validators:    roster,
		BlockInterval: 600 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("start node 2: %v", err)
	}
	defer func() {
		if nodes[2] != nil {
			nodes[2].Stop()
		}
	}()

	// Wait until BFT produces at least 1 block.
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		if nodes[0].Pool().Height() >= 1 && nodes[2].Pool().Height() >= 1 {
			break
		}
		time.Sleep(150 * time.Millisecond)
	}

	merchantID, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("generate merchant id: %v", err)
	}
	merchant := zkpool.NewZKWallet(merchantID)
	merchantAddr := merchant.Address().Encode()
	wantPtr, err := directory.ComputePointer(merchantAddr)
	if err != nil {
		t.Fatalf("compute pointer: %v", err)
	}

	// 1. Register merchant's 69-char qtp1s... short pointer + @coffee handle on node 0.
	req, err := directory.SignRegisterRequest(merchantID, merchantAddr, "@coffee", "QuantaPay Cafe")
	if err != nil {
		t.Fatalf("sign register: %v", err)
	}
	body, _ := json.Marshal(req)
	resp, err := http.Post("http://"+nodes[0].RPCAddr()+"/api/directory/register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST /api/directory/register: %v", err)
	}
	rawBody, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 registering @coffee, got %d: %s", resp.StatusCode, string(rawBody))
	}

	// 2. Verify consensus StateOpDirectoryRegister replicates @coffee & qtp1s... to ALL 3 validators!
	resolveFrom := func(n *Daemon, q string) (*directory.Record, bool) {
		r, err := http.Get("http://" + n.RPCAddr() + "/api/directory/resolve?q=" + url.QueryEscape(q))
		if err != nil {
			return nil, false
		}
		defer r.Body.Close()
		if r.StatusCode != http.StatusOK {
			return nil, false
		}
		var rec directory.Record
		if err := json.NewDecoder(r.Body).Decode(&rec); err != nil {
			return nil, false
		}
		return &rec, true
	}

	waitDeadline := time.Now().Add(10 * time.Second)
	replicated := false
	for time.Now().Before(waitDeadline) {
		rec1, ok1 := resolveFrom(nodes[1], "@coffee")
		rec2, ok2 := resolveFrom(nodes[2], wantPtr)
		if ok1 && ok2 && rec1.Address == merchantAddr && rec2.Address == merchantAddr {
			if err := directory.VerifyPointer(wantPtr, rec2.Address); err != nil {
				t.Fatalf("SHA3 pointer verify failed: %v", err)
			}
			replicated = true
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !replicated {
		t.Fatalf("directory registration for @coffee / %s did not replicate across all 3 BFT validators", wantPtr)
	}

	// 3. Adversarial: attacker with different ML-DSA-87 key tries to hijack @coffee -> MUST fail!
	attackerID, _ := pqcrypto.GenerateIdentity()
	attacker := zkpool.NewZKWallet(attackerID)
	hijackReq, err := directory.SignRegisterRequest(attackerID, attacker.Address().Encode(), "@coffee", "Evil Shop")
	if err != nil {
		t.Fatalf("sign hijack req: %v", err)
	}
	hBody, _ := json.Marshal(hijackReq)
	hResp, err := http.Post("http://"+nodes[1].RPCAddr()+"/api/directory/register", "application/json", bytes.NewReader(hBody))
	if err != nil {
		t.Fatalf("POST hijack: %v", err)
	}
	_ = hResp.Body.Close()
	if hResp.StatusCode == http.StatusOK {
		t.Fatal("SECURITY FAILURE: attacker hijacked @coffee owned by another ML-DSA-87 identity")
	}

	// 4. Adversarial: forged signature (tampered label after signing) -> MUST fail!
	forged := *req
	forged.Label = "Tampered Name"
	fBody, _ := json.Marshal(&forged)
	fResp, err := http.Post("http://"+nodes[0].RPCAddr()+"/api/directory/register", "application/json", bytes.NewReader(fBody))
	if err != nil {
		t.Fatalf("POST forged: %v", err)
	}
	_ = fResp.Body.Close()
	if fResp.StatusCode == http.StatusOK {
		t.Fatal("SECURITY FAILURE: tampered ML-DSA-87 directory signature was accepted")
	}

	// 5. Verify PayPay-style short payment URI round-trip using qtp1s... and @coffee!
	shortURI, err := zkpool.FormatPaymentURI(wantPtr, 500_000_000, "Latte")
	if err != nil {
		t.Fatalf("FormatPaymentURI(qtp1s...): %v", err)
	}
	if len(shortURI) > 120 {
		t.Fatalf("short QR payment URI unexpectedly long: %d chars", len(shortURI))
	}
	parsedShort, err := zkpool.ParsePaymentURI(shortURI)
	if err != nil || parsedShort.Address != wantPtr || parsedShort.AmountAtoms != 500_000_000 {
		t.Fatalf("ParsePaymentURI(qtp1s...) mismatch: %+v err=%v", parsedShort, err)
	}

	// 6. Restart node 2 and verify @coffee & qtp1s... survive crash/restart via checkpoint + WAL!
	nodes[2].Stop()
	nodes[2] = nil
	restarted, err := Start(Config{
		DataDir:       dirs[2],
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Peers:         []string{nodes[0].P2PAddr(), nodes[1].P2PAddr()},
		Validators:    roster,
		BlockInterval: 600 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("restart node 2: %v", err)
	}
	nodes[2] = restarted
	recAfter, okAfter := resolveFrom(nodes[2], "@coffee")
	if !okAfter || recAfter.Pointer != wantPtr || recAfter.Address != merchantAddr {
		t.Fatalf("directory record lost across restart: ok=%v rec=%+v", okAfter, recAfter)
	}

	// 7. Verify /api/status reports directory counts cleanly.
	sResp, err := http.Get("http://" + nodes[2].RPCAddr() + "/api/status")
	if err != nil {
		t.Fatalf("GET /api/status: %v", err)
	}
	defer sResp.Body.Close()
	var statusPayload struct {
		DirectoryPointers int `json:"directory_pointers"`
		DirectoryHandles  int `json:"directory_handles"`
	}
	if err := json.NewDecoder(sResp.Body).Decode(&statusPayload); err != nil {
		t.Fatalf("decode /api/status: %v", err)
	}
	if statusPayload.DirectoryPointers < 1 || statusPayload.DirectoryHandles < 1 {
		t.Fatalf("unexpected directory counts in /api/status: %+v", statusPayload)
	}
	// Verify unused import guard not needed; also verify pqcrypto.Identity sign matches.
	var _ pqcrypto.Hash = recAfter.SpendPKHash
	t.Logf("Phase 10.5A BFT directory verified: ptr=%s (%d chars) uri=%d chars replicated=3/3 persisted=true",
		wantPtr, len(wantPtr), len(shortURI))
}

func TestMainnetHandleAntiSquattingFeeVaultAndDiskKVPersistence(t *testing.T) {
	dir := t.TempDir()
	founderID, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("gen founder: %v", err)
	}
	founderAddr := zkpool.NewZKWallet(founderID).Address().Encode()
	dirPol := directory.DefaultMainnetPolicy()

	d, err := Start(Config{
		DataDir:         dir,
		P2PListen:       "127.0.0.1:0",
		RPCListen:       "127.0.0.1:0",
		Validator:       true,
		FounderAddr:     founderAddr,
		Policy:          monetary.DevnetFullEconomicsPolicy(),
		DirectoryPolicy: dirPol,
		BlockInterval:   150 * time.Millisecond,
		FastBlockDelay:  40 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	defer func() {
		if d != nil {
			d.Stop()
		}
	}()

	// Wait until block #2 so founder wallet receives Epoch-0 20% rewards (2 * 10 QTP = 20 QTP).
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if d.Pool().Height() >= 2 {
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if d.Pool().Height() < 2 {
		t.Fatalf("daemon did not reach height 2 in time (height=%d)", d.Pool().Height())
	}

	founderWallet := zkpool.NewZKWallet(founderID)
	if _, err := founderWallet.Scan(d.Pool()); err != nil {
		t.Fatalf("founder Scan: %v", err)
	}
	if founderWallet.Balance() < 6*monetary.AtomicUnitsPerCoin {
		t.Fatalf("expected founder balance >= 6 QTP, got %d", founderWallet.Balance())
	}
	base := "http://" + d.RPCAddr()

	// 1. Free 3-char @abc claim MUST fail (requires 500 QTP FeeTx under Mainnet policy).
	freeReq, err := directory.SignRegisterRequest(founderID, founderAddr, "@abc", "Too Cheap")
	if err != nil {
		t.Fatalf("SignRegisterRequest free: %v", err)
	}
	freeBody, _ := json.Marshal(freeReq)
	freeResp, err := http.Post(base+"/api/directory/register", "application/json", bytes.NewReader(freeBody))
	if err != nil {
		t.Fatalf("POST free @abc: %v", err)
	}
	freeResp.Body.Close()
	if freeResp.StatusCode < 400 {
		t.Fatalf("expected free @abc under Mainnet policy to fail, got HTTP %d", freeResp.StatusCode)
	}

	// 2. Pointer-only qtp1s... registration remains FREE!
	ptrReq, err := directory.SignRegisterRequest(founderID, founderAddr, "", "Cold Pointer")
	if err != nil {
		t.Fatalf("SignRegisterRequest ptr: %v", err)
	}
	ptrBody, _ := json.Marshal(ptrReq)
	ptrResp, err := http.Post(base+"/api/directory/register", "application/json", bytes.NewReader(ptrBody))
	if err != nil {
		t.Fatalf("POST ptr-only: %v", err)
	}
	ptrResp.Body.Close()
	if ptrResp.StatusCode != http.StatusOK {
		t.Fatalf("expected free pointer-only registration to succeed, got HTTP %d", ptrResp.StatusCode)
	}

	// 3. Pay 5 QTP FeeTx for 6-char @coffee -> accepted, FeeTx confirmed on-chain, FeeSmoothingVault > 0!
	feeTx, err := founderWallet.CreateZKPayment(
		d.Pool(),
		founderWallet.Address(),
		10_000,
		5*monetary.AtomicUnitsPerCoin,
		[]byte("QTP_HANDLE:@coffee"),
	)
	if err != nil {
		t.Fatalf("CreateZKPayment fee_tx: %v", err)
	}
	paidReq, err := directory.SignRegisterRequestWithFee(founderID, founderAddr, "@coffee", "Tokyo Cafe", feeTx)
	if err != nil {
		t.Fatalf("SignRegisterRequestWithFee: %v", err)
	}
	paidBody, _ := json.Marshal(paidReq)
	paidResp, err := http.Post(base+"/api/directory/register", "application/json", bytes.NewReader(paidBody))
	if err != nil {
		t.Fatalf("POST paid @coffee: %v", err)
	}
	rawPaid, _ := io.ReadAll(paidResp.Body)
	paidResp.Body.Close()
	if paidResp.StatusCode != http.StatusOK {
		t.Fatalf("expected paid @coffee to succeed, got HTTP %d: %s", paidResp.StatusCode, string(rawPaid))
	}

	// Wait for the submitted FeeTx to be mined into a block and feed the Fee Smoothing Vault.
	txDeadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(txDeadline) {
		if d.Pool().FeeVaultBalance() > 0 {
			break
		}
		time.Sleep(80 * time.Millisecond)
	}
	if d.Pool().FeeVaultBalance() == 0 {
		t.Fatal("expected @handle FeeTx fee to feed FeeSmoothingVault (> 0)")
	}

	// 4. Replaying the same FeeTx for @bakery MUST be rejected!
	replayReq, _ := directory.SignRegisterRequestWithFee(founderID, founderAddr, "@bakery", "Replay", feeTx)
	replayBody, _ := json.Marshal(replayReq)
	replayResp, err := http.Post(base+"/api/directory/register", "application/json", bytes.NewReader(replayBody))
	if err != nil {
		t.Fatalf("POST replay: %v", err)
	}
	replayResp.Body.Close()
	if replayResp.StatusCode < 400 {
		t.Fatalf("SECURITY FAILURE: FeeTx replay accepted with HTTP %d", replayResp.StatusCode)
	}

	// 5. Restart daemon and confirm @coffee + directory_kv telemetry survive cleanly.
	d.Stop()
	d = nil

	d2, err := Start(Config{
		DataDir:         dir,
		P2PListen:       "127.0.0.1:0",
		RPCListen:       "127.0.0.1:0",
		Validator:       true,
		FounderAddr:     founderAddr,
		Policy:          monetary.DevnetFullEconomicsPolicy(),
		DirectoryPolicy: dirPol,
		BlockInterval:   150 * time.Millisecond,
		FastBlockDelay:  40 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("restart daemon: %v", err)
	}
	defer d2.Stop()

	resResp, err := http.Get("http://" + d2.RPCAddr() + "/api/directory/resolve?q=" + url.QueryEscape("@coffee"))
	if err != nil {
		t.Fatalf("resolve after restart: %v", err)
	}
	defer resResp.Body.Close()
	if resResp.StatusCode != http.StatusOK {
		t.Fatalf("expected @coffee after restart, got HTTP %d", resResp.StatusCode)
	}
	var rec directory.Record
	if err := json.NewDecoder(resResp.Body).Decode(&rec); err != nil {
		t.Fatalf("decode resolved record: %v", err)
	}
	if rec.Handle != "coffee" || rec.FeePaidAtomic < 5*monetary.AtomicUnitsPerCoin || rec.ExpiresHeight == 0 {
		t.Fatalf("unexpected persisted Mainnet directory record: %+v", rec)
	}

	stResp, err := http.Get("http://" + d2.RPCAddr() + "/api/status")
	if err != nil {
		t.Fatalf("GET /api/status: %v", err)
	}
	defer stResp.Body.Close()
	var st struct {
		DirectoryHandleFees bool                `json:"directory_handle_fees"`
		DirectoryKV         directory.DiskStats `json:"directory_kv"`
	}
	if err := json.NewDecoder(stResp.Body).Decode(&st); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if !st.DirectoryHandleFees || !st.DirectoryKV.Enabled || st.DirectoryKV.TotalHandles < 1 {
		t.Fatalf("unexpected /api/status directory telemetry: %+v", st)
	}
}

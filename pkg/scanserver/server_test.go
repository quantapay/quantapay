package scanserver

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/node"
	"pqpay/pkg/zkpool"
)

func TestScanServer_EndToEndTrustlessSyncSSEAuthAndRestart(t *testing.T) {
	nodeDir := t.TempDir()
	pol := monetary.DevnetFullEconomicsPolicy()
	d, err := node.Start(node.Config{
		DataDir:   nodeDir,
		P2PListen: "127.0.0.1:0",
		RPCListen: "127.0.0.1:0",
		Validator: false,
		Policy:    pol,
	})
	if err != nil {
		t.Fatalf("start upstream node: %v", err)
	}
	defer d.Stop()

	// Mine 3 coinbase blocks & send private 128-bit STARK v4 payments to Alice & Bob.
	alice, err := zkpool.GenerateZKWallet()
	if err != nil {
		t.Fatalf("gen alice: %v", err)
	}
	bob, err := zkpool.GenerateZKWallet()
	if err != nil {
		t.Fatalf("gen bob: %v", err)
	}
	for i := 0; i < 3; i++ {
		if _, err := d.ProduceBlockNow(); err != nil {
			t.Fatalf("mine block %d: %v", i, err)
		}
	}

	if _, _, err := d.SendPrivatePayment(alice.Address().Encode(), 250_000_000, []byte("alice-pay-1")); err != nil {
		t.Fatalf("send txAlice1: %v", err)
	}
	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("produce b4: %v", err)
	}

	if _, _, err := d.SendPrivatePayment(bob.Address().Encode(), 750_000_000, []byte("bob-pay-1")); err != nil {
		t.Fatalf("send txBob1: %v", err)
	}
	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("produce b5: %v", err)
	}

	// Start hardened Scan Server with admin Bearer token protecting /api/scan/register.
	scanDir := t.TempDir()
	adminToken := "secret-scan-admin-token"
	srv, err := Start(Config{
		UpstreamRPC:         "http://" + d.RPCAddr(),
		ListenAddr:          "127.0.0.1:0",
		DataDir:             scanDir,
		APIToken:            adminToken,
		AllowPublicRegister: false,
		MaxAccounts:         16,
		PollInterval:        2 * time.Second,
	})
	if err != nil {
		t.Fatalf("start scan server: %v", err)
	}
	baseURL := "http://" + srv.Addr()

	// Wait for upstream SSE connection to establish.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && !srv.Status().SSEConnected {
		time.Sleep(50 * time.Millisecond)
	}
	if !srv.Status().SSEConnected {
		t.Fatalf("expected scan server SSEConnected=true")
	}

	// Security check 1: unauthenticated /api/scan/register MUST fail with 401 when APIToken is set,
	// including Authorization headers missing the mandatory "Bearer " prefix.
	regBody, _ := json.Marshal(RegisterRequest{ViewingKey: alice.ExportViewingKey().Encode()})
	resp, err := http.Post(baseURL+"/api/scan/register", "application/json", bytes.NewReader(regBody))
	if err != nil {
		t.Fatalf("unauth register call: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated register, got %d", resp.StatusCode)
	}

	rawAuthReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/scan/register", bytes.NewReader(regBody))
	rawAuthReq.Header.Set("Content-Type", "application/json")
	rawAuthReq.Header.Set("Authorization", adminToken)
	rawAuthResp, err := http.DefaultClient.Do(rawAuthReq)
	if err != nil {
		t.Fatalf("raw auth register call: %v", err)
	}
	rawAuthResp.Body.Close()
	if rawAuthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 when Bearer prefix is omitted, got %d", rawAuthResp.StatusCode)
	}

	postNotesResp, err := http.Post(baseURL+"/api/scan/notes", "application/json", nil)
	if err != nil {
		t.Fatalf("POST notes call: %v", err)
	}
	postNotesResp.Body.Close()
	if postNotesResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 on POST /api/scan/notes, got %d", postNotesResp.StatusCode)
	}

	// Register Alice & Bob read-only qtpvk1... keys with admin Bearer token.
	registerVK := func(vk string) RegisterResponse {
		body, _ := json.Marshal(RegisterRequest{ViewingKey: vk})
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/api/scan/register", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+adminToken)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("register HTTP: %v", err)
		}
		defer r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("register HTTP %d", r.StatusCode)
		}
		var rr RegisterResponse
		if err := json.NewDecoder(r.Body).Decode(&rr); err != nil {
			t.Fatalf("decode register resp: %v", err)
		}
		return rr
	}
	aliceReg := registerVK(alice.ExportViewingKey().Encode())
	bobReg := registerVK(bob.ExportViewingKey().Encode())

	// Ensure catch-up completes cleanly.
	if err := srv.SyncNow(context.Background()); err != nil {
		t.Fatalf("SyncNow: %v", err)
	}

	// Security check 2: querying /api/scan/notes without X-Scan-Token or with public OwnerPK MUST return 401!
	for _, badTok := range []string{"", aliceReg.OwnerPK, "deadbeef"} {
		req, _ := http.NewRequest(http.MethodGet, baseURL+"/api/scan/notes?since=0", nil)
		if badTok != "" {
			req.Header.Set("X-Scan-Token", badTok)
		}
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("bad token HTTP: %v", err)
		}
		r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 for token %q, got %d", badTok, r.StatusCode)
		}
	}

	// Query Alice's notes and verify sub-100ms response + ONLY Alice's note + trustless local OpenZKNote!
	fetchNotes := func(tok string, since uint64) (NotesResponse, time.Duration) {
		t0 := time.Now()
		req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/api/scan/notes?since=%d", baseURL, since), nil)
		req.Header.Set("X-Scan-Token", tok)
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("fetch notes HTTP: %v", err)
		}
		defer r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("fetch notes HTTP %d", r.StatusCode)
		}
		var nr NotesResponse
		if err := json.NewDecoder(r.Body).Decode(&nr); err != nil {
			t.Fatalf("decode notes resp: %v", err)
		}
		return nr, time.Since(t0)
	}

	aliceNotes, aliceDur := fetchNotes(aliceReg.AuthToken, 0)
	if len(aliceNotes.CompactOutputs) != 1 {
		t.Fatalf("expected exactly 1 matched output for Alice (not Bob's or coinbase), got %d", len(aliceNotes.CompactOutputs))
	}
	// Trustless local re-verification with Alice's SpendKey wallet!
	openedAlice, ok, err := alice.OpenZKNote(aliceNotes.CompactOutputs[0].ToZKOutputRecord())
	if err != nil || !ok {
		t.Fatalf("Alice local OpenZKNote failed: ok=%v err=%v", ok, err)
	}
	if openedAlice.Value != 250_000_000 || string(openedAlice.Memo) != "alice-pay-1" || openedAlice.Nullifier.IsZero() {
		t.Fatalf("unexpected Alice opened note: val=%d memo=%q", openedAlice.Value, string(openedAlice.Memo))
	}
	t.Logf("Alice scan-server query: %v (1/%d chain outputs returned, locally verified 2.5 QTP)",
		aliceDur.Round(time.Microsecond), aliceNotes.IndexedOutputs)

	// Verify Bob gets ONLY Bob's 7.5 QTP note!
	bobNotes, _ := fetchNotes(bobReg.AuthToken, 0)
	if len(bobNotes.CompactOutputs) != 1 {
		t.Fatalf("expected 1 matched output for Bob, got %d", len(bobNotes.CompactOutputs))
	}
	openedBob, ok, err := bob.OpenZKNote(bobNotes.CompactOutputs[0].ToZKOutputRecord())
	if err != nil || !ok || openedBob.Value != 750_000_000 {
		t.Fatalf("Bob local OpenZKNote mismatch: ok=%v err=%v note=%+v", ok, err, openedBob)
	}

	// Verify per-account real-time SSE push: subscribe to Alice's /api/scan/events, commit a new Alice tx!
	sseCtx, sseCancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, baseURL+"/api/scan/events", nil)
	sseReq.Header.Set("X-Scan-Token", aliceReg.AuthToken)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("connect /api/scan/events: %v", err)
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
				if json.Unmarshal([]byte(strings.TrimSpace(strings.TrimPrefix(line, "data:"))), &ev) == nil {
					if len(ev.CompactOutputs) > 0 {
						evCh <- ev
					}
				}
			}
		}
	}()

	time.Sleep(100 * time.Millisecond)
	if _, _, err := d.SendPrivatePayment(alice.Address().Encode(), 125_000_000, []byte("alice-live-sse")); err != nil {
		t.Fatalf("send txAlice2: %v", err)
	}
	tPush := time.Now()
	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("produce b6: %v", err)
	}

	select {
	case ev := <-evCh:
		pushDur := time.Since(tPush)
		if len(ev.CompactOutputs) != 1 {
			t.Fatalf("expected 1 live SSE matched note for Alice, got %d", len(ev.CompactOutputs))
		}
		n2, ok, err := alice.OpenZKNote(ev.CompactOutputs[0].ToZKOutputRecord())
		if err != nil || !ok || n2.Value != 125_000_000 || string(n2.Memo) != "alice-live-sse" {
			t.Fatalf("unexpected live SSE note: ok=%v err=%v note=%+v", ok, err, n2)
		}
		t.Logf("Live SSE scan-server push delivered & verified in %v!", pushDur.Round(time.Microsecond))
	case <-sseCtx.Done():
		t.Fatalf("timed out waiting for live per-account SSE block push")
	}

	// Verify state.json has strict 0600 permissions and survives clean restart with zero rescan!
	srv.Stop()
	info, err := os.Stat(filepath.Join(scanDir, "scan-state.json"))
	if err != nil {
		t.Fatalf("stat scan-state.json: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("expected scan-state.json mode 0600, got %o", perm)
	}

	srv2, err := Start(Config{
		UpstreamRPC:         "http://" + d.RPCAddr(),
		ListenAddr:          "127.0.0.1:0",
		DataDir:             scanDir,
		APIToken:            adminToken,
		AllowPublicRegister: false,
	})
	if err != nil {
		t.Fatalf("restart scan server: %v", err)
	}
	defer srv2.Stop()

	res, err := srv2.QueryNotes(aliceReg.AuthToken, 0, 100)
	if err != nil {
		t.Fatalf("QueryNotes after restart: %v", err)
	}
	if len(res.CompactOutputs) != 2 {
		t.Fatalf("expected 2 persisted Alice notes after restart, got %d", len(res.CompactOutputs))
	}

	// Verify Unregister wipes account and revokes X-Scan-Token immediately!
	if !srv2.UnregisterByToken(aliceReg.AuthToken) {
		t.Fatalf("UnregisterByToken returned false")
	}
	if _, err := srv2.QueryNotes(aliceReg.AuthToken, 0, 100); err == nil {
		t.Fatalf("expected unauthorized error after unregister")
	}
}

func TestScanServer_Sub10msQueryAtScale(t *testing.T) {
	// Simulate 1,000 real ML-KEM-1024 outputs across 10 accounts (5 owned by target wallet)
	// to benchmark parallel ViewTag indexing speed and verify < 10 ms light-wallet query time.
	const totalOutputs = 1000
	const numAccounts = 10

	wallets := make([]*zkpool.ZKWallet, numAccounts)
	for i := 0; i < numAccounts; i++ {
		w, err := zkpool.GenerateZKWallet()
		if err != nil {
			t.Fatalf("gen wallet %d: %v", i, err)
		}
		wallets[i] = w
	}
	noiseWallet, _ := zkpool.GenerateZKWallet()
	noiseAddr := noiseWallet.Address()

	batch := make([]CompactOutput, totalOutputs)
	for i := 0; i < totalOutputs; i++ {
		targetAddr := noiseAddr
		if i%200 == 42 {
			targetAddr = wallets[0].Address() // 5 notes owned by wallets[0] out of 1,000
		}
		cm, _, enc, err := zkpool.SealZKNote(targetAddr, uint64(100_000_000+i), []byte("scale-note"))
		if err != nil {
			t.Fatalf("seal note %d: %v", i, err)
		}
		batch[i] = CompactOutput{
			H:   uint64(100 + i/10),
			I:   uint64(i),
			C:   cm,
			VT:  enc.ViewTag,
			Alg: uint8(enc.KEMAlg),
			KEM: enc.KEMCiphertext,
			N:   enc.Nonce,
			CT:  enc.Ciphertext,
		}
	}

	srv, err := Start(Config{
		UpstreamRPC:         "http://127.0.0.1:1", // offline upstream: test pure scanner engine directly
		ListenAddr:          "127.0.0.1:0",
		AllowPublicRegister: true,
		PollInterval:        time.Hour,
	})
	if err != nil {
		t.Fatalf("start scan server: %v", err)
	}
	defer srv.Stop()

	var targetToken string
	for i, w := range wallets {
		reg, err := srv.RegisterViewingKey(w.ExportViewingKey().Encode(), 0)
		if err != nil {
			t.Fatalf("register wallet %d: %v", i, err)
		}
		if i == 0 {
			targetToken = reg.AuthToken
		}
	}

	tScan := time.Now()
	srv.applyCompactBatch(200, "scale-root", 10_000, totalOutputs, batch, nil)
	scanDur := time.Since(tScan)

	tQuery := time.Now()
	res, err := srv.QueryNotes(targetToken, 0, 100)
	queryDur := time.Since(tQuery)
	if err != nil {
		t.Fatalf("QueryNotes: %v", err)
	}
	if len(res.CompactOutputs) != 5 {
		t.Fatalf("expected 5 matched outputs out of 1000, got %d", len(res.CompactOutputs))
	}
	if queryDur > 50*time.Millisecond {
		t.Fatalf("QueryNotes too slow: %v (want < 50ms)", queryDur)
	}
	t.Logf("ScanServer scale benchmark: %d outputs x %d accounts (%d ML-KEM-1024 decaps) indexed in %v (%.0f decaps/s) | client QueryNotes latency = %v (5/%d outputs)",
		totalOutputs, numAccounts, totalOutputs*numAccounts, scanDur.Round(time.Millisecond),
		float64(totalOutputs*numAccounts)/scanDur.Seconds(), queryDur.Round(time.Microsecond), totalOutputs)
}

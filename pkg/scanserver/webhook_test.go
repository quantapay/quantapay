package scanserver

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pqpay/pkg/directory"
	"pqpay/pkg/monetary"
	"pqpay/pkg/zkpool"
)

func TestScanServerStripeCompatibleHMACWebhookDeliveryRetryAndSecurity(t *testing.T) {
	const secret = "whsec_quantapay_test_secret_987654"

	// 1. Verify HMAC-SHA3-256 signing, tamper rejection & replay skew rejection.
	now := time.Now()
	sampleBody := []byte(`{"id":"evt_1","type":"payment.confirmed","value_atomic":500000000}`)
	hdr := FormatWebhookSignatureHeader(secret, now.Unix(), sampleBody)
	if err := VerifyWebhookSignature(secret, hdr, sampleBody, now, DefaultWebhookMaxSkew); err != nil {
		t.Fatalf("VerifyWebhookSignature valid failed: %v", err)
	}
	if err := VerifyWebhookSignature(secret, hdr, append(sampleBody, ' '), now, DefaultWebhookMaxSkew); err == nil {
		t.Fatal("SECURITY FAILURE: tampered webhook payload passed HMAC verification")
	}
	if err := VerifyWebhookSignature("wrong_secret", hdr, sampleBody, now, DefaultWebhookMaxSkew); err == nil {
		t.Fatal("SECURITY FAILURE: wrong webhook secret passed HMAC verification")
	}
	staleHdr := FormatWebhookSignatureHeader(secret, now.Add(-10*time.Minute).Unix(), sampleBody)
	if err := VerifyWebhookSignature(secret, staleHdr, sampleBody, now, DefaultWebhookMaxSkew); err == nil {
		t.Fatal("SECURITY FAILURE: stale replay webhook passed maxSkew check")
	}

	// 2. Spin up mock merchant webhook receiver that returns 503 on first attempt, then 200 OK!
	var attempts atomic.Int32
	var gotMu sync.Mutex
	var gotEvents []WebhookEvent
	var gotSigErr error

	merchantHook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		sig := r.Header.Get(WebhookSignatureHeader)
		if attempts.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable) // force exponential retry!
			return
		}
		if err := VerifyWebhookSignature(secret, sig, raw, time.Now(), DefaultWebhookMaxSkew); err != nil {
			gotMu.Lock()
			gotSigErr = err
			gotMu.Unlock()
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var ev WebhookEvent
		if err := json.Unmarshal(raw, &ev); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		gotMu.Lock()
		gotEvents = append(gotEvents, ev)
		gotMu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer merchantHook.Close()

	// 3. Create real merchant & buyer wallets + shielded note carrying [ORD-COFFEE42] and encrypted refund pointer |r:qtp1s...!
	merchant, err := zkpool.GenerateZKWallet()
	if err != nil {
		t.Fatalf("gen merchant: %v", err)
	}
	buyer, err := zkpool.GenerateZKWallet()
	if err != nil {
		t.Fatalf("gen buyer: %v", err)
	}
	buyerPtr, err := directory.ComputePointer(buyer.Address().Encode())
	if err != nil {
		t.Fatalf("compute buyer pointer: %v", err)
	}
	packedMemo, err := directory.FormatRefundMemo("Iced Latte [ORD-COFFEE42]", buyerPtr)
	if err != nil {
		t.Fatalf("format refund memo: %v", err)
	}

	founder, _ := zkpool.GenerateZKWallet()
	pool := zkpool.NewZKPool(monetary.DevnetStreamingPolicy(), founder.Address())
	if _, _, err := pool.ApplyZKBlock(buyer.Address(), nil); err != nil {
		t.Fatalf("fund buyer: %v", err)
	}
	_, _ = buyer.Scan(pool)
	tx, err := buyer.CreateZKPayment(pool, merchant.Address(), 5*monetary.AtomicUnitsPerCoin, 10_000, []byte(packedMemo))
	if err != nil {
		t.Fatalf("create shielded payment: %v", err)
	}
	if _, _, err := pool.ApplyZKBlock(founder.Address(), []*zkpool.ZKTransaction{tx}); err != nil {
		t.Fatalf("apply payment block: %v", err)
	}

	outs, _ := pool.OutputsRange(0, 100)
	compact := make([]CompactOutput, 0, len(outs))
	for _, r := range outs {
		compact = append(compact, CompactOutput{
			H: r.BlockHeight, I: r.LeafIndex, C: r.Commitment,
			VT: r.Encrypted.ViewTag, Alg: uint8(r.Encrypted.KEMAlg),
			KEM: r.Encrypted.KEMCiphertext, N: r.Encrypted.Nonce, CT: r.Encrypted.Ciphertext,
		})
	}

	// Mock upstream node serving /api/status & /api/outputs/compact.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"height": pool.Height(), "state_root": pool.Root().Hex(), "min_tx_fee": 10000,
			})
		case "/api/outputs/compact":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"height": pool.Height(), "state_root": pool.Root().Hex(), "min_tx_fee": 10000,
				"total_outputs": len(compact), "next_since": len(compact), "has_more": false,
				"compact_outputs": compact,
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()

	// Start read-only Viewing Key scan server with Stripe-compatible webhook enabled (ZERO SpendKey!).
	srv, err := Start(Config{
		UpstreamRPC:         upstream.URL,
		ListenAddr:          "127.0.0.1:0",
		DataDir:             t.TempDir(),
		AllowPublicRegister: true,
		PollInterval:        100 * time.Millisecond,
		InitialViewKeys:     []string{merchant.ExportViewingKey().Encode()},
		WebhookURL:          merchantHook.URL,
		WebhookSecret:       secret,
		WebhookRetryBase:    25 * time.Millisecond,
		AllowPrivateWebhook: true,
	})
	if err != nil {
		t.Fatalf("start scan server: %v", err)
	}
	defer srv.Stop()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		gotMu.Lock()
		n := len(gotEvents)
		gotMu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}

	gotMu.Lock()
	defer gotMu.Unlock()
	if gotSigErr != nil {
		t.Fatalf("merchant webhook HMAC signature verification failed: %v", gotSigErr)
	}
	if len(gotEvents) != 1 {
		t.Fatalf("expected 1 delivered payment.confirmed webhook event, got %d (attempts=%d)", len(gotEvents), attempts.Load())
	}
	ev := gotEvents[0]
	if ev.Type != "payment.confirmed" || ev.ValueAtomic != 5*monetary.AtomicUnitsPerCoin || ev.OrderRef != "ORD-COFFEE42" || ev.RefundPointer != buyerPtr || ev.Memo != "Iced Latte [ORD-COFFEE42]" {
		t.Fatalf("unexpected webhook payload: %+v", ev)
	}
	if attempts.Load() < 2 {
		t.Fatalf("expected retry after 503, got %d attempts", attempts.Load())
	}
	st := srv.Status()
	if !st.WebhookEnabled || st.WebhooksDelivered != 1 || st.WebhooksFailed != 0 {
		t.Fatalf("unexpected webhook telemetry: %+v", st)
	}
	t.Logf("Phase 10.5C Stripe-compatible HMAC-SHA3-256 webhook verified: id=%s order=%s amount=%s refund_ptr=%s... retries=%d",
		ev.ID, ev.OrderRef, ev.ValueQTP, ev.RefundPointer[:14], attempts.Load()-1)
}

func TestScanServerWebhookSSRFProtection(t *testing.T) {
	for _, bad := range []string{
		"http://127.0.0.1:9999/hook",
		"http://[::1]:9999/hook",
		"http://[::ffff:127.0.0.1]:9999/hook",
		"http://[::ffff:169.254.169.254]/latest/meta-data/",
		"http://localhost:8080/hook",
		"http://10.0.0.1/hook",
		"http://192.168.1.5/hook",
	} {
		if err := validateWebhookURL(bad, false); err == nil {
			t.Fatalf("SECURITY FAILURE: expected validateWebhookURL(%q, false) to block SSRF", bad)
		}
	}
	if err := validateWebhookURL("https://merchant.example.com/webhook", false); err != nil {
		t.Fatalf("expected public HTTPS webhook URL to be accepted, got %v", err)
	}
}

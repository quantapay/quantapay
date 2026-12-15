package desktop

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"path/filepath"
	"strings"
	"testing"
)

func TestDesktopServerSecurityCSPAndEncryptedVaultPersistence(t *testing.T) {
	dataDir := t.TempDir()
	walletDir := filepath.Join("..", "..", "wallet-web")

	srv, err := Start(Config{
		DataDir:    dataDir,
		WalletDir:  walletDir,
		DefaultRPC: "https://explorer.quantapay.org",
		Version:    "v0.22.0-test",
	})
	if err != nil {
		t.Fatalf("desktop.Start: %v", err)
	}
	defer srv.Stop()

	// 1. Unauthenticated access MUST be rejected (403).
	unauthResp, err := http.Get(srv.BaseURL() + "/desktop-api/info")
	if err != nil {
		t.Fatalf("unauth GET: %v", err)
	}
	unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for unauthenticated request, got %d", unauthResp.StatusCode)
	}

	// 2. DNS-rebinding Host header MUST be rejected (403).
	rebReq, _ := http.NewRequest(http.MethodGet, srv.LaunchURL(), nil)
	rebReq.Host = "evil.example:8080"
	rebResp, err := http.DefaultClient.Do(rebReq)
	if err != nil {
		t.Fatalf("rebinding test req: %v", err)
	}
	rebResp.Body.Close()
	if rebResp.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: DNS-rebinding host accepted with %d", rebResp.StatusCode)
	}

	// 3. Valid token handshake sets HttpOnly SameSite=Strict cookie and redirects to /.
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	resp, err := client.Get(srv.LaunchURL())
	if err != nil {
		t.Fatalf("handshake GET: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after handshake redirect, got %d", resp.StatusCode)
	}
	csp := resp.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self' 'wasm-unsafe-eval'") || strings.Contains(csp, "script-src 'self' 'unsafe-inline'") {
		t.Fatalf("unexpected desktop CSP header: %q", csp)
	}

	// 4. Authenticated GET /desktop-api/info works and confirms strict isolation.
	infoResp, err := client.Get(srv.BaseURL() + "/desktop-api/info")
	if err != nil {
		t.Fatalf("GET /desktop-api/info: %v", err)
	}
	var info map[string]any
	_ = json.NewDecoder(infoResp.Body).Decode(&info)
	infoResp.Body.Close()
	if info["desktop"] != true || info["vault_exists"] != false {
		t.Fatalf("unexpected info payload: %+v", info)
	}

	// 5. CSRF defense: PUT /desktop-api/vault without Origin & X-QuantaPay-Desktop MUST fail (403).
	vaultPayload := `{"format":"quantapay-vault-v1","kdf":"PBKDF2-HMAC-SHA256","iterations":310000,"cipher":"AES-256-GCM","salt_b64":"AAAA","iv_b64":"BBBB","ct_b64":"CCCC"}`
	csrfReq, _ := http.NewRequest(http.MethodPut, srv.BaseURL()+"/desktop-api/vault", strings.NewReader(vaultPayload))
	csrfResp, err := client.Do(csrfReq)
	if err != nil {
		t.Fatalf("CSRF PUT: %v", err)
	}
	csrfResp.Body.Close()
	if csrfResp.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: CSRF PUT without Origin/Desktop header got %d", csrfResp.StatusCode)
	}

	// 6. Reject non-encrypted / invalid vault format (400).
	badReq, _ := http.NewRequest(http.MethodPut, srv.BaseURL()+"/desktop-api/vault", strings.NewReader(`{"format":"plaintext"}`))
	badReq.Header.Set("Origin", srv.BaseURL())
	badReq.Header.Set("X-QuantaPay-Desktop", "1")
	badResp, err := client.Do(badReq)
	if err != nil {
		t.Fatalf("bad vault PUT: %v", err)
	}
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid vault payload, got %d", badResp.StatusCode)
	}

	// 7. Valid AES-256-GCM vault PUT persists atomically on disk across server restart.
	putReq, _ := http.NewRequest(http.MethodPut, srv.BaseURL()+"/desktop-api/vault", bytes.NewBufferString(vaultPayload))
	putReq.Header.Set("Origin", srv.BaseURL())
	putReq.Header.Set("X-QuantaPay-Desktop", "1")
	putResp, err := client.Do(putReq)
	if err != nil {
		t.Fatalf("valid vault PUT: %v", err)
	}
	putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on vault PUT, got %d", putResp.StatusCode)
	}

	srv.Stop()

	srv2, err := Start(Config{
		DataDir:   dataDir,
		WalletDir: walletDir,
		Version:   "v0.22.0-test",
	})
	if err != nil {
		t.Fatalf("restart desktop server: %v", err)
	}
	defer srv2.Stop()

	jar2, _ := cookiejar.New(nil)
	client2 := &http.Client{Jar: jar2}
	r2, err := client2.Get(srv2.LaunchURL())
	if err != nil {
		t.Fatalf("restart handshake: %v", err)
	}
	r2.Body.Close()

	getVault, err := client2.Get(srv2.BaseURL() + "/desktop-api/vault")
	if err != nil {
		t.Fatalf("GET /desktop-api/vault after restart: %v", err)
	}
	var loaded map[string]any
	_ = json.NewDecoder(getVault.Body).Decode(&loaded)
	getVault.Body.Close()
	if getVault.StatusCode != http.StatusOK || loaded["ct_b64"] != "CCCC" {
		t.Fatalf("expected persisted vault across restart, got status=%d body=%+v", getVault.StatusCode, loaded)
	}

	delReq, _ := http.NewRequest(http.MethodDelete, srv2.BaseURL()+"/desktop-api/vault", nil)
	delReq.Header.Set("Origin", srv2.BaseURL())
	delReq.Header.Set("X-QuantaPay-Desktop", "1")
	delResp, err := client2.Do(delReq)
	if err != nil {
		t.Fatalf("DELETE vault: %v", err)
	}
	delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on vault DELETE, got %d", delResp.StatusCode)
	}

	// 8. Tor RPC proxy MUST reject path traversal (/api/../secret) and embedded credentials.
	srv3, err := Start(Config{
		DataDir:   dataDir,
		WalletDir: walletDir,
		TorProxy:  "127.0.0.1:9050",
		Version:   "v0.22.0-test",
	})
	if err != nil {
		t.Fatalf("start desktop server with tor proxy: %v", err)
	}
	defer srv3.Stop()
	jar3, _ := cookiejar.New(nil)
	client3 := &http.Client{Jar: jar3}
	if r3, err := client3.Get(srv3.LaunchURL()); err != nil {
		t.Fatalf("tor desktop handshake: %v", err)
	} else {
		r3.Body.Close()
	}
	for _, badTarget := range []string{
		"http://127.0.0.1:8080/api/../secret",
		"http://user:pass@127.0.0.1:8080/api/status",
	} {
		pxResp, err := client3.Get(srv3.BaseURL() + "/desktop-api/rpc-proxy?target=" + badTarget)
		if err != nil {
			t.Fatalf("rpc-proxy test: %v", err)
		}
		pxResp.Body.Close()
		if pxResp.StatusCode != http.StatusForbidden && pxResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("SECURITY FAILURE: rpc-proxy accepted %q with status %d", badTarget, pxResp.StatusCode)
		}
	}
}

package directory

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

func testTLSClientForServer(ts *httptest.Server) *http.Client {
	base := ts.Client()
	tr := base.Transport.(*http.Transport).Clone()
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, ts.Listener.Addr().String())
	}
	return &http.Client{
		Transport: tr,
		Timeout:   5 * time.Second,
	}
}

func TestDomainAddressSignVerifyWellKnownAndDNSTXTFallback(t *testing.T) {
	merchantID, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("gen merchant: %v", err)
	}
	attackerID, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("gen attacker: %v", err)
	}
	merchantAddr := zkpool.NewZKWallet(merchantID).Address().Encode()
	attackerAddr := zkpool.NewZKWallet(attackerID).Address().Encode()

	now := time.Unix(1_790_000_000, 0)
	payRec, err := SignDomainRecord(merchantID, merchantAddr, "pay@shibuya.example.com", "Shibuya Coffee", now.Add(time.Hour).Unix())
	if err != nil {
		t.Fatalf("SignDomainRecord pay: %v", err)
	}
	defRec, err := SignDomainRecord(merchantID, merchantAddr, "_default@shibuya.example.com", "Shibuya Default", 0)
	if err != nil {
		t.Fatalf("SignDomainRecord default: %v", err)
	}
	doc, err := BuildWellKnownDocument(payRec, defRec)
	if err != nil {
		t.Fatalf("BuildWellKnownDocument: %v", err)
	}

	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != DomainWellKnownPath {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	}))
	defer ts.Close()

	// 1. Valid HTTPS /.well-known/quantapay.json resolution (exact user).
	got, src, err := ResolveDomainAddress(context.Background(), "Pay@Shibuya.Example.Com", DomainResolveOptions{
		HTTPClient: testTLSClientForServer(ts),
		Now:        func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("ResolveDomainAddress well-known: %v", err)
	}
	if src != "well-known" || got.Address != merchantAddr || got.Pointer != payRec.Pointer {
		t.Fatalf("unexpected well-known result: src=%s rec=%+v", src, got)
	}

	// 2. Fallback to _default inside /.well-known/quantapay.json.
	gotDef, srcDef, err := ResolveDomainAddress(context.Background(), "orders@shibuya.example.com", DomainResolveOptions{
		HTTPClient: testTLSClientForServer(ts),
		Now:        func() time.Time { return now },
	})
	if err != nil || srcDef != "well-known" || gotDef.Address != merchantAddr {
		t.Fatalf("expected _default fallback to succeed, got src=%s err=%v", srcDef, err)
	}

	// 3. Security: reject expired record, tampered label, and cross-domain replay.
	if err := VerifyDomainRecord(payRec, "pay@shibuya.example.com", now.Add(2*time.Hour)); err == nil {
		t.Fatal("expected expired domain record to be rejected")
	}
	tampered := *payRec
	tampered.Label = "Evil Coffee"
	if err := VerifyDomainRecord(&tampered, "pay@shibuya.example.com", now); err == nil {
		t.Fatal("SECURITY FAILURE: tampered label accepted")
	}
	if err := VerifyDomainRecord(payRec, "pay@other.example.com", now); err == nil {
		t.Fatal("SECURITY FAILURE: cross-domain replay accepted")
	}

	// 4. DNS TXT format (<= 255 bytes) + fallback when well-known returns 404.
	txt, err := FormatDNSTXT(payRec)
	if err != nil {
		t.Fatalf("FormatDNSTXT: %v", err)
	}
	if len(txt) > 255 {
		t.Fatalf("DNS TXT length %d exceeds 255 bytes", len(txt))
	}
	reg := New()
	regReq, err := SignRegisterRequest(merchantID, merchantAddr, "", "Shibuya Coffee")
	if err != nil {
		t.Fatalf("SignRegisterRequest: %v", err)
	}
	dirRec, err := reg.ApplyRegister(regReq, 10)
	if err != nil {
		t.Fatalf("ApplyRegister: %v", err)
	}

	ts404 := httptest.NewTLSServer(http.NotFoundHandler())
	defer ts404.Close()

	gotTXT, srcTXT, err := ResolveDomainAddress(context.Background(), "pay@shibuya.example.com", DomainResolveOptions{
		HTTPClient: testTLSClientForServer(ts404),
		Now:        func() time.Time { return now },
		LookupTXT: func(_ context.Context, host string) ([]string, error) {
			if host == "pay._quantapay.shibuya.example.com" {
				return []string{txt}, nil
			}
			return nil, errors.New("nxdomain")
		},
		ResolvePointer: func(_ context.Context, ptr string) (*Record, error) {
			rec, ok := reg.Resolve(ptr)
			if !ok {
				return nil, errors.New("not found")
			}
			return rec, nil
		},
	})
	if err != nil {
		t.Fatalf("ResolveDomainAddress DNS TXT fallback: %v", err)
	}
	if srcTXT != "dns-txt" || gotTXT.Address != dirRec.Address || gotTXT.Pointer != dirRec.Pointer {
		t.Fatalf("unexpected DNS TXT result: src=%s rec=%+v", srcTXT, gotTXT)
	}

	// 5. Security: hostile RPC returning attacker's qtpzk1 address for merchant's qtp1s pointer MUST fail!
	if _, _, err := ResolveDomainAddress(context.Background(), "pay@shibuya.example.com", DomainResolveOptions{
		HTTPClient: testTLSClientForServer(ts404),
		Now:        func() time.Time { return now },
		LookupTXT: func(_ context.Context, host string) ([]string, error) {
			return []string{txt}, nil
		},
		ResolvePointer: func(_ context.Context, ptr string) (*Record, error) {
			return &Record{Pointer: ptr, Address: attackerAddr, SpendPKHash: attackerID.SpendPKHash}, nil
		},
	}); err == nil {
		t.Fatal("SECURITY FAILURE: hostile RPC substitution accepted in DNS TXT fallback")
	}

	// 6. Reject invalid / SSRF / reserved domain inputs.
	for _, bad := range []string{
		"",
		"@alice",
		"qtp1s0000",
		"pay@localhost",
		"pay@127.0.0.1",
		"pay@printer.local",
		"pay@internal.arpa",
		"pay@192.168.1.10",
		"bad..user@shop.example",
		"pay@shop.123",
	} {
		if _, _, _, pErr := ParseDomainAddress(bad); pErr == nil {
			t.Fatalf("expected ParseDomainAddress(%q) to fail", bad)
		}
	}
}

func TestIsSafePublicIPUnmappedVectorsAndSafeClient(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"::1",
		"::ffff:127.0.0.1",
		"::ffff:169.254.169.254",
		"::ffff:0.0.0.0",
		"::ffff:100.64.0.1",
		"10.0.0.1",
		"192.168.1.1",
		"172.16.0.1",
		"100.64.0.10",
		"198.18.0.1",
		"169.254.169.254",
		"0.0.0.0",
		"fc00::1",
		"fe80::1",
	}
	for _, s := range blocked {
		ip := netip.MustParseAddr(s)
		if IsSafePublicIP(ip) {
			t.Fatalf("SECURITY FAILURE: IsSafePublicIP(%q) returned true", s)
		}
	}
	allowed := []string{"1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"}
	for _, s := range allowed {
		ip := netip.MustParseAddr(s)
		if !IsSafePublicIP(ip) {
			t.Fatalf("expected IsSafePublicIP(%q) to return true", s)
		}
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
	}))
	defer ts.Close()
	c := NewSafeHTTPClient(2 * time.Second)
	if _, err := c.Get(ts.URL); err == nil {
		t.Fatal("SECURITY FAILURE: NewSafeHTTPClient allowed loopback fetch")
	}
	if err := c.CheckRedirect(nil, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("expected CheckRedirect to disable redirects, got %v", err)
	}
}

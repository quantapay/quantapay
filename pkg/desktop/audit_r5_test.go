package desktop

import (
	"errors"
	"net/http"
	"testing"
)

// TestDesktopProxyClientDoesNotFollowRedirects verifies R5-P5-2.
func TestDesktopProxyClientDoesNotFollowRedirects(t *testing.T) {
	srv, err := Start(Config{
		DataDir:  t.TempDir(),
		TorProxy: "127.0.0.1:9050",
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer srv.Stop()

	if srv.proxyClient == nil || srv.proxyClient.CheckRedirect == nil {
		t.Fatal("LOW (R5-P5-2): expected proxyClient.CheckRedirect to be configured")
	}
	req, _ := http.NewRequest(http.MethodGet, "https://example.com/evil", nil)
	if err := srv.proxyClient.CheckRedirect(req, nil); !errors.Is(err, http.ErrUseLastResponse) {
		t.Fatalf("LOW (R5-P5-2): expected ErrUseLastResponse, got %v", err)
	}
}

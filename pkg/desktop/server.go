package desktop

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	sessionCookieName = "qtp_desktop_sid"
	maxVaultBytes     = 64 << 10
	maxProxyBodyBytes = 1 << 20
	strictDesktopCSP  = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self' blob:; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' https: http://127.0.0.1:* http://localhost:*; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'none'"
)

// Config configures the zero-dependency QuantaPay Desktop Wallet server.
type Config struct {
	DataDir    string
	WalletDir  string
	DefaultRPC string
	TorProxy   string
	Version    string
}

// Server serves embedded/verified QuantaPay wallet assets strictly on 127.0.0.1
// with ephemeral session token auth, strict CSP, and OS-level 0600 encrypted vault persistence.
type Server struct {
	cfg          Config
	walletFS     fs.FS
	embedded     bool
	ln           net.Listener
	httpSrv      *http.Server
	proxyClient  *http.Client
	hostHeader   string
	sessionToken string
	cookieSID    string
	mu           sync.Mutex
	stopOnce     sync.Once
}

// DefaultDataDir returns the OS-standard directory for encrypted QuantaPay Desktop storage.
func DefaultDataDir() string {
	base, err := os.UserConfigDir()
	if err != nil || strings.TrimSpace(base) == "" {
		return filepath.Join(os.TempDir(), "quantapay-desktop")
	}
	return filepath.Join(base, "quantapay-desktop")
}

func randomHex32() (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// Start initializes DataDir, resolves wallet assets, binds 127.0.0.1:0, and serves the desktop app.
func Start(cfg Config) (*Server, error) {
	if strings.TrimSpace(cfg.DataDir) == "" {
		cfg.DataDir = DefaultDataDir()
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create desktop data dir: %w", err)
	}
	if strings.TrimSpace(cfg.DefaultRPC) == "" {
		cfg.DefaultRPC = "https://explorer.quantapay.org"
	}
	if strings.TrimSpace(cfg.Version) == "" {
		cfg.Version = "dev"
	}

	walletFS, isEmbedded, err := ResolveWalletFS(cfg.WalletDir)
	if err != nil {
		return nil, err
	}
	tok, err := randomHex32()
	if err != nil {
		return nil, err
	}
	sid, err := randomHex32()
	if err != nil {
		return nil, err
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen 127.0.0.1:0: %w", err)
	}

	s := &Server{
		cfg:          cfg,
		walletFS:     walletFS,
		embedded:     isEmbedded,
		ln:           ln,
		hostHeader:   ln.Addr().String(),
		sessionToken: tok,
		cookieSID:    sid,
	}
	if torAddr := strings.TrimSpace(cfg.TorProxy); torAddr != "" {
		tr := &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return DialSOCKS5(ctx, torAddr, addr)
			},
		}
		s.proxyClient = &http.Client{
			Transport: tr,
			Timeout:   30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/desktop-api/info", s.handleInfo)
	mux.HandleFunc("/desktop-api/vault", s.handleVault)
	mux.HandleFunc("/desktop-api/rpc-proxy", s.handleRPCProxy)
	mux.HandleFunc("/", s.handleStatic)

	s.httpSrv = &http.Server{
		Addr:              ln.Addr().String(),
		Handler:           s.withSecurity(mux),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		if err := s.httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			// Server exited unexpectedly.
		}
	}()
	return s, nil
}

// BaseURL returns the loopback HTTP base URL (without token).
func (s *Server) BaseURL() string {
	return "http://" + s.hostHeader
}

// LaunchURL returns the one-time bootstrap URL that sets the HttpOnly session cookie.
func (s *Server) LaunchURL() string {
	return s.BaseURL() + "/?desktop_token=" + s.sessionToken
}

// EmbeddedAssets reports whether wallet assets were compiled into the binary via go:embed.
func (s *Server) EmbeddedAssets() bool {
	return s.embedded
}

// Stop gracefully shuts down the loopback server and closes proxy idle connections.
func (s *Server) Stop() {
	s.stopOnce.Do(func() {
		if s.httpSrv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = s.httpSrv.Shutdown(ctx)
			cancel()
		}
		if s.proxyClient != nil && s.proxyClient.Transport != nil {
			if tr, ok := s.proxyClient.Transport.(*http.Transport); ok {
				tr.CloseIdleConnections()
			}
		}
	})
}

func (s *Server) withSecurity(next http.Handler) http.Handler {
	expectedOrigin := s.BaseURL()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 1. Strict Host header pinning (blocks DNS-rebinding attacks).
		if subtle.ConstantTimeCompare([]byte(r.Host), []byte(s.hostHeader)) != 1 {
			http.Error(w, "forbidden host header", http.StatusForbidden)
			return
		}

		// 2. Strict CSP & browser security headers.
		w.Header().Set("Content-Security-Policy", strictDesktopCSP)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Permissions-Policy", "camera=(self), microphone=(), geolocation=(), payment=()")

		// 3. Token handshake on GET /?desktop_token=... -> HttpOnly SameSite=Strict cookie + 302 /.
		if r.URL.Path == "/" && r.Method == http.MethodGet {
			if qTok := r.URL.Query().Get("desktop_token"); qTok != "" {
				if subtle.ConstantTimeCompare([]byte(qTok), []byte(s.sessionToken)) != 1 {
					http.Error(w, "invalid desktop token", http.StatusForbidden)
					return
				}
				http.SetCookie(w, &http.Cookie{
					Name:     sessionCookieName,
					Value:    s.cookieSID,
					Path:     "/",
					HttpOnly: true,
					SameSite: http.SameSiteStrictMode,
				})
				http.Redirect(w, r, "/", http.StatusFound)
				return
			}
		}

		// 4. Require valid HttpOnly session cookie on every request.
		c, err := r.Cookie(sessionCookieName)
		if err != nil || subtle.ConstantTimeCompare([]byte(c.Value), []byte(s.cookieSID)) != 1 {
			http.Error(w, "desktop session authentication required", http.StatusForbidden)
			return
		}

		// 5. CSRF defense on mutating desktop API endpoints.
		if strings.HasPrefix(r.URL.Path, "/desktop-api/") && r.Method != http.MethodGet && r.Method != http.MethodHead {
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("Origin")), []byte(expectedOrigin)) != 1 {
				http.Error(w, "invalid origin", http.StatusForbidden)
				return
			}
			if r.Header.Get("X-QuantaPay-Desktop") != "1" {
				http.Error(w, "missing desktop header", http.StatusForbidden)
				return
			}
		}

		next.ServeHTTP(w, r)
	})
}

func (s *Server) vaultPath() string {
	return filepath.Join(s.cfg.DataDir, "vault.enc.json")
}

func writeDesktopJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) handleInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeDesktopJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	_, err := os.Stat(s.vaultPath())
	writeDesktopJSON(w, http.StatusOK, map[string]any{
		"desktop":           true,
		"version":           s.cfg.Version,
		"embedded_assets":   s.embedded,
		"tor_proxy_enabled": strings.TrimSpace(s.cfg.TorProxy) != "",
		"vault_exists":      err == nil,
		"default_rpc":       s.cfg.DefaultRPC,
		"data_dir_hint":     filepath.Base(s.cfg.DataDir),
	})
}

func (s *Server) handleVault(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	switch r.Method {
	case http.MethodGet:
		s.mu.Lock()
		raw, err := os.ReadFile(s.vaultPath())
		s.mu.Unlock()
		if err != nil {
			if os.IsNotExist(err) {
				writeDesktopJSON(w, http.StatusNotFound, map[string]string{"error": "no saved desktop vault"})
				return
			}
			writeDesktopJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to read vault"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)

	case http.MethodPut:
		r.Body = http.MaxBytesReader(w, r.Body, maxVaultBytes)
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			writeDesktopJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid vault payload size"})
			return
		}
		var check struct {
			Format  string `json:"format"`
			SaltB64 string `json:"salt_b64"`
			IVB64   string `json:"iv_b64"`
			CTB64   string `json:"ct_b64"`
		}
		if err := json.Unmarshal(raw, &check); err != nil {
			writeDesktopJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid vault JSON"})
			return
		}
		if check.Format != "quantapay-vault-v1" || check.SaltB64 == "" || check.IVB64 == "" || check.CTB64 == "" {
			writeDesktopJSON(w, http.StatusBadRequest, map[string]string{"error": "vault must be valid quantapay-vault-v1 encrypted payload"})
			return
		}
		pretty, _ := json.Marshal(json.RawMessage(raw))
		s.mu.Lock()
		tmpPath := s.vaultPath() + ".tmp"
		wErr := os.WriteFile(tmpPath, append(pretty, '\n'), 0o600)
		if wErr == nil {
			wErr = os.Rename(tmpPath, s.vaultPath())
		}
		if wErr != nil {
			_ = os.Remove(tmpPath)
		}
		s.mu.Unlock()
		if wErr != nil {
			writeDesktopJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to persist desktop vault"})
			return
		}
		writeDesktopJSON(w, http.StatusOK, map[string]any{"saved": true})

	case http.MethodDelete:
		s.mu.Lock()
		err := os.Remove(s.vaultPath())
		s.mu.Unlock()
		if err != nil && !os.IsNotExist(err) {
			writeDesktopJSON(w, http.StatusInternalServerError, map[string]string{"error": "failed to remove desktop vault"})
			return
		}
		writeDesktopJSON(w, http.StatusOK, map[string]any{"removed": true})

	default:
		writeDesktopJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET, PUT, or DELETE required"})
	}
}

func (s *Server) handleRPCProxy(w http.ResponseWriter, r *http.Request) {
	if s.proxyClient == nil {
		writeDesktopJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "Tor SOCKS5 proxy not configured"})
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		writeDesktopJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET or POST required"})
		return
	}
	rawTarget := strings.TrimSpace(r.URL.Query().Get("target"))
	if len(rawTarget) > 2048 {
		writeDesktopJSON(w, http.StatusBadRequest, map[string]string{"error": "target URL exceeds max length"})
		return
	}
	u, err := url.Parse(rawTarget)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		writeDesktopJSON(w, http.StatusBadRequest, map[string]string{"error": "valid target RPC URL required"})
		return
	}
	cleanPath := path.Clean(u.Path)
	if !strings.HasPrefix(cleanPath, "/api/") || cleanPath != u.Path || strings.Contains(u.RawPath, "..") {
		writeDesktopJSON(w, http.StatusForbidden, map[string]string{"error": "proxy restricted to /api/* endpoints"})
		return
	}
	var bodyReader io.Reader
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, maxProxyBodyBytes)
		b, bErr := io.ReadAll(r.Body)
		if bErr != nil {
			writeDesktopJSON(w, http.StatusBadRequest, map[string]string{"error": "request body exceeds limit"})
			return
		}
		bodyReader = strings.NewReader(string(b))
	}
	req, err := http.NewRequestWithContext(r.Context(), r.Method, u.String(), bodyReader)
	if err != nil {
		writeDesktopJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if ct := r.Header.Get("Content-Type"); ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	if acc := r.Header.Get("Accept"); acc != "" {
		req.Header.Set("Accept", acc)
	}
	if tok := r.Header.Get("Authorization"); tok != "" {
		req.Header.Set("Authorization", tok)
	}
	if scanTok := r.Header.Get("X-Scan-Token"); scanTok != "" {
		req.Header.Set("X-Scan-Token", scanTok)
	}

	resp, err := s.proxyClient.Do(req)
	if err != nil {
		writeDesktopJSON(w, http.StatusBadGateway, map[string]string{"error": fmt.Sprintf("Tor RPC proxy error: %v", err)})
		return
	}
	defer resp.Body.Close()

	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(resp.StatusCode)

	if strings.Contains(resp.Header.Get("Content-Type"), "text/event-stream") {
		flusher, _ := w.(http.Flusher)
		buf := make([]byte, 4096)
		for {
			n, rErr := resp.Body.Read(buf)
			if n > 0 {
				_, _ = w.Write(buf[:n])
				if flusher != nil {
					flusher.Flush()
				}
			}
			if rErr != nil {
				break
			}
		}
		return
	}
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 16<<20))
}

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	clean := path.Clean("/" + r.URL.Path)
	rel := strings.TrimPrefix(clean, "/")
	if rel == "" {
		rel = "index.html"
	}
	if strings.Contains(rel, "..") || strings.HasPrefix(rel, ".") {
		http.NotFound(w, r)
		return
	}
	f, err := s.walletFS.Open(rel)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	stat, err := f.Stat()
	if err != nil || stat.IsDir() {
		http.NotFound(w, r)
		return
	}

	ext := strings.ToLower(path.Ext(rel))
	switch ext {
	case ".wasm":
		w.Header().Set("Content-Type", "application/wasm")
	case ".js":
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	case ".html":
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
	case ".svg":
		w.Header().Set("Content-Type", "image/svg+xml")
	default:
		if ctype := mime.TypeByExtension(ext); ctype != "" {
			w.Header().Set("Content-Type", ctype)
		}
	}
	if rs, ok := f.(io.ReadSeeker); ok {
		http.ServeContent(w, r, rel, stat.ModTime(), rs)
		return
	}
	data, rErr := io.ReadAll(f)
	if rErr != nil {
		http.Error(w, "read asset failed", http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(data)
}

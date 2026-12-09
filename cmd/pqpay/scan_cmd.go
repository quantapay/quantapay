package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"pqpay/pkg/buildinfo"
	"pqpay/pkg/scanserver"
)

func runScanServerCmd(args []string) {
	fs := flag.NewFlagSet("scan-server", flag.ExitOnError)
	upstream := fs.String("rpc", envOrDefault("PQPAY_SCAN_RPC", scanserver.DefaultUpstreamRPC), "upstream pqpayd RPC / Explorer base URL")
	listen := fs.String("listen", envOrDefault("PQPAY_SCAN_LISTEN", scanserver.DefaultListenAddr), "HTTP listen address (default 127.0.0.1:8090)")
	dataDir := fs.String("data-dir", envOrDefault("PQPAY_SCAN_DATA_DIR", "./pqpay-scan-data"), "persistent directory for chmod-0600 scan-state.json")
	viewKeysCSV := fs.String("view-key", os.Getenv("PQPAY_SCAN_VIEW_KEYS"), "optional comma-separated read-only qtpvk1... Viewing Keys (ZERO SpendKey)")
	apiToken := fs.String("api-token", os.Getenv("PQPAY_SCAN_API_TOKEN"), "optional admin Bearer token protecting /api/scan/register")
	allowPublic := fs.Bool("allow-public-register", envBoolDefault("PQPAY_SCAN_PUBLIC_REGISTER", true), "allow POST /api/scan/register without admin Bearer token when --api-token is empty")
	maxAccounts := fs.Int("max-accounts", scanserver.DefaultMaxAccounts, "maximum registered read-only Viewing Keys (anti-DoS cap)")
	torProxy := fs.String("tor-proxy", envOrDefault("PQPAY_SCAN_TOR_PROXY", os.Getenv("PQPAY_TOR_PROXY")), "optional Tor SOCKS5 proxy (e.g. 127.0.0.1:9050) for zero-leak upstream sync")
	workers := fs.Int("workers", 0, "parallel ML-KEM-1024 worker goroutines (0 = NumCPU)")
	pollInterval := fs.Duration("poll-interval", scanserver.DefaultPollInterval, "fallback poll interval when upstream SSE is disconnected")
	webhookURL := fs.String("webhook-url", os.Getenv("PQPAY_SCAN_WEBHOOK_URL"), "optional Stripe-compatible merchant webhook HTTP(S) URL for payment.confirmed POSTs")
	webhookSecret := fs.String("webhook-secret", os.Getenv("PQPAY_SCAN_WEBHOOK_SECRET"), "optional HMAC-SHA3-256 shared secret for X-QuantaPay-Signature verification")
	_ = fs.Parse(args)

	var initialVKs []string
	for _, raw := range strings.Split(*viewKeysCSV, ",") {
		if trimmed := strings.TrimSpace(raw); trimmed != "" {
			initialVKs = append(initialVKs, trimmed)
		}
	}

	srv, err := scanserver.Start(scanserver.Config{
		UpstreamRPC:         *upstream,
		ListenAddr:          *listen,
		DataDir:             *dataDir,
		APIToken:            strings.TrimSpace(*apiToken),
		AllowPublicRegister: *allowPublic,
		MaxAccounts:         *maxAccounts,
		TorProxy:            strings.TrimSpace(*torProxy),
		Workers:             *workers,
		PollInterval:        *pollInterval,
		InitialViewKeys:     initialVKs,
		WebhookURL:          strings.TrimSpace(*webhookURL),
		WebhookSecret:       strings.TrimSpace(*webhookSecret),
	})
	if err != nil {
		fatal(err)
	}

	st := srv.Status()
	log.Printf("[pqpay scan-server] READY | Version=%s | Listen=http://%s | Upstream=%s | Accounts=%d/%d | PublicRegister=%v | Tor=%v",
		buildinfo.Version, srv.Addr(), st.UpstreamRPC, st.AccountsCount, st.MaxAccounts, st.PublicRegister, strings.TrimSpace(*torProxy) != "")
	fmt.Printf("Read-Only Viewing Key Scan Server running on http://%s (ZERO SpendKey stored)\n", srv.Addr())
	fmt.Printf("  GET  /api/scan/status      (public operational telemetry)\n")
	fmt.Printf("  POST /api/scan/register    (register qtpvk1... -> returns per-account X-Scan-Token)\n")
	fmt.Printf("  GET  /api/scan/notes       (Header: X-Scan-Token -> returns ONLY your matched compact_outputs in < 50ms)\n")
	fmt.Printf("  GET  /api/scan/events      (Header: X-Scan-Token -> real-time per-account SSE stream)\n")

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	log.Printf("[pqpay scan-server] Received %v, flushing state and zeroizing viewing seeds...", sig)
	srv.Stop()
	log.Printf("[pqpay scan-server] Clean shutdown complete.")
}

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBoolDefault(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	return strings.EqualFold(v, "true") || v == "1" || strings.EqualFold(v, "yes")
}

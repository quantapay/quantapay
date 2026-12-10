// Command pqpay-desktop runs the zero-dependency QuantaPay Desktop Wallet for
// Windows, macOS, and Linux, serving embedded verified wallet assets strictly
// over 127.0.0.1 with ephemeral session authentication, strict CSP, OS-level
// 0600 AES-256-GCM vault storage, and optional RFC 1928 Tor SOCKS5 proxying.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"syscall"

	"pqpay/pkg/buildinfo"
	"pqpay/pkg/desktop"
)

func openBrowser(targetURL string) error {
	switch runtime.GOOS {
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", targetURL).Start()
	case "darwin":
		return exec.Command("open", targetURL).Start()
	default:
		return exec.Command("xdg-open", targetURL).Start()
	}
}

func main() {
	showVersion := flag.Bool("version", false, "print desktop wallet version and exit")
	dataDir := flag.String("data-dir", desktop.DefaultDataDir(), "directory for OS-level 0600 encrypted vault storage")
	walletDir := flag.String("wallet-dir", "", "optional fallback wallet-web directory when assets are not embedded")
	defaultRPC := flag.String("rpc", "https://explorer.quantapay.org", "default QuantaPay sentry RPC endpoint")
	torProxy := flag.String("tor-proxy", os.Getenv("PQPAY_TOR_PROXY"), "optional Tor SOCKS5 proxy (e.g. 127.0.0.1:9050) for .onion RPC proxy")
	noBrowser := flag.Bool("no-browser", false, "print launch URL without opening system browser")
	flag.Parse()

	if *showVersion {
		fmt.Printf("pqpay-desktop %s\n", buildinfo.Version)
		return
	}

	srv, err := desktop.Start(desktop.Config{
		DataDir:    strings.TrimSpace(*dataDir),
		WalletDir:  strings.TrimSpace(*walletDir),
		DefaultRPC: strings.TrimSpace(*defaultRPC),
		TorProxy:   strings.TrimSpace(*torProxy),
		Version:    buildinfo.Version,
	})
	if err != nil {
		log.Fatalf("[pqpay-desktop] startup failed: %v", err)
	}
	defer srv.Stop()

	launchURL := srv.LaunchURL()
	log.Printf("[pqpay-desktop] Version=%s | Embedded=%v | DataDir=%s | TorProxy=%v",
		buildinfo.Version, srv.EmbeddedAssets(), strings.TrimSpace(*dataDir), strings.TrimSpace(*torProxy) != "")
	fmt.Printf("QuantaPay Desktop Wallet listening strictly on loopback:\n  %s\n", launchURL)

	if !*noBrowser {
		if err := openBrowser(launchURL); err != nil {
			log.Printf("[pqpay-desktop] could not auto-open browser (%v) — open the URL above manually.", err)
		}
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	log.Println("[pqpay-desktop] shutting down...")
}

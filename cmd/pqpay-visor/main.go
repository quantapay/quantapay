// Command pqpay-visor is QuantaPay's Phase 10.6 zero-downtime autonomous upgrade orchestrator.
// It polls verified releases (directly or over Tor SOCKS5), verifies M-of-N ML-DSA-87 release
// attestations + native Constitution pinning + SHA-256 checksums, stages immutable versioned
// binaries, schedules deterministic Canary Wave 0 -> Phased Rolling Updates, stops/restarts
// cleanly around node.key.lock, and automatically rolls back if health checks fail within 60s.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"pqpay/pkg/visor"
)

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envBool(key string, fallback bool) bool {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	return strings.EqualFold(v, "true") || v == "1" || strings.EqualFold(v, "yes")
}

func main() {
	stateDir := flag.String("state-dir", envOr("PQPAY_VISOR_STATE_DIR", "/var/lib/pqpay-visor"), "persistent immutable staging & state directory")
	binDir := flag.String("bin-dir", envOr("PQPAY_VISOR_BIN_DIR", "/usr/local/bin"), "target binary install directory")
	serviceName := flag.String("service", envOr("PQPAY_VISOR_SERVICE", "pqpayd"), "systemd service name managed by visor")
	nodeRPC := flag.String("rpc", envOr("PQPAY_VISOR_RPC", "http://127.0.0.1:8080"), "local pqpayd HTTP RPC endpoint")
	releaseURL := flag.String("release-url", envOr("PQPAY_VISOR_RELEASE_URL", "https://api.github.com/repos/quantapay/quantapay/releases/latest"), "release feed URL")
	channel := flag.String("channel", envOr("PQPAY_VISOR_CHANNEL", "testnet"), "release channel filter: testnet | mainnet | any")
	torProxy := flag.String("tor-proxy", envOr("PQPAY_VISOR_TOR_PROXY", os.Getenv("PQPAY_TOR_PROXY")), "optional Tor SOCKS5 proxy (e.g. 127.0.0.1:9050) for zero-leak pulls")
	trustedCSV := flag.String("trusted-signers", envOr("PQPAY_VISOR_TRUSTED_SIGNERS", ""), "comma-separated 64-char hex ML-DSA-87 trusted release signer IDs")
	minSigners := flag.Int("min-signers", 1, "minimum M-of-N ML-DSA-87 attestations required when trusted-signers is set")
	requireManifest := flag.Bool("require-manifest", envBool("PQPAY_VISOR_REQUIRE_MANIFEST", false), "strictly require ML-DSA-87 signed RELEASE_MANIFEST.json")
	pinConstitution := flag.Bool("pin-constitution", envBool("PQPAY_VISOR_PIN_CONSTITUTION", true), "enforce manifest ConstitutionHash == active node constitution_digest")
	autoUpgrade := flag.Bool("auto-upgrade", envBool("PQPAY_VISOR_AUTO_UPGRADE", true), "validator sovereignty switch (false = stage & verify only, never restart)")
	canary := flag.Bool("canary", envBool("PQPAY_VISOR_CANARY", false), "opt-in Wave 0 Canary node (0s rollout delay)")
	numWaves := flag.Int("waves", 10, "number of deterministic rollout waves (Wave 0 = canary, Waves 1..N-1 = rolling)")
	waveInterval := flag.Duration("wave-interval", 45*time.Second, "delay between consecutive rollout waves")
	pollInterval := flag.Duration("poll-interval", 60*time.Second, "interval between release feed checks")
	healthTimeout := flag.Duration("health-timeout", 60*time.Second, "post-upgrade active health-check deadline before automatic rollback")
	healthMinBlocks := flag.Uint64("health-min-blocks", 2, "minimum finalized block advancement required to confirm upgrade health")
	healthMinPeers := flag.Int("health-min-peers", 1, "minimum connected peers required to confirm upgrade health")
	initVersion := flag.String("init-version", envOr("PQPAY_VISOR_INIT_VERSION", ""), "seed CurrentVersion on first run so already-installed release is not restarted")
	once := flag.Bool("once", false, "run one check/apply pass and exit")
	showStatus := flag.Bool("status", false, "print persisted visor state JSON and exit")
	flag.Parse()

	trusted, err := visor.ParseTrustedSigners(*trustedCSV)
	if err != nil {
		log.Fatalf("[pqpay-visor] invalid --trusted-signers: %v", err)
	}
	reqMin := 0
	if len(trusted) > 0 || *requireManifest {
		reqMin = *minSigners
	}

	v, err := visor.New(visor.Config{
		StateDir:        *stateDir,
		BinDir:          *binDir,
		ServiceName:     *serviceName,
		NodeRPC:         *nodeRPC,
		ReleaseURL:      *releaseURL,
		Channel:         *channel,
		TorProxy:        *torProxy,
		TrustedSigners:  trusted,
		MinSigners:      reqMin,
		RequireManifest: *requireManifest,
		PinConstitution: *pinConstitution,
		AutoUpgrade:     *autoUpgrade,
		Canary:          *canary,
		NumWaves:        *numWaves,
		WaveInterval:    *waveInterval,
		PollInterval:    *pollInterval,
		HealthTimeout:   *healthTimeout,
		HealthMinBlocks: *healthMinBlocks,
		HealthMinPeers:  *healthMinPeers,
		InitVersion:     *initVersion,
	})
	if err != nil {
		log.Fatalf("[pqpay-visor] init failed: %v", err)
	}

	if *showStatus {
		raw, _ := json.MarshalIndent(v.State(), "", "  ")
		fmt.Println(string(raw))
		return
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		sig := <-sigCh
		log.Printf("[pqpay-visor] Received %v, shutting down cleanly...", sig)
		cancel()
	}()

	sigMode := "SHA-256 (testnet)"
	if len(trusted) > 0 || *requireManifest {
		sigMode = fmt.Sprintf("ML-DSA-87 %d-of-%d + Constitution Gate", reqMin, len(trusted))
	}
	log.Printf("[pqpay-visor] STARTED | service=%s | channel=%s | auto=%v | canary=%v | waves=%d×%v | tor=%v | auth=%s",
		*serviceName, *channel, *autoUpgrade, *canary, *numWaves, *waveInterval, strings.TrimSpace(*torProxy) != "", sigMode)

	if *once {
		res, err := v.CheckAndApplyOnce(ctx)
		if err != nil {
			log.Fatalf("[pqpay-visor] once error: %v", err)
		}
		raw, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(raw))
		return
	}

	v.RunLoop(ctx)
}

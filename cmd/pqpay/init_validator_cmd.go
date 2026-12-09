package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"pqpay/pkg/bootstrap"
)

func runInitValidatorCmd(args []string) {
	fs := flag.NewFlagSet("init-validator", flag.ExitOnError)
	checkOnly := fs.Bool("check", false, "audit local validator security posture & live Constitution match without modifying files")
	network := fs.String("network", "testnet", "target network profile: testnet | mainnet")
	moniker := fs.String("moniker", "", "operator moniker (1..48 safe chars, required unless --check)")
	rewardAddr := fs.String("reward-addr", "", "offline cold qtpzk1... payout address for 80% block rewards (required unless --allow-local-reward)")
	allowLocalReward := fs.Bool("allow-local-reward", false, "dev escape hatch: allow rewards to go to hot node.key address")
	dataDir := fs.String("data-dir", "/var/lib/pqpay", "persistent data directory for node.key, KV store, and WAL")
	configDir := fs.String("config-dir", "/etc/pqpay", "config directory for 0600 pqpayd.env and visor.env")
	systemdDir := fs.String("systemd-dir", "/etc/systemd/system", "systemd unit directory")
	binDir := fs.String("bin-dir", "/usr/local/bin", "installed binary directory")
	visorStateDir := fs.String("visor-state-dir", "/var/lib/pqpay-visor", "pqpay-visor immutable staging directory")
	torDir := fs.String("tor-dir", "/etc/tor/torrc.d", "Tor drop-in config directory")
	serviceUser := fs.String("user", "pqpay", "unprivileged system user running pqpayd")
	p2pListen := fs.String("p2p-listen", "", "P2P listen address (defaults to 127.0.0.1:9000 with --tor, else 0.0.0.0:9000)")
	rpcListen := fs.String("rpc-listen", "127.0.0.1:8080", "HTTP RPC listen address (strictly loopback unless --allow-public-rpc)")
	allowPublicRPC := fs.Bool("allow-public-rpc", false, "explicitly allow non-loopback RPC binding")
	peersCSV := fs.String("peers", "", "comma-separated bootstrap seed peers (defaults to network profile seeds)")
	validatorsCSV := fs.String("validators", "", "comma-separated 64-hex genesis validator IDs (defaults to network profile)")
	wsCheckpoint := fs.String("ws-checkpoint", "", "pinned Weak Subjectivity Checkpoint(s) HEIGHT:ROOT (required on mainnet)")
	torOnly := fs.Bool("tor", false, "zero-leak Tor-only mode (0 inbound clearnet ports, Tor SOCKS5 peering + v3 .onion P2P)")
	torProxy := fs.String("tor-proxy", "127.0.0.1:9050", "Tor SOCKS5 proxy address used with --tor")
	enableVisor := fs.Bool("visor", true, "configure pull-only pqpay-visor autonomous rolling upgrade sidecar")
	autoUpgrade := fs.Bool("auto-upgrade", true, "validator sovereignty switch in pqpay-visor (false = stage & verify only)")
	canary := fs.Bool("canary", false, "opt-in Wave 0 Canary node in pqpay-visor")
	trustedSigners := fs.String("trusted-signers", "", "comma-separated 64-hex ML-DSA-87 release signer IDs for pqpay-visor")
	requireManifest := fs.Bool("require-manifest", false, "require ML-DSA-87 signed RELEASE_MANIFEST.json (always true on mainnet)")
	initVersion := fs.String("init-version", "", "initial installed release tag seeded to pqpay-visor")
	oraclePriceUSD := fs.String("oracle-price-usd", "", "optional validator QTP/USD reference price feed")
	outputDir := fs.String("output-dir", "", "optional sandboxed root directory to write configs without touching host /etc or /var/lib")
	dryRun := fs.Bool("dry-run", false, "generate/validate files without modifying systemd or UFW firewall")
	applySys := fs.Bool("apply", false, "apply systemd daemon-reload, enable --now services, and optionally UFW firewall (requires sudo)")
	configureUFW := fs.Bool("ufw", false, "when --apply is set, configure least-privilege UFW firewall rules")
	rpcCheckURL := fs.String("rpc", "", "optional live RPC base URL (e.g. http://127.0.0.1:8080) for --check")
	jsonOut := fs.Bool("json", false, "emit machine-readable JSON output")
	_ = fs.Parse(args)

	if *checkOnly {
		envPath := strings.TrimRight(*configDir, "/") + "/pqpayd.env"
		rep, err := bootstrap.AuditPosture(*network, *dataDir, envPath, *rpcCheckURL)
		if err != nil {
			fatal(err)
		}
		if *jsonOut {
			raw, _ := json.MarshalIndent(rep, "", "  ")
			fmt.Println(string(raw))
		} else {
			fmt.Printf("=== QuantaPay Validator Security Posture (%s) ===\n", *network)
			for _, c := range rep.Checks {
				mark := "PASS"
				if !c.Passed {
					mark = "FAIL"
				}
				fmt.Printf("  [%s] %-20s %s\n", mark, c.Name, c.Detail)
			}
			fmt.Printf("Overall Healthy: %v\n", rep.Healthy)
		}
		if !rep.Healthy {
			os.Exit(1)
		}
		return
	}

	splitCSV := func(raw string) []string {
		var out []string
		for _, part := range strings.Split(raw, ",") {
			if s := strings.TrimSpace(part); s != "" {
				out = append(out, s)
			}
		}
		return out
	}

	res, err := bootstrap.Run(bootstrap.Options{
		Network:          *network,
		Moniker:          *moniker,
		RewardAddr:       *rewardAddr,
		AllowLocalReward: *allowLocalReward,
		DataDir:          *dataDir,
		ConfigDir:        *configDir,
		SystemdDir:       *systemdDir,
		BinDir:           *binDir,
		VisorStateDir:    *visorStateDir,
		TorDir:           *torDir,
		ServiceUser:      *serviceUser,
		P2PListen:        *p2pListen,
		RPCListen:        *rpcListen,
		AllowPublicRPC:   *allowPublicRPC,
		Peers:            splitCSV(*peersCSV),
		Validators:       splitCSV(*validatorsCSV),
		WeakSubjectivity: *wsCheckpoint,
		TorOnly:          *torOnly,
		TorProxy:         *torProxy,
		EnableVisor:      *enableVisor,
		AutoUpgrade:      *autoUpgrade,
		Canary:           *canary,
		TrustedSigners:   *trustedSigners,
		RequireManifest:  *requireManifest,
		InitVersion:      *initVersion,
		OraclePriceUSD:   *oraclePriceUSD,
		OutputRoot:       *outputDir,
		DryRun:           *dryRun,
		ApplySystem:      *applySys,
		ConfigureUFW:     *configureUFW,
	})
	if err != nil {
		fatal(err)
	}

	if *jsonOut {
		raw, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(raw))
		return
	}

	fmt.Println("=== QuantaPay Safe Zero-Touch Validator Bootstrap Complete ===")
	fmt.Printf("Network            : %s\n", res.Network)
	fmt.Printf("Moniker            : %s\n", res.Moniker)
	fmt.Printf("Constitution Pin   : %s\n", res.ConstitutionHash)
	fmt.Printf("Validator ID (PQ)  : %s\n", res.ValidatorID)
	fmt.Printf("SpendPKHash        : %s (new_key=%v, local-only 0600)\n", res.SpendPKHash, res.CreatedNewKey)
	fmt.Printf("Cold Reward Addr   : %s... (%d chars)\n", res.RewardAddress[:min(44, len(res.RewardAddress))], len(res.RewardAddress))
	fmt.Printf("Tor-Only Mode      : %v\n", res.TorOnly)
	fmt.Printf("Visor Orchestrator : enabled=%v auto_upgrade=%v\n", res.VisorEnabled, res.AutoUpgrade)
	fmt.Printf("BFT Safety Gate    : sync-only until explicit on-chain BondTx (min %d QTP)\n", res.MinStakeQTP)
	fmt.Println("\nFiles Written:")
	for _, f := range res.FilesWritten {
		fmt.Printf("  - [%s] %s\n", f.Mode, f.Path)
	}
	if !res.AppliedSystem {
		fmt.Println("\nSystemd Activation Commands (run with --apply on target Linux host):")
		for _, c := range res.SystemdCommands {
			fmt.Printf("  sudo %s\n", strings.Join(c, " "))
		}
		fmt.Println("\nLeast-Privilege UFW Firewall Plan:")
		for _, c := range res.FirewallCommands {
			fmt.Printf("  sudo %s\n", strings.Join(c, " "))
		}
	} else {
		fmt.Println("\nSystemd Services Activated: pqpayd (and pqpay-visor if enabled) are now syncing!")
	}
	fmt.Println("\nNext Step (once synced to tip — operator-controlled BFT voting activation):")
	fmt.Printf("  %s\n", res.BondCommand)
}

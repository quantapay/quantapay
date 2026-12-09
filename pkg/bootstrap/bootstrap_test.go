package bootstrap

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/storage"
	"pqpay/pkg/zkpool"
)

func TestSafeZeroTouchBootstrapTorVisorIdempotencyAndAudit(t *testing.T) {
	coldID, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("GenerateIdentity: %v", err)
	}
	coldAddr := zkpool.NewZKWallet(coldID).Address().Encode()

	root := t.TempDir()
	opts := Options{
		Network:     "testnet",
		Moniker:     "no-kyc-tor-val-01",
		RewardAddr:  coldAddr,
		TorOnly:     true,
		EnableVisor: true,
		AutoUpgrade: true,
		OutputRoot:  root,
		DryRun:      true,
	}

	res1, err := Run(opts)
	if err != nil {
		t.Fatalf("Run 1 failed: %v", err)
	}
	if !res1.CreatedNewKey || !res1.TorOnly || !res1.SyncOnlyUntilBond || res1.RewardAddress != coldAddr {
		t.Fatalf("unexpected bootstrap result: %+v", res1)
	}
	// Tor-only firewall plan MUST open zero inbound TCP ports (only default deny incoming + allow outgoing).
	if len(res1.FirewallCommands) != 2 {
		t.Fatalf("expected zero inbound UFW allow rules in Tor-only mode, got %v", res1.FirewallCommands)
	}

	// Verify generated pqpayd.env has strict 0600 perms, cold reward addr, TorAll=true, sync-only mode, and 127.0.0.1 RPC!
	envPath := prefixPath(root, "/etc/pqpay/pqpayd.env")
	fi, err := os.Stat(envPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("pqpayd.env permissions must be 0600, err=%v mode=%v", err, fi)
	}
	envText, _ := os.ReadFile(envPath)
	for _, want := range []string{
		"PQPAY_CHAIN_ID=quantapay-testnet-1",
		"PQPAY_P2P_LISTEN=127.0.0.1:9000",
		"PQPAY_RPC_LISTEN=127.0.0.1:8080",
		"PQPAY_VALIDATOR_MODE=false",
		"PQPAY_TOR_ALL=true",
		"PQPAY_TOR_PROXY=127.0.0.1:9050",
		"PQPAY_REWARD_ADDR=" + coldAddr,
		"PQPAY_REWARD_EPOCH_BLOCKS=60",
		"PQPAY_ORACLE_EPOCH_BLOCKS=60",
	} {
		if !strings.Contains(string(envText), want) {
			t.Fatalf("pqpayd.env missing %q:\n%s", want, string(envText))
		}
	}

	// Verify hardened systemd directives and Tor v3 P2P-only onion service!
	unitText, _ := os.ReadFile(prefixPath(root, "/etc/systemd/system/pqpayd.service"))
	for _, want := range []string{"NoNewPrivileges=true", "ProtectSystem=strict", "MemoryDenyWriteExecute=true", "RestrictNamespaces=true"} {
		if !strings.Contains(string(unitText), want) {
			t.Fatalf("pqpayd.service missing hardening directive %q", want)
		}
	}
	torText, _ := os.ReadFile(prefixPath(root, "/etc/tor/torrc.d/pqpay.conf"))
	if !strings.Contains(string(torText), "HiddenServicePort 9000 127.0.0.1:9000") || strings.Contains(string(torText), "8080") {
		t.Fatalf("Tor hidden service must expose P2P 9000 ONLY (never RPC 8080):\n%s", string(torText))
	}

	// Idempotent second run MUST NOT overwrite existing node.key!
	res2, err := Run(opts)
	if err != nil {
		t.Fatalf("Run 2 failed: %v", err)
	}
	if res2.CreatedNewKey || res2.ValidatorID != res1.ValidatorID || res2.SpendPKHash != res1.SpendPKHash {
		t.Fatalf("idempotent re-run mutated local identity: run1=%+v run2=%+v", res1, res2)
	}

	// Security posture auditor MUST pass on bootstrapped directory and catch loose 0644 node.key!
	rep, err := AuditPosture("testnet", res1.DataDir, envPath, "")
	if err != nil || !rep.Healthy {
		t.Fatalf("expected healthy AuditPosture, err=%v rep=%+v", err, rep)
	}
	if err := os.Chmod(filepath.Join(res1.DataDir, "node.key"), 0o644); err != nil {
		t.Fatalf("chmod: %v", err)
	}
	badRep, err := AuditPosture("testnet", res1.DataDir, envPath, "")
	if err != nil || badRep.Healthy {
		t.Fatalf("SECURITY FAILURE: AuditPosture failed to flag world-readable 0644 node.key: %+v", badRep)
	}
}

func TestBootstrapSecurityGatesMainnetInjectionAndLockContention(t *testing.T) {
	coldID, _ := pqcrypto.GenerateIdentity()
	coldAddr := zkpool.NewZKWallet(coldID).Address().Encode()

	// 1. Shell / env newline injection in moniker MUST be rejected!
	if _, err := Run(Options{
		Network:    "testnet",
		Moniker:    "evil\nPQPAY_API_TOKEN=pwned",
		RewardAddr: coldAddr,
		OutputRoot: t.TempDir(),
	}); err == nil {
		t.Fatal("SECURITY FAILURE: newline injection in moniker accepted")
	}

	// 2. Shell metacharacter injection in moniker MUST be rejected!
	if _, err := Run(Options{
		Network:    "testnet",
		Moniker:    "val$(id)",
		RewardAddr: coldAddr,
		OutputRoot: t.TempDir(),
	}); err == nil {
		t.Fatal("SECURITY FAILURE: shell metacharacter injection accepted")
	}

	// 3. Public RPC binding without explicit --allow-public-rpc MUST be rejected!
	if _, err := Run(Options{
		Network:    "testnet",
		Moniker:    "val-rpc",
		RewardAddr: coldAddr,
		RPCListen:  "0.0.0.0:8080",
		OutputRoot: t.TempDir(),
	}); err == nil {
		t.Fatal("SECURITY FAILURE: non-loopback RPC binding accepted by default")
	}

	// 4. Missing cold --reward-addr MUST be rejected by default!
	if _, err := Run(Options{
		Network:    "testnet",
		Moniker:    "val-no-reward",
		OutputRoot: t.TempDir(),
	}); err == nil {
		t.Fatal("SECURITY FAILURE: missing cold --reward-addr accepted by default")
	}

	// 5. Mainnet MUST reject missing explicit seeds and missing Weak Subjectivity Checkpoint!
	if _, err := Run(Options{
		Network:    "mainnet",
		Moniker:    "mainnet-val-01",
		RewardAddr: coldAddr,
		OutputRoot: t.TempDir(),
	}); err == nil {
		t.Fatal("SECURITY FAILURE: mainnet accepted missing explicit seeds")
	}
	if _, err := Run(Options{
		Network:    "mainnet",
		Moniker:    "mainnet-val-01",
		RewardAddr: coldAddr,
		Peers:      []string{"seed1.example.org:9000", "seed2.example.org:9000"},
		OutputRoot: t.TempDir(),
	}); err == nil {
		t.Fatal("SECURITY FAILURE: mainnet accepted missing Weak Subjectivity Checkpoint")
	}
	// Valid Mainnet with explicit seeds + Weak Subjectivity Checkpoint MUST succeed & enable Mainnet hardening!
	mRoot := t.TempDir()
	wsAnchor := "100:" + strings.Repeat("a", 64)
	mRes, err := Run(Options{
		Network:          "mainnet",
		Moniker:          "mainnet-val-01",
		RewardAddr:       coldAddr,
		Peers:            []string{"seed1.example.org:9000", "seed2.example.org:9000"},
		WeakSubjectivity: wsAnchor,
		EnableVisor:      true,
		AutoUpgrade:      false, // Operator sovereignty veto!
		OutputRoot:       mRoot,
		DryRun:           true,
	})
	if err != nil {
		t.Fatalf("valid mainnet bootstrap failed: %v", err)
	}
	if mRes.AutoUpgrade || mRes.MinStakeBootstrapQTP != 250 || mRes.MinStakeQTP != 10_000 {
		t.Fatalf("unexpected mainnet settings: %+v", mRes)
	}
	mEnv, _ := os.ReadFile(prefixPath(mRoot, "/etc/pqpay/pqpayd.env"))
	for _, want := range []string{"PQPAY_CHAIN_ID=quantapay-mainnet-1", "PQPAY_MAINNET_MONETARY=true", "PQPAY_MAINNET_STAKING=true", "PQPAY_REQUIRE_BOND=true", "PQPAY_REWARD_EPOCH_BLOCKS=600", "PQPAY_WS_CHECKPOINT=" + wsAnchor} {
		if !strings.Contains(string(mEnv), want) {
			t.Fatalf("mainnet pqpayd.env missing %q:\n%s", want, string(mEnv))
		}
	}
	vEnv, _ := os.ReadFile(prefixPath(mRoot, "/etc/pqpay/visor.env"))
	for _, want := range []string{"PQPAY_VISOR_CHANNEL=mainnet", "PQPAY_VISOR_REQUIRE_MANIFEST=true", "PQPAY_VISOR_AUTO_UPGRADE=false"} {
		if !strings.Contains(string(vEnv), want) {
			t.Fatalf("mainnet visor.env missing %q:\n%s", want, string(vEnv))
		}
	}

	// 6. Active node.key.lock contention MUST refuse bootstrap (zero accidental double-sign clobber)!
	lockRoot := t.TempDir()
	lockedDataDir := prefixPath(lockRoot, "/var/lib/pqpay")
	st, err := storage.Open(lockedDataDir)
	if err != nil {
		t.Fatalf("open lock dir: %v", err)
	}
	if err := st.AcquireExclusiveKeyLock(); err != nil {
		t.Fatalf("acquire lock: %v", err)
	}
	defer st.Close()
	if _, err := Run(Options{
		Network:    "testnet",
		Moniker:    "val-locked",
		RewardAddr: coldAddr,
		OutputRoot: lockRoot,
	}); err == nil {
		t.Fatal("SECURITY FAILURE: bootstrap ran while another pqpayd held node.key.lock")
	}

	// 7. Live RPC AuditPosture MUST detect Constitution digest mismatch!
	prof, _ := ProfileByName("testnet")
	liveRoot := t.TempDir()
	liveRes, err := Run(Options{Network: "testnet", Moniker: "live-audit", RewardAddr: coldAddr, OutputRoot: liveRoot, DryRun: true})
	if err != nil {
		t.Fatalf("live bootstrap: %v", err)
	}
	goodSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"height":              40000,
			"peer_count":          3,
			"constitution_digest": prof.ConstitutionHash,
			"node_version":        "v0.19.0-testnet",
		})
	}))
	defer goodSrv.Close()
	goodRep, err := AuditPosture("testnet", liveRes.DataDir, prefixPath(liveRoot, "/etc/pqpay/pqpayd.env"), goodSrv.URL)
	if err != nil || !goodRep.Healthy {
		t.Fatalf("expected healthy live AuditPosture, err=%v rep=%+v", err, goodRep)
	}

	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"height":              40000,
			"peer_count":          3,
			"constitution_digest": strings.Repeat("f", 64),
			"node_version":        "v0.19.0-rogue",
		})
	}))
	defer evilSrv.Close()
	evilRep, err := AuditPosture("testnet", liveRes.DataDir, prefixPath(liveRoot, "/etc/pqpay/pqpayd.env"), evilSrv.URL)
	if err != nil || evilRep.Healthy {
		t.Fatalf("SECURITY FAILURE: AuditPosture failed to catch forged Constitution digest: %+v", evilRep)
	}
}

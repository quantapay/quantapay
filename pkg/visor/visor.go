package visor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"pqpay/pkg/pqcrypto"
)

// ServiceController abstracts stopping, starting, and probing the managed pqpayd service
// (SystemdController in production; deterministic mock/process controllers in tests).
type ServiceController interface {
	Stop(ctx context.Context) error
	Start(ctx context.Context) error
	IsActive(ctx context.Context) bool
}

// SystemdController manages a Linux systemd service (default: pqpayd).
type SystemdController struct {
	ServiceName string
}

func (s SystemdController) Stop(ctx context.Context) error {
	name := s.ServiceName
	if name == "" {
		name = "pqpayd"
	}
	out, err := exec.CommandContext(ctx, "systemctl", "stop", name).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl stop %s: %w (%s)", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (s SystemdController) Start(ctx context.Context) error {
	name := s.ServiceName
	if name == "" {
		name = "pqpayd"
	}
	out, err := exec.CommandContext(ctx, "systemctl", "start", name).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl start %s: %w (%s)", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (s SystemdController) IsActive(ctx context.Context) bool {
	name := s.ServiceName
	if name == "" {
		name = "pqpayd"
	}
	err := exec.CommandContext(ctx, "systemctl", "is-active", "--quiet", name).Run()
	return err == nil
}

// Config configures a pqpay-visor orchestrator instance.
type Config struct {
	StateDir         string                        // Persistent immutable staging, backups, and state.json
	BinDir           string                        // Target binary directory (default: /usr/local/bin)
	ServiceName      string                        // Systemd unit name (default: pqpayd)
	NodeRPC          string                        // Local node HTTP RPC base URL (default: http://127.0.0.1:8080)
	ReleaseURL       string                        // GitHub Releases API URL (or custom JSON release endpoint)
	Channel          string                        // "testnet" (matches *-testnet tags) | "mainnet" (excludes -testnet) | "any"
	TorProxy         string                        // Optional Tor SOCKS5 proxy (e.g. 127.0.0.1:9050) for zero-leak pulls
	Platform         string                        // e.g. "linux-amd64" (defaults to runtime.GOOS+"-"+runtime.GOARCH)
	TrustedSigners   map[pqcrypto.Hash]struct{}    // M-of-N trusted ML-DSA-87 release signer SpendPKHashes
	MinSigners       int                           // Minimum valid trusted ML-DSA-87 signatures required
	RequireManifest  bool                          // If true, refuse releases without a verified RELEASE_MANIFEST.json
	PinConstitution  bool                          // If true (default when manifest present), enforce manifest constitution == local node
	AutoUpgrade      bool                          // Validator sovereignty switch: false = stage & verify only, never restart
	Canary           bool                          // True pins this node to Wave 0 (0s delay) for early regression detection
	NumWaves         int                           // Total deterministic rollout waves (default: 10 -> Wave 0 canary + Waves 1..9)
	WaveInterval     time.Duration                 // Wait between consecutive waves (default: 45s)
	PollInterval     time.Duration                 // Interval between release checks (default: 60s)
	HealthTimeout    time.Duration                 // Post-upgrade active health-check deadline before auto-rollback (default: 60s)
	HealthPollPeriod time.Duration                 // Poll period during health check (default: 2s)
	HealthMinBlocks  uint64                        // Minimum blocks node must advance to pass health check (default: 2)
	HealthMinPeers   int                           // Minimum peers required for health pass (default: 1)
	InitVersion      string                        // Optional initial CurrentVersion recorded once on first boot if state is empty
	Controller       ServiceController             // Defaults to SystemdController{ServiceName}
	Now              func() time.Time              // Clock hook for deterministic tests
}

// PersistedState tracks active, staged, previous, and rolled-back versions across restarts.
type PersistedState struct {
	CurrentVersion         string            `json:"current_version"`
	PreviousVersion        string            `json:"previous_version,omitempty"`
	StagedVersion          string            `json:"staged_version,omitempty"`
	LastUpgradeUTC         string            `json:"last_upgrade_utc,omitempty"`
	LastRollbackUTC        string            `json:"last_rollback_utc,omitempty"`
	LastManifestCreatedUTC string            `json:"last_manifest_created_utc,omitempty"`
	LastActivationHeight   uint64            `json:"last_activation_height,omitempty"`
	PendingSince           map[string]string `json:"pending_since,omitempty"`
	BadVersions            map[string]string `json:"bad_versions,omitempty"`
}

func isSafeReleaseTag(tag string) bool {
	if tag == "" || tag == "." || tag == ".." || len(tag) > 128 {
		return false
	}
	if strings.Contains(tag, "..") || filepath.Base(tag) != tag {
		return false
	}
	for i := 0; i < len(tag); i++ {
		c := tag[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

func parseSemverCore(ver string) ([3]uint64, string, bool) {
	s := strings.TrimPrefix(strings.TrimSpace(ver), "v")
	if s == "" {
		return [3]uint64{}, "", false
	}
	var pre string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		pre = s[idx+1:]
		s = s[:idx]
	}
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return [3]uint64{}, "", false
	}
	var nums [3]uint64
	for i := 0; i < 3; i++ {
		if parts[i] == "" {
			return [3]uint64{}, "", false
		}
		var n uint64
		for j := 0; j < len(parts[i]); j++ {
			c := parts[i][j]
			if c < '0' || c > '9' {
				return [3]uint64{}, "", false
			}
			n = n*10 + uint64(c-'0')
		}
		nums[i] = n
	}
	return nums, pre, true
}

func compareSemver(a, b string) (int, bool) {
	na, pa, oka := parseSemverCore(a)
	nb, pb, okb := parseSemverCore(b)
	if !oka || !okb {
		return 0, false
	}
	for i := 0; i < 3; i++ {
		if na[i] < nb[i] {
			return -1, true
		}
		if na[i] > nb[i] {
			return 1, true
		}
	}
	if pa == pb {
		return 0, true
	}
	if pa == "" {
		return 1, true
	}
	if pb == "" {
		return -1, true
	}
	if pa < pb {
		return -1, true
	}
	return 1, true
}

// NodeStatus captures the minimal /api/status telemetry needed for health checks & wave hashing.
type NodeStatus struct {
	Height             uint64 `json:"height"`
	PeerCount          int    `json:"peer_count"`
	ValidatorID        string `json:"validator_id"`
	ConstitutionDigest string `json:"constitution_digest"`
	ConsensusMode      string `json:"consensus_mode"`
}

// ReleaseFeed represents a GitHub Release API payload (or compatible self-hosted mirror JSON).
type ReleaseFeed struct {
	TagName    string         `json:"tag_name"`
	Draft      bool           `json:"draft"`
	Prerelease bool           `json:"prerelease"`
	Assets     []ReleaseAsset `json:"assets"`
}

// ReleaseAsset describes one downloadable file inside a ReleaseFeed.
type ReleaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
}

// CheckResult summarizes one CheckAndApplyOnce cycle for logging & tests.
type CheckResult struct {
	Action     string // "noop", "waiting_wave", "staged", "upgraded", "rolled_back", "skipped_bad", "skipped_channel"
	Version    string
	Wave       int
	WaveRemain time.Duration
	PreHeight  uint64
	PostHeight uint64
	Reason     string
}

// Visor orchestrates verified zero-downtime rolling updates for a QuantaPay validator/sentry node.
type Visor struct {
	cfg        Config
	httpClient *http.Client
	rpcClient  *http.Client
	state      PersistedState
}

// New initializes a Visor with safe production defaults and loads persisted state.
func New(cfg Config) (*Visor, error) {
	if strings.TrimSpace(cfg.StateDir) == "" {
		cfg.StateDir = "/var/lib/pqpay-visor"
	}
	if strings.TrimSpace(cfg.BinDir) == "" {
		cfg.BinDir = "/usr/local/bin"
	}
	if strings.TrimSpace(cfg.ServiceName) == "" {
		cfg.ServiceName = "pqpayd"
	}
	if strings.TrimSpace(cfg.NodeRPC) == "" {
		cfg.NodeRPC = "http://127.0.0.1:8080"
	}
	if strings.TrimSpace(cfg.ReleaseURL) == "" {
		cfg.ReleaseURL = "https://api.github.com/repos/quantapay/quantapay/releases/latest"
	}
	if strings.TrimSpace(cfg.Channel) == "" {
		cfg.Channel = "testnet"
	}
	if strings.TrimSpace(cfg.Platform) == "" {
		cfg.Platform = runtime.GOOS + "-" + runtime.GOARCH
	}
	if cfg.NumWaves <= 0 {
		cfg.NumWaves = 10
	}
	if cfg.WaveInterval <= 0 {
		cfg.WaveInterval = 45 * time.Second
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 60 * time.Second
	}
	if cfg.HealthTimeout <= 0 {
		cfg.HealthTimeout = 60 * time.Second
	}
	if cfg.HealthPollPeriod <= 0 {
		cfg.HealthPollPeriod = 2 * time.Second
	}
	if cfg.HealthMinBlocks == 0 {
		cfg.HealthMinBlocks = 2
	}
	if cfg.Controller == nil {
		cfg.Controller = SystemdController{ServiceName: cfg.ServiceName}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if err := os.MkdirAll(filepath.Join(cfg.StateDir, "releases"), 0o755); err != nil {
		return nil, fmt.Errorf("create visor releases dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(cfg.StateDir, "backups"), 0o755); err != nil {
		return nil, fmt.Errorf("create visor backups dir: %w", err)
	}

	v := &Visor{
		cfg:        cfg,
		httpClient: newHTTPClient(cfg.TorProxy, 120*time.Second),
		rpcClient:  &http.Client{Timeout: 5 * time.Second},
	}
	v.loadState()
	if v.state.CurrentVersion == "" && strings.TrimSpace(cfg.InitVersion) != "" {
		v.state.CurrentVersion = strings.TrimSpace(cfg.InitVersion)
		_ = v.saveState()
	}
	return v, nil
}

// State returns a snapshot of the visor's persisted orchestration state.
func (v *Visor) State() PersistedState {
	return v.state
}

func (v *Visor) statePath() string {
	return filepath.Join(v.cfg.StateDir, "state.json")
}

func (v *Visor) loadState() {
	raw, err := os.ReadFile(v.statePath())
	if err != nil {
		v.state = PersistedState{
			PendingSince: make(map[string]string),
			BadVersions:  make(map[string]string),
		}
		return
	}
	_ = json.Unmarshal(raw, &v.state)
	if v.state.PendingSince == nil {
		v.state.PendingSince = make(map[string]string)
	}
	if v.state.BadVersions == nil {
		v.state.BadVersions = make(map[string]string)
	}
}

func (v *Visor) saveState() error {
	raw, err := json.MarshalIndent(v.state, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := v.statePath() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, v.statePath())
}

// FetchNodeStatus polls the local node's read-only /api/status endpoint.
func (v *Visor) FetchNodeStatus(ctx context.Context) (*NodeStatus, error) {
	url := strings.TrimRight(v.cfg.NodeRPC, "/") + "/api/status"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.rpcClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("node RPC %s returned HTTP %d", url, resp.StatusCode)
	}
	var st NodeStatus
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&st); err != nil {
		return nil, err
	}
	return &st, nil
}

// FetchLatestRelease queries ReleaseURL (directly or over Tor SOCKS5).
func (v *Visor) FetchLatestRelease(ctx context.Context) (*ReleaseFeed, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.cfg.ReleaseURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "pqpay-visor/1.0")
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("release feed %s returned HTTP %d", v.cfg.ReleaseURL, resp.StatusCode)
	}
	var feed ReleaseFeed
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&feed); err != nil {
		return nil, err
	}
	return &feed, nil
}

func (v *Visor) matchesChannel(tag string) bool {
	lower := strings.ToLower(strings.TrimSpace(tag))
	if lower == "" {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(v.cfg.Channel)) {
	case "testnet":
		return strings.Contains(lower, "testnet")
	case "mainnet":
		return !strings.Contains(lower, "testnet") && !strings.Contains(lower, "devnet") && !strings.Contains(lower, "alpha") && !strings.Contains(lower, "rc")
	default:
		return true
	}
}

func findAsset(assets []ReleaseAsset, name string) (ReleaseAsset, bool) {
	for _, a := range assets {
		if a.Name == name {
			return a, true
		}
	}
	return ReleaseAsset{}, false
}

func (v *Visor) downloadBytes(ctx context.Context, url string, maxBytes int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "pqpay-visor/1.0")
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s returned HTTP %d", url, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBytes))
}

func (v *Visor) downloadVerifiedFile(ctx context.Context, url, dstPath, expectedSHA256 string, mode os.FileMode) error {
	if _, err := os.Stat(dstPath); err == nil {
		if VerifyFileSHA256(dstPath, expectedSHA256) == nil {
			return nil // Already staged & verified!
		}
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "pqpay-visor/1.0")
	resp, err := v.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s returned HTTP %d", url, resp.StatusCode)
	}
	tmp := dstPath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(f, io.LimitReader(resp.Body, 128<<20))
	syncErr := f.Sync()
	closeErr := f.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil {
		_ = os.Remove(tmp)
		if copyErr != nil {
			return copyErr
		}
		if syncErr != nil {
			return syncErr
		}
		return closeErr
	}
	if err := VerifyFileSHA256(tmp, expectedSHA256); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dstPath)
}

func atomicInstallFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp := dst + ".visor.tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	syncErr := out.Sync()
	closeErr := out.Close()
	if copyErr != nil || syncErr != nil || closeErr != nil {
		_ = os.Remove(tmp)
		if copyErr != nil {
			return copyErr
		}
		if syncErr != nil {
			return syncErr
		}
		return closeErr
	}
	return os.Rename(tmp, dst)
}

// CheckAndApplyOnce runs one full idempotent orchestration pass:
//  1. Probe active node status (ValidatorID, Height, ConstitutionDigest).
//  2. Fetch latest release feed (over Tor SOCKS5 when configured).
//  3. Verify ML-DSA-87 ReleaseManifest (M-of-N + Constitution gate) or SHA256SUMS.
//  4. Stage immutable verified binaries into <StateDir>/releases/<version>/.
//  5. Enforce Validator Sovereignty (--auto-upgrade=false -> stage only) and Canary/Wave delay.
//  6. Snapshot current binaries -> stop old (releasing node.key.lock) -> atomic install -> start new.
//  7. Run active health check (height +2 blocks & peers >= min); auto-rollback on ANY failure!
func (v *Visor) CheckAndApplyOnce(ctx context.Context) (*CheckResult, error) {
	status, err := v.FetchNodeStatus(ctx)
	if err != nil {
		return nil, fmt.Errorf("probe local node status: %w", err)
	}
	feed, err := v.FetchLatestRelease(ctx)
	if err != nil {
		return nil, fmt.Errorf("fetch release feed: %w", err)
	}
	if feed.Draft || strings.TrimSpace(feed.TagName) == "" {
		return &CheckResult{Action: "noop", Reason: "no published release"}, nil
	}
	ver := strings.TrimSpace(feed.TagName)
	if !isSafeReleaseTag(ver) {
		return nil, fmt.Errorf("unsafe release tag %q rejected", ver)
	}
	if !v.matchesChannel(ver) {
		return &CheckResult{Action: "skipped_channel", Version: ver, Reason: "channel filter mismatch"}, nil
	}
	if ver == v.state.CurrentVersion {
		return &CheckResult{Action: "noop", Version: ver, Reason: "already running latest version"}, nil
	}
	if v.state.CurrentVersion != "" {
		if cmp, ok := compareSemver(ver, v.state.CurrentVersion); ok && cmp < 0 {
			return &CheckResult{Action: "skipped_downgrade", Version: ver, Reason: fmt.Sprintf("refusing downgrade from %s to %s", v.state.CurrentVersion, ver)}, nil
		}
	}
	if badReason, isBad := v.state.BadVersions[ver]; isBad {
		return &CheckResult{Action: "skipped_bad", Version: ver, Reason: "previously auto-rolled back: " + badReason}, nil
	}

	// Required artifact filenames for this platform.
	daemonAssetName := "pqpayd-" + v.cfg.Platform
	cliAssetName := "pqpay-" + v.cfg.Platform
	daemonAsset, ok := findAsset(feed.Assets, daemonAssetName)
	if !ok {
		return &CheckResult{Action: "noop", Version: ver, Reason: "release missing asset " + daemonAssetName + " (CI may still be building)"}, nil
	}
	cliAsset, hasCLI := findAsset(feed.Assets, cliAssetName)

	// 1. Cryptographic Manifest (M-of-N ML-DSA-87 + Constitution) OR SHA256SUMS verification.
	expectedHashes := make(map[string]string)
	var activationHeight uint64
	var manifestCreatedUTC string
	manifestAsset, hasManifest := findAsset(feed.Assets, "RELEASE_MANIFEST.json")
	if hasManifest || v.cfg.RequireManifest || len(v.cfg.TrustedSigners) > 0 {
		if !hasManifest {
			return nil, fmt.Errorf("release %s missing required ML-DSA-87 signed RELEASE_MANIFEST.json", ver)
		}
		mRaw, err := v.downloadBytes(ctx, manifestAsset.BrowserDownloadURL, 2<<20)
		if err != nil {
			return nil, fmt.Errorf("download RELEASE_MANIFEST.json: %w", err)
		}
		var m ReleaseManifest
		if err := json.Unmarshal(mRaw, &m); err != nil {
			return nil, fmt.Errorf("parse RELEASE_MANIFEST.json: %w", err)
		}
		if m.Version != ver {
			return nil, fmt.Errorf("manifest version %q != release tag %q", m.Version, ver)
		}
		wantConst := ""
		if v.cfg.PinConstitution {
			wantConst = status.ConstitutionDigest
		}
		if err := VerifyManifest(&m, v.cfg.TrustedSigners, v.cfg.MinSigners, wantConst); err != nil {
			return nil, err
		}
		if v.state.LastManifestCreatedUTC != "" && m.CreatedUTC != "" {
			prevT, err1 := time.Parse(time.RFC3339, v.state.LastManifestCreatedUTC)
			curT, err2 := time.Parse(time.RFC3339, m.CreatedUTC)
			if err1 == nil && err2 == nil && curT.Before(prevT) {
				return &CheckResult{Action: "skipped_downgrade", Version: ver, Reason: fmt.Sprintf("manifest created_utc %s precedes active %s", m.CreatedUTC, v.state.LastManifestCreatedUTC)}, nil
			}
		}
		if v.state.LastActivationHeight > 0 && m.ActivationHeight > 0 && m.ActivationHeight < v.state.LastActivationHeight {
			return &CheckResult{Action: "skipped_downgrade", Version: ver, Reason: fmt.Sprintf("manifest activation_height %d precedes active %d", m.ActivationHeight, v.state.LastActivationHeight)}, nil
		}
		for name, art := range m.Artifacts {
			expectedHashes[name] = art.SHA256
		}
		activationHeight = m.ActivationHeight
		manifestCreatedUTC = m.CreatedUTC
	} else {
		sumsAsset, hasSums := findAsset(feed.Assets, "SHA256SUMS.txt")
		if !hasSums {
			return nil, fmt.Errorf("release %s missing SHA256SUMS.txt", ver)
		}
		sRaw, err := v.downloadBytes(ctx, sumsAsset.BrowserDownloadURL, 256<<10)
		if err != nil {
			return nil, fmt.Errorf("download SHA256SUMS.txt: %w", err)
		}
		expectedHashes = ParseSHA256Sums(string(sRaw))
	}

	daemonHash, ok := expectedHashes[daemonAssetName]
	if !ok {
		return nil, fmt.Errorf("verified checksums missing %s", daemonAssetName)
	}

	// 2. Stage immutable verified binaries into <StateDir>/releases/<version>/.
	stageDir := filepath.Join(v.cfg.StateDir, "releases", ver)
	stagedDaemon := filepath.Join(stageDir, "pqpayd")
	if err := v.downloadVerifiedFile(ctx, daemonAsset.BrowserDownloadURL, stagedDaemon, daemonHash, 0o755); err != nil {
		return nil, fmt.Errorf("stage %s: %w", daemonAssetName, err)
	}
	stagedCLI := filepath.Join(stageDir, "pqpay")
	if hasCLI {
		if cliHash, ok := expectedHashes[cliAssetName]; ok {
			if err := v.downloadVerifiedFile(ctx, cliAsset.BrowserDownloadURL, stagedCLI, cliHash, 0o755); err != nil {
				return nil, fmt.Errorf("stage %s: %w", cliAssetName, err)
			}
		} else {
			hasCLI = false
		}
	}

	// 3. Respect Validator Opt-Out Sovereignty (--auto-upgrade=false).
	if !v.cfg.AutoUpgrade {
		v.state.StagedVersion = ver
		_ = v.saveState()
		return &CheckResult{
			Action:  "staged",
			Version: ver,
			Reason:  "auto-upgrade disabled; verified binaries staged at " + stageDir,
		}, nil
	}

	// 4. Deterministic Canary Wave 0 -> Phased Rolling Update schedule.
	wave := ComputeWave(status.ValidatorID, ver, v.cfg.NumWaves, v.cfg.Canary)
	waveDelay := ComputeWaveDelay(status.ValidatorID, ver, v.cfg.NumWaves, v.cfg.WaveInterval, v.cfg.Canary)
	now := v.cfg.Now().UTC()
	firstSeen := now
	if rawSince, ok := v.state.PendingSince[ver]; ok {
		if parsed, perr := time.Parse(time.RFC3339, rawSince); perr == nil {
			firstSeen = parsed
		}
	} else {
		v.state.PendingSince[ver] = now.Format(time.RFC3339)
		_ = v.saveState()
	}
	if elapsed := now.Sub(firstSeen); elapsed < waveDelay {
		remain := waveDelay - elapsed
		return &CheckResult{
			Action:     "waiting_wave",
			Version:    ver,
			Wave:       wave,
			WaveRemain: remain,
			Reason:     fmt.Sprintf("wave %d rollout scheduled in %v", wave, remain.Round(time.Second)),
		}, nil
	}

	// 5. Snapshot previous known-good binaries before touching BinDir!
	backupDir := filepath.Join(v.cfg.StateDir, "backups", "prev")
	liveDaemon := filepath.Join(v.cfg.BinDir, "pqpayd")
	liveCLI := filepath.Join(v.cfg.BinDir, "pqpay")
	backupDaemon := filepath.Join(backupDir, "pqpayd")
	backupCLI := filepath.Join(backupDir, "pqpay")
	hasBackupDaemon := false
	hasBackupCLI := false
	if _, err := os.Stat(liveDaemon); err == nil {
		if err := atomicInstallFile(liveDaemon, backupDaemon, 0o755); err != nil {
			return nil, fmt.Errorf("backup live pqpayd: %w", err)
		}
		hasBackupDaemon = true
	}
	if _, err := os.Stat(liveCLI); err == nil {
		if err := atomicInstallFile(liveCLI, backupCLI, 0o755); err == nil {
			hasBackupCLI = true
		}
	}

	preHeight := status.Height
	log.Printf("[pqpay-visor] Applying verified upgrade %s (wave=%d, canary=%v, preHeight=#%d, activationHeight=#%d)",
		ver, wave, v.cfg.Canary, preHeight, activationHeight)

	// 6. Stop old node cleanly (releases exclusive node.key.lock -> zero double-sign window!) -> Install -> Start.
	if err := v.cfg.Controller.Stop(ctx); err != nil {
		return nil, fmt.Errorf("stop %s before upgrade: %w", v.cfg.ServiceName, err)
	}
	if err := atomicInstallFile(stagedDaemon, liveDaemon, 0o755); err != nil {
		_ = v.cfg.Controller.Start(ctx)
		return nil, fmt.Errorf("install staged pqpayd: %w", err)
	}
	if hasCLI {
		_ = atomicInstallFile(stagedCLI, liveCLI, 0o755)
	}
	if err := v.cfg.Controller.Start(ctx); err != nil {
		v.performRollback(ctx, ver, "start failed: "+err.Error(), hasBackupDaemon, backupDaemon, liveDaemon, hasBackupCLI, backupCLI, liveCLI)
		return &CheckResult{
			Action:    "rolled_back",
			Version:   ver,
			Wave:      wave,
			PreHeight: preHeight,
			Reason:    "start failed: " + err.Error(),
		}, nil
	}

	// 7. Active post-switch health verification (must advance >= HealthMinBlocks & hold peers within HealthTimeout).
	postStatus, healthErr := v.waitHealthy(ctx, preHeight)
	if healthErr != nil {
		v.performRollback(ctx, ver, healthErr.Error(), hasBackupDaemon, backupDaemon, liveDaemon, hasBackupCLI, backupCLI, liveCLI)
		return &CheckResult{
			Action:    "rolled_back",
			Version:   ver,
			Wave:      wave,
			PreHeight: preHeight,
			Reason:    healthErr.Error(),
		}, nil
	}

	prev := v.state.CurrentVersion
	v.state.PreviousVersion = prev
	v.state.CurrentVersion = ver
	v.state.StagedVersion = ""
	v.state.LastUpgradeUTC = v.cfg.Now().UTC().Format(time.RFC3339)
	if manifestCreatedUTC != "" {
		v.state.LastManifestCreatedUTC = manifestCreatedUTC
	}
	if activationHeight > v.state.LastActivationHeight {
		v.state.LastActivationHeight = activationHeight
	}
	delete(v.state.PendingSince, ver)
	_ = v.saveState()

	log.Printf("[pqpay-visor] UPGRADE VERIFIED: %s (wave=%d, height #%d -> #%d, peers=%d, mode=%s)",
		ver, wave, preHeight, postStatus.Height, postStatus.PeerCount, postStatus.ConsensusMode)
	return &CheckResult{
		Action:     "upgraded",
		Version:    ver,
		Wave:       wave,
		PreHeight:  preHeight,
		PostHeight: postStatus.Height,
		Reason:     "health check passed",
	}, nil
}

func (v *Visor) waitHealthy(ctx context.Context, preHeight uint64) (*NodeStatus, error) {
	deadline := time.Now().Add(v.cfg.HealthTimeout)
	wantHeight := preHeight + v.cfg.HealthMinBlocks
	var lastErr error
	var lastStatus *NodeStatus

	for {
		if time.Now().After(deadline) {
			if lastStatus != nil {
				return nil, fmt.Errorf("health check timeout (%v): height=%d (want >=%d), peers=%d (want >=%d)",
					v.cfg.HealthTimeout, lastStatus.Height, wantHeight, lastStatus.PeerCount, v.cfg.HealthMinPeers)
			}
			if lastErr != nil {
				return nil, fmt.Errorf("health check timeout (%v): last RPC error: %v", v.cfg.HealthTimeout, lastErr)
			}
			return nil, fmt.Errorf("health check timeout (%v)", v.cfg.HealthTimeout)
		}
		if !v.cfg.Controller.IsActive(ctx) {
			return nil, errors.New("pqpayd process exited / inactive during post-upgrade health check")
		}
		st, err := v.FetchNodeStatus(ctx)
		if err == nil {
			lastStatus = st
			if st.Height >= wantHeight && st.PeerCount >= v.cfg.HealthMinPeers {
				return st, nil
			}
		} else {
			lastErr = err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(v.cfg.HealthPollPeriod):
		}
	}
}

func (v *Visor) performRollback(
	ctx context.Context,
	badVersion, reason string,
	hasBackupDaemon bool, backupDaemon, liveDaemon string,
	hasBackupCLI bool, backupCLI, liveCLI string,
) {
	log.Printf("[pqpay-visor] AUTO-ROLLBACK TRIGGERED for %s! Reason: %s", badVersion, reason)
	_ = v.cfg.Controller.Stop(ctx)
	if hasBackupDaemon {
		if err := atomicInstallFile(backupDaemon, liveDaemon, 0o755); err != nil {
			log.Printf("[pqpay-visor] ERROR restoring backup pqpayd: %v", err)
		}
	}
	if hasBackupCLI {
		_ = atomicInstallFile(backupCLI, liveCLI, 0o755)
	}
	if err := v.cfg.Controller.Start(ctx); err != nil {
		log.Printf("[pqpay-visor] ERROR restarting rolled-back %s: %v", v.cfg.ServiceName, err)
	}
	v.state.BadVersions[badVersion] = reason
	v.state.LastRollbackUTC = v.cfg.Now().UTC().Format(time.RFC3339)
	delete(v.state.PendingSince, badVersion)
	_ = v.saveState()
	log.Printf("[pqpay-visor] AUTO-ROLLBACK COMPLETE: blacklisted %s and restored previous immutable binary (%s)",
		badVersion, v.state.CurrentVersion)
}

// RunLoop continuously monitors for verified releases until ctx is cancelled.
func (v *Visor) RunLoop(ctx context.Context) {
	runOnce := func() {
		res, err := v.CheckAndApplyOnce(ctx)
		if err != nil {
			log.Printf("[pqpay-visor] check error: %v", err)
			return
		}
		if res.Action != "noop" {
			log.Printf("[pqpay-visor] action=%s version=%s wave=%d reason=%s",
				res.Action, res.Version, res.Wave, res.Reason)
		}
	}
	runOnce()
	ticker := time.NewTicker(v.cfg.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runOnce()
		}
	}
}

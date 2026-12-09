package visor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"pqpay/pkg/pqcrypto"
	pqruntime "pqpay/pkg/runtime"
)

func TestReleaseManifestMOfNMLDSA87AndConstitutionGate(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pqpayd-linux-amd64"), []byte("fake-pqpayd-v0.13.0"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pqpay-linux-amd64"), []byte("fake-pqpay-v0.13.0"), 0o755); err != nil {
		t.Fatal(err)
	}

	constDigest := pqruntime.DefaultConstitution(4).Digest().Hex()
	m, err := BuildManifestFromDir("v0.13.0-testnet", "testnet", constDigest, 50000, 3, dir, nil)
	if err != nil {
		t.Fatalf("BuildManifestFromDir: %v", err)
	}

	// Generate 5 independent ML-DSA-87 reproducible-build attestors (require 3-of-5).
	signers := make([]*pqcrypto.Identity, 5)
	trusted := make(map[pqcrypto.Hash]struct{}, 5)
	for i := 0; i < 5; i++ {
		id, err := pqcrypto.GenerateIdentity()
		if err != nil {
			t.Fatalf("GenerateIdentity %d: %v", i, err)
		}
		signers[i] = id
		trusted[id.SpendPKHash] = struct{}{}
	}

	// 2 of 5 -> MUST fail threshold 3!
	_ = SignManifest(m, signers[0])
	_ = SignManifest(m, signers[1])
	if err := VerifyManifest(m, trusted, 3, constDigest); err == nil {
		t.Fatalf("expected 2-of-5 attestations to fail 3-of-5 threshold")
	}

	// Duplicate signature by signer[0] + untrusted rogue signer -> STILL MUST fail!
	rogue, _ := pqcrypto.GenerateIdentity()
	_ = SignManifest(m, signers[0])
	_ = SignManifest(m, rogue)
	if err := VerifyManifest(m, trusted, 3, constDigest); err == nil {
		t.Fatalf("expected duplicate + rogue attestations to fail 3-of-5 threshold")
	}

	// Add 3rd trusted builder -> MUST PASS!
	_ = SignManifest(m, signers[2])
	if err := VerifyManifest(m, trusted, 3, constDigest); err != nil {
		t.Fatalf("expected 3-of-5 ML-DSA-87 manifest to pass: %v", err)
	}

	// Constitutional gate mismatch -> MUST REJECT!
	if err := VerifyManifest(m, trusted, 3, "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"); err == nil {
		t.Fatalf("expected Constitutional mismatch to reject release manifest")
	}

	// Tampered artifact hash after signing -> MUST REJECT!
	tampered := *m
	tampered.Artifacts = map[string]ReleaseArtifact{
		"pqpayd-linux-amd64": {
			Filename: "pqpayd-linux-amd64",
			SHA256:   "0000000000000000000000000000000000000000000000000000000000000000",
			Size:     m.Artifacts["pqpayd-linux-amd64"].Size,
		},
		"pqpay-linux-amd64": m.Artifacts["pqpay-linux-amd64"],
	}
	if err := VerifyManifest(&tampered, trusted, 3, constDigest); err == nil {
		t.Fatalf("expected tampered artifact SHA-256 to invalidate ML-DSA-87 attestations")
	}
}

func TestDeterministicCanaryWaveScheduling(t *testing.T) {
	if w := ComputeWave("aaaa", "v0.13.0-testnet", 10, true); w != 0 {
		t.Fatalf("canary node must always land in Wave 0, got %d", w)
	}
	if d := ComputeWaveDelay("aaaa", "v0.13.0-testnet", 10, 45*time.Second, true); d != 0 {
		t.Fatalf("canary delay must be 0, got %v", d)
	}

	counts := make(map[int]int)
	for i := 0; i < 100; i++ {
		valID := pqcrypto.HashDomain("val", []byte(fmt.Sprintf("val-%d", i))).Hex()
		w := ComputeWave(valID, "v0.13.0-testnet", 10, false)
		if w < 1 || w >= 10 {
			t.Fatalf("non-canary validator landed in invalid wave %d (want 1..9)", w)
		}
		counts[w]++
	}
	// Deterministic distribution across 9 rolling waves ensures no single wave stalls 33% BFT quorum!
	for w, cnt := range counts {
		if cnt > 25 {
			t.Fatalf("wave %d overloaded with %d/100 validators", w, cnt)
		}
	}
}

type fakeController struct {
	mu      sync.Mutex
	active  bool
	stops   int
	starts  int
	onStart func()
}

func (f *fakeController) Stop(ctx context.Context) error {
	f.mu.Lock()
	f.active = false
	f.stops++
	f.mu.Unlock()
	return nil
}

func (f *fakeController) Start(ctx context.Context) error {
	f.mu.Lock()
	f.active = true
	f.starts++
	cb := f.onStart
	f.mu.Unlock()
	if cb != nil {
		cb()
	}
	return nil
}

func (f *fakeController) IsActive(ctx context.Context) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.active
}

func TestVisorEndToEndSignedUpgradeSovereigntyWaveAndAutoRollback(t *testing.T) {
	constDigest := pqruntime.DefaultConstitution(4).Digest().Hex()
	signer, _ := pqcrypto.GenerateIdentity()
	trusted := map[pqcrypto.Hash]struct{}{signer.SpendPKHash: {}}

	// Prepare release payloads: good v0.13.0-testnet and broken v0.13.1-testnet.
	goodDaemon := []byte("#!/bin/sh\necho pqpayd-v0.13.0-good\n")
	goodCLI := []byte("#!/bin/sh\necho pqpay-v0.13.0-good\n")
	badDaemon := []byte("#!/bin/sh\necho pqpayd-v0.13.1-broken\n")
	origDaemon := []byte("#!/bin/sh\necho pqpayd-v0.12.1-orig\n")

	relDir := t.TempDir()
	buildSignedManifest := func(ver string, daemonBytes, cliBytes []byte) []byte {
		sub := filepath.Join(relDir, ver)
		_ = os.MkdirAll(sub, 0o755)
		_ = os.WriteFile(filepath.Join(sub, "pqpayd-linux-amd64"), daemonBytes, 0o755)
		if cliBytes != nil {
			_ = os.WriteFile(filepath.Join(sub, "pqpay-linux-amd64"), cliBytes, 0o755)
		}
		m, err := BuildManifestFromDir(ver, "testnet", constDigest, 0, 1, sub, nil)
		if err != nil {
			t.Fatalf("BuildManifestFromDir %s: %v", ver, err)
		}
		if err := SignManifest(m, signer); err != nil {
			t.Fatalf("SignManifest %s: %v", ver, err)
		}
		raw, _ := json.Marshal(m)
		return raw
	}

	goodManifest := buildSignedManifest("v0.13.0-testnet", goodDaemon, goodCLI)
	badManifest := buildSignedManifest("v0.13.1-testnet", badDaemon, nil)

	var (
		feedMu         sync.Mutex
		activeVer      = "v0.13.0-testnet"
		tamperDownload bool
	)
	var relSrv *httptest.Server
	relSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		feedMu.Lock()
		ver := activeVer
		tamper := tamperDownload
		feedMu.Unlock()

		switch r.URL.Path {
		case "/latest":
			assets := []ReleaseAsset{
				{Name: "pqpayd-linux-amd64", BrowserDownloadURL: relSrv.URL + "/dl/" + ver + "/pqpayd-linux-amd64"},
				{Name: "RELEASE_MANIFEST.json", BrowserDownloadURL: relSrv.URL + "/dl/" + ver + "/RELEASE_MANIFEST.json"},
			}
			if ver == "v0.13.0-testnet" {
				assets = append(assets, ReleaseAsset{Name: "pqpay-linux-amd64", BrowserDownloadURL: relSrv.URL + "/dl/" + ver + "/pqpay-linux-amd64"})
			}
			_ = json.NewEncoder(w).Encode(ReleaseFeed{TagName: ver, Assets: assets})
		case "/dl/v0.13.0-testnet/RELEASE_MANIFEST.json":
			_, _ = w.Write(goodManifest)
		case "/dl/v0.13.0-testnet/pqpayd-linux-amd64":
			if tamper {
				_, _ = w.Write([]byte("MALICIOUS-BACKDOORED-BINARY"))
				return
			}
			_, _ = w.Write(goodDaemon)
		case "/dl/v0.13.0-testnet/pqpay-linux-amd64":
			_, _ = w.Write(goodCLI)
		case "/dl/v0.13.1-testnet/RELEASE_MANIFEST.json":
			_, _ = w.Write(badManifest)
		case "/dl/v0.13.1-testnet/pqpayd-linux-amd64":
			_, _ = w.Write(badDaemon)
		default:
			http.NotFound(w, r)
		}
	}))
	defer relSrv.Close()

	// Mock local pqpayd /api/status RPC server.
	var height atomic.Uint64
	var advanceBlocks atomic.Bool
	height.Store(100)
	advanceBlocks.Store(true)
	rpcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if advanceBlocks.Load() {
			height.Add(1)
		}
		_ = json.NewEncoder(w).Encode(NodeStatus{
			Height:             height.Load(),
			PeerCount:          3,
			ValidatorID:        "ab27d6faf053110a1e13b1e66712fb2ee4d64ef10b30faa7ed942ea9ff20ee63",
			ConstitutionDigest: constDigest,
			ConsensusMode:      "HotStuff Linear O(N) BFT (3/4 ML-DSA-65 QC)",
		})
	}))
	defer rpcSrv.Close()

	stateDir := t.TempDir()
	binDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(binDir, "pqpayd"), origDaemon, 0o755)
	ctrl := &fakeController{active: true}

	// 1. Tampered binary download MUST fail SHA-256 verification BEFORE touching running service!
	feedMu.Lock()
	tamperDownload = true
	feedMu.Unlock()
	vTamper, err := New(Config{
		StateDir: stateDir, BinDir: binDir, NodeRPC: rpcSrv.URL, ReleaseURL: relSrv.URL + "/latest",
		Channel: "testnet", Platform: "linux-amd64", TrustedSigners: trusted, MinSigners: 1,
		RequireManifest: true, PinConstitution: true, AutoUpgrade: true, Canary: true,
		HealthTimeout: 500 * time.Millisecond, HealthPollPeriod: 20 * time.Millisecond, Controller: ctrl,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vTamper.CheckAndApplyOnce(context.Background()); err == nil {
		t.Fatalf("expected tampered binary download to fail SHA-256 verification")
	}
	if ctrl.stops != 0 {
		t.Fatalf("visor must NOT stop pqpayd when artifact verification fails")
	}
	feedMu.Lock()
	tamperDownload = false
	feedMu.Unlock()

	// 2. Validator Sovereignty: AutoUpgrade=false stages verified binary without restarting!
	vManual, _ := New(Config{
		StateDir: stateDir, BinDir: binDir, NodeRPC: rpcSrv.URL, ReleaseURL: relSrv.URL + "/latest",
		Channel: "testnet", Platform: "linux-amd64", TrustedSigners: trusted, MinSigners: 1,
		RequireManifest: true, PinConstitution: true, AutoUpgrade: false, Canary: true, Controller: ctrl,
	})
	res, err := vManual.CheckAndApplyOnce(context.Background())
	if err != nil || res.Action != "staged" || ctrl.stops != 0 {
		t.Fatalf("expected staged with 0 restarts when AutoUpgrade=false, got res=%+v err=%v stops=%d", res, err, ctrl.stops)
	}

	// 3. Wave Delay: non-canary waits until deterministic wave clock elapses!
	now := time.Date(2026, 12, 9, 4, 0, 0, 0, time.UTC)
	vWave, _ := New(Config{
		StateDir: stateDir, BinDir: binDir, NodeRPC: rpcSrv.URL, ReleaseURL: relSrv.URL + "/latest",
		Channel: "testnet", Platform: "linux-amd64", TrustedSigners: trusted, MinSigners: 1,
		RequireManifest: true, PinConstitution: true, AutoUpgrade: true, Canary: false,
		NumWaves: 10, WaveInterval: 30 * time.Second, HealthTimeout: 1 * time.Second, HealthPollPeriod: 20 * time.Millisecond,
		Controller: ctrl, Now: func() time.Time { return now },
	})
	res, err = vWave.CheckAndApplyOnce(context.Background())
	if err != nil || res.Action != "waiting_wave" || res.Wave < 1 || ctrl.stops != 0 {
		t.Fatalf("expected waiting_wave for non-canary validator, got res=%+v err=%v", res, err)
	}

	// 4. Advance clock past wave delay -> full zero-downtime upgrade + health check PASS!
	now = now.Add(10 * time.Minute)
	res, err = vWave.CheckAndApplyOnce(context.Background())
	if err != nil || res.Action != "upgraded" || res.Version != "v0.13.0-testnet" {
		t.Fatalf("expected upgraded after wave delay, got res=%+v err=%v", res, err)
	}
	installed, _ := os.ReadFile(filepath.Join(binDir, "pqpayd"))
	if !bytes.Equal(installed, goodDaemon) {
		t.Fatalf("live pqpayd does not match verified v0.13.0-testnet binary")
	}

	// 5. Broken release v0.13.1-testnet stalls block advancement -> AUTO-ROLLBACK & BLACKLIST!
	feedMu.Lock()
	activeVer = "v0.13.1-testnet"
	feedMu.Unlock()
	advanceBlocks.Store(false) // simulate stalled/broken binary!

	vRollback, _ := New(Config{
		StateDir: stateDir, BinDir: binDir, NodeRPC: rpcSrv.URL, ReleaseURL: relSrv.URL + "/latest",
		Channel: "testnet", Platform: "linux-amd64", TrustedSigners: trusted, MinSigners: 1,
		RequireManifest: true, PinConstitution: true, AutoUpgrade: true, Canary: true,
		HealthTimeout: 150 * time.Millisecond, HealthPollPeriod: 20 * time.Millisecond, HealthMinBlocks: 2,
		Controller: ctrl,
	})
	res, err = vRollback.CheckAndApplyOnce(context.Background())
	if err != nil || res.Action != "rolled_back" {
		t.Fatalf("expected automatic rollback on stalled binary, got res=%+v err=%v", res, err)
	}
	restored, _ := os.ReadFile(filepath.Join(binDir, "pqpayd"))
	if !bytes.Equal(restored, goodDaemon) {
		t.Fatalf("auto-rollback failed to restore previous known-good v0.13.0-testnet binary!")
	}

	// Subsequent check MUST skip blacklisted v0.13.1-testnet (zero crash loop!).
	res2, err := vRollback.CheckAndApplyOnce(context.Background())
	if err != nil || res2.Action != "skipped_bad" {
		t.Fatalf("expected blacklisted bad version to be skipped, got res=%+v err=%v", res2, err)
	}
}

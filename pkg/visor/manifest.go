// Package visor implements Phase 10.6 autonomous zero-downtime global validator orchestration:
//   - M-of-N NIST Level-5 ML-DSA-87 signed reproducible release manifests bound to the native Constitution
//   - Immutable versioned artifact staging with strict SHA-256 verification
//   - Deterministic Canary Wave 0 -> Phased Rolling Update scheduling (0ms BFT chain halt)
//   - Tor SOCKS5 pull support for No-KYC .onion / IPv6-only validators
//   - 60-second active block-advancement health check with automatic rollback on failure
package visor

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"pqpay/pkg/pqcrypto"
)

const ManifestSchemaVersion = 1

// ReleaseArtifact describes one immutable deterministic build artifact in a release.
type ReleaseArtifact struct {
	Filename string `json:"filename"`
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
}

// ReleaseManifest is the canonical, constitutionally bound, M-of-N ML-DSA-87 attested
// release descriptor verified by pqpay-visor before downloading or switching binaries.
type ReleaseManifest struct {
	SchemaVersion    int                           `json:"schema_version"`
	Version          string                        `json:"version"`
	Network          string                        `json:"network"`
	ActivationHeight uint64                        `json:"activation_height,omitempty"`
	ConstitutionHash string                        `json:"constitution_hash,omitempty"`
	MinThreshold     int                           `json:"min_threshold"`
	CreatedUTC       string                        `json:"created_utc"`
	Artifacts        map[string]ReleaseArtifact    `json:"artifacts"`
	Attestations     []*pqcrypto.SignatureEnvelope `json:"attestations,omitempty"`
}

// CanonicalDigest computes the deterministic length-prefixed SHA3-256 digest over every
// security-critical manifest field (excluding Attestations so M independent builders can
// co-sign the exact same reproducible build digest).
func (m *ReleaseManifest) CanonicalDigest() pqcrypto.Hash {
	var hdr [20]byte
	binary.LittleEndian.PutUint32(hdr[0:4], uint32(m.SchemaVersion))
	binary.LittleEndian.PutUint64(hdr[4:12], m.ActivationHeight)
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(m.MinThreshold))
	names := make([]string, 0, len(m.Artifacts))
	for name := range m.Artifacts {
		names = append(names, name)
	}
	sort.Strings(names)
	binary.LittleEndian.PutUint32(hdr[16:20], uint32(len(names)))

	parts := make([][]byte, 0, 5+len(names)*3)
	parts = append(parts,
		hdr[:],
		[]byte(strings.TrimSpace(m.Version)),
		[]byte(strings.ToLower(strings.TrimSpace(m.Network))),
		[]byte(strings.ToLower(strings.TrimSpace(m.ConstitutionHash))),
		[]byte(strings.TrimSpace(m.CreatedUTC)),
	)
	for _, name := range names {
		art := m.Artifacts[name]
		var sz [8]byte
		binary.LittleEndian.PutUint64(sz[:], uint64(art.Size))
		parts = append(parts,
			[]byte(art.Filename),
			[]byte(strings.ToLower(strings.TrimSpace(art.SHA256))),
			sz[:],
		)
	}
	return pqcrypto.HashDomain("pqpay.release.manifest.v1", parts...)
}

// SignManifest attaches (or updates) signer's NIST Level-5 ML-DSA-87 attestation over m.
func SignManifest(m *ReleaseManifest, signer *pqcrypto.Identity) error {
	if m == nil || signer == nil {
		return errors.New("manifest and signer required")
	}
	if m.SchemaVersion == 0 {
		m.SchemaVersion = ManifestSchemaVersion
	}
	digest := m.CanonicalDigest()
	sig, err := pqcrypto.SignMessage(signer.SpendKey, pqcrypto.CtxReleaseAttest, digest[:])
	if err != nil {
		return fmt.Errorf("ML-DSA-87 sign release manifest: %w", err)
	}
	signerHash := pqcrypto.PubKeyHash(sig)
	filtered := make([]*pqcrypto.SignatureEnvelope, 0, len(m.Attestations)+1)
	for _, existing := range m.Attestations {
		if existing != nil && pqcrypto.PubKeyHash(existing) != signerHash {
			filtered = append(filtered, existing)
		}
	}
	filtered = append(filtered, sig)
	sort.Slice(filtered, func(i, j int) bool {
		return pqcrypto.PubKeyHash(filtered[i]).Hex() < pqcrypto.PubKeyHash(filtered[j]).Hex()
	})
	m.Attestations = filtered
	return nil
}

// VerifyManifest validates structural integrity, optional Constitutional hash pinning,
// and M-of-N distinct trusted ML-DSA-87 attestations over m.CanonicalDigest().
func VerifyManifest(
	m *ReleaseManifest,
	trustedSigners map[pqcrypto.Hash]struct{},
	minSigners int,
	expectedConstitutionHash string,
) error {
	if m == nil {
		return errors.New("nil release manifest")
	}
	if m.SchemaVersion != ManifestSchemaVersion {
		return fmt.Errorf("unsupported release manifest schema version %d", m.SchemaVersion)
	}
	if strings.TrimSpace(m.Version) == "" {
		return errors.New("release manifest missing version")
	}
	if len(m.Artifacts) == 0 {
		return errors.New("release manifest has no artifacts")
	}
	for key, art := range m.Artifacts {
		if art.Filename == "" || art.Filename != key {
			return fmt.Errorf("artifact key/filename mismatch: %q vs %q", key, art.Filename)
		}
		if len(art.SHA256) != 64 {
			return fmt.Errorf("artifact %s invalid sha256 length %d", key, len(art.SHA256))
		}
		if _, err := hex.DecodeString(art.SHA256); err != nil {
			return fmt.Errorf("artifact %s invalid sha256 hex: %w", key, err)
		}
		if art.Size <= 0 {
			return fmt.Errorf("artifact %s invalid non-positive size %d", key, art.Size)
		}
	}

	wantConst := strings.ToLower(strings.TrimSpace(expectedConstitutionHash))
	if wantConst != "" {
		gotConst := strings.ToLower(strings.TrimSpace(m.ConstitutionHash))
		if gotConst != wantConst {
			return fmt.Errorf("constitutional gate rejected release %s: manifest constitution %q != active %q",
				m.Version, gotConst, wantConst)
		}
	}

	reqThreshold := minSigners
	if m.MinThreshold > reqThreshold && len(trustedSigners) > 0 {
		reqThreshold = m.MinThreshold
	}
	if len(trustedSigners) > 0 || reqThreshold > 0 {
		if reqThreshold <= 0 {
			reqThreshold = 1
		}
		if len(trustedSigners) < reqThreshold {
			return fmt.Errorf("trusted signer set size %d < required threshold %d", len(trustedSigners), reqThreshold)
		}
		digest := m.CanonicalDigest()
		seen := make(map[pqcrypto.Hash]struct{}, len(m.Attestations))
		valid := 0
		for _, att := range m.Attestations {
			if att == nil || att.Alg != pqcrypto.SigAlgMLDSA87 {
				continue
			}
			pkHash := pqcrypto.PubKeyHash(att)
			if _, trusted := trustedSigners[pkHash]; !trusted {
				continue
			}
			if _, dup := seen[pkHash]; dup {
				continue
			}
			if err := pqcrypto.VerifyMessage(att, pqcrypto.CtxReleaseAttest, digest[:]); err != nil {
				continue
			}
			seen[pkHash] = struct{}{}
			valid++
		}
		if valid < reqThreshold {
			return fmt.Errorf("insufficient ML-DSA-87 release attestations for %s: got %d valid trusted signatures, need %d",
				m.Version, valid, reqThreshold)
		}
	}
	return nil
}

// ParseTrustedSigners parses a comma-separated list of 64-char hex ML-DSA-87 SpendPKHashes.
func ParseTrustedSigners(csv string) (map[pqcrypto.Hash]struct{}, error) {
	out := make(map[pqcrypto.Hash]struct{})
	for _, raw := range strings.Split(csv, ",") {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		h, err := pqcrypto.ParseHash(trimmed)
		if err != nil {
			return nil, fmt.Errorf("invalid trusted signer hash %q: %w", trimmed, err)
		}
		out[h] = struct{}{}
	}
	return out, nil
}

// ComputeFileSHA256 computes the lowercase hex SHA-256 digest and byte size of path.
func ComputeFileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// VerifyFileSHA256 verifies that path matches expectedHex exactly.
func VerifyFileSHA256(path, expectedHex string) error {
	got, _, err := ComputeFileSHA256(path)
	if err != nil {
		return err
	}
	want := strings.ToLower(strings.TrimSpace(expectedHex))
	if got != want {
		return fmt.Errorf("SHA-256 mismatch for %s: got %s, want %s", filepath.Base(path), got, want)
	}
	return nil
}

// ParseSHA256Sums parses standard GNU coreutils `sha256sum` output ("<hex>  <filename>").
func ParseSHA256Sums(raw string) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		sum := strings.ToLower(fields[0])
		name := strings.TrimPrefix(fields[1], "*")
		name = filepath.Base(name)
		if len(sum) == 64 {
			if _, err := hex.DecodeString(sum); err == nil {
				out[name] = sum
			}
		}
	}
	return out
}

// BuildManifestFromDir builds an unsigned ReleaseManifest covering every file in dir
// matching filenames (or all non-manifest regular files in dir when filenames is empty).
func BuildManifestFromDir(
	version, network, constitutionHash string,
	activationHeight uint64,
	minThreshold int,
	dir string,
	filenames []string,
) (*ReleaseManifest, error) {
	if strings.TrimSpace(version) == "" {
		return nil, errors.New("version required")
	}
	if minThreshold <= 0 {
		minThreshold = 1
	}
	if strings.TrimSpace(network) == "" {
		network = "testnet"
	}

	var targets []string
	if len(filenames) > 0 {
		targets = append(targets, filenames...)
	} else {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			if name == "RELEASE_MANIFEST.json" || name == "SHA256SUMS.txt" || strings.HasSuffix(name, ".tmp") {
				continue
			}
			targets = append(targets, name)
		}
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("no release artifacts found in %s", dir)
	}

	artifacts := make(map[string]ReleaseArtifact, len(targets))
	for _, name := range targets {
		full := filepath.Join(dir, name)
		sum, sz, err := ComputeFileSHA256(full)
		if err != nil {
			return nil, fmt.Errorf("hash %s: %w", full, err)
		}
		artifacts[name] = ReleaseArtifact{
			Filename: name,
			SHA256:   sum,
			Size:     sz,
		}
	}
	return &ReleaseManifest{
		SchemaVersion:    ManifestSchemaVersion,
		Version:          strings.TrimSpace(version),
		Network:          strings.ToLower(strings.TrimSpace(network)),
		ActivationHeight: activationHeight,
		ConstitutionHash: strings.ToLower(strings.TrimSpace(constitutionHash)),
		MinThreshold:     minThreshold,
		CreatedUTC:       time.Now().UTC().Format(time.RFC3339),
		Artifacts:        artifacts,
	}, nil
}

// ComputeWave deterministically assigns a validator to a rollout wave:
//   - Canary nodes (--canary=true) ALWAYS run in Wave 0 (0s delay) so regressions catch early.
//   - Standard nodes deterministically hash (ValidatorID, Version) into Waves 1..numWaves-1
//     so at most 1/(numWaves-1) of stake restarts simultaneously (0ms BFT chain halt even at 10,000+ nodes!).
func ComputeWave(validatorIDHex, version string, numWaves int, canary bool) int {
	if canary || numWaves <= 1 {
		return 0
	}
	h := pqcrypto.HashDomain("pqpay.visor.wave.v1",
		[]byte(strings.ToLower(strings.TrimSpace(validatorIDHex))),
		[]byte(strings.TrimSpace(version)),
	)
	return 1 + int(binary.LittleEndian.Uint64(h[:8])%uint64(numWaves-1))
}

// ComputeWaveDelay returns the exact wait duration before this validator performs its restart.
func ComputeWaveDelay(validatorIDHex, version string, numWaves int, waveInterval time.Duration, canary bool) time.Duration {
	if waveInterval <= 0 {
		return 0
	}
	wave := ComputeWave(validatorIDHex, version, numWaves, canary)
	return time.Duration(wave) * waveInterval
}

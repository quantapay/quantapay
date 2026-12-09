package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"pqpay/pkg/pqcrypto"
	pqruntime "pqpay/pkg/runtime"
	"pqpay/pkg/visor"
)

func runReleaseCmd(args []string) {
	if len(args) < 1 {
		releaseUsage()
		os.Exit(2)
	}
	switch args[0] {
	case "keygen":
		runReleaseKeygen(args[1:])
	case "sign":
		runReleaseSign(args[1:])
	case "verify":
		runReleaseVerify(args[1:])
	default:
		releaseUsage()
		os.Exit(2)
	}
}

func releaseUsage() {
	fmt.Println("Usage: pqpay release <keygen|sign|verify> [flags]")
	fmt.Println("  pqpay release keygen --out=release.key")
	fmt.Println("  pqpay release sign   --key=release.key --version=v0.13.0-testnet --dir=dist --out=dist/RELEASE_MANIFEST.json [--constitution=<hex>] [--min-threshold=1]")
	fmt.Println("  pqpay release verify --manifest=dist/RELEASE_MANIFEST.json --trusted-signers=<hex,...> --min-signers=1 [--dir=dist]")
}

func loadReleaseSignerKey(path string) (*pqcrypto.Identity, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	decoded, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(decoded) != 32 {
		return nil, fmt.Errorf("invalid 32-byte hex release key in %s", path)
	}
	var seed [32]byte
	copy(seed[:], decoded)
	return pqcrypto.DeriveIdentityFromSeed(seed)
}

func runReleaseKeygen(args []string) {
	fs := flag.NewFlagSet("release keygen", flag.ExitOnError)
	outPath := fs.String("out", "release-signer.key", "output path for 0600 ML-DSA-87 release signing seed")
	_ = fs.Parse(args)

	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		fatal(err)
	}
	id, err := pqcrypto.DeriveIdentityFromSeed(seed)
	if err != nil {
		fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(*outPath), 0o700); err != nil {
		fatal(err)
	}
	if err := os.WriteFile(*outPath, []byte(hex.EncodeToString(seed[:])+"\n"), 0o600); err != nil {
		fatal(err)
	}
	fmt.Printf("Generated ML-DSA-87 release signing key: %s (mode 0600)\n", *outPath)
	fmt.Printf("Trusted Signer ID (--trusted-signers)  : %s\n", id.SpendPKHash.Hex())
}

func runReleaseSign(args []string) {
	fs := flag.NewFlagSet("release sign", flag.ExitOnError)
	keyPath := fs.String("key", "", "path to 32-byte hex ML-DSA-87 release signing key")
	version := fs.String("version", "", "release version tag (e.g. v0.13.0-testnet)")
	network := fs.String("network", "testnet", "target network (testnet or mainnet)")
	dir := fs.String("dir", "dist", "directory containing reproducible release binaries")
	outPath := fs.String("out", "", "output path for RELEASE_MANIFEST.json (defaults to <dir>/RELEASE_MANIFEST.json; co-signs if already present)")
	constitution := fs.String("constitution", "", "expected native Constitution digest hex (defaults to canonical DefaultConstitution(4))")
	actHeight := fs.Uint64("activation-height", 0, "optional consensus activation height")
	minThreshold := fs.Int("min-threshold", 1, "M-of-N ML-DSA-87 attestations required")
	_ = fs.Parse(args)

	if *keyPath == "" {
		fatal(fmt.Errorf("--key is required"))
	}
	signer, err := loadReleaseSignerKey(*keyPath)
	if err != nil {
		fatal(err)
	}
	manifestPath := *outPath
	if manifestPath == "" {
		manifestPath = filepath.Join(*dir, "RELEASE_MANIFEST.json")
	}

	var manifest *visor.ReleaseManifest
	if existingRaw, err := os.ReadFile(manifestPath); err == nil {
		var existing visor.ReleaseManifest
		if uerr := json.Unmarshal(existingRaw, &existing); uerr != nil {
			fatal(fmt.Errorf("parse existing manifest %s for co-signing: %w", manifestPath, uerr))
		}
		manifest = &existing
	} else {
		constHex := strings.TrimSpace(*constitution)
		if constHex == "" {
			constHex = pqruntime.DefaultConstitution(4).Digest().Hex()
		}
		manifest, err = visor.BuildManifestFromDir(*version, *network, constHex, *actHeight, *minThreshold, *dir, nil)
		if err != nil {
			fatal(err)
		}
	}
	if err := visor.SignManifest(manifest, signer); err != nil {
		fatal(err)
	}
	raw, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		fatal(err)
	}
	raw = append(raw, '\n')
	if err := os.WriteFile(manifestPath, raw, 0o644); err != nil {
		fatal(err)
	}
	fmt.Printf("Signed %s (%s | %d artifacts | %d ML-DSA-87 attestation(s) | signer=%s)\n",
		manifestPath, manifest.Version, len(manifest.Artifacts), len(manifest.Attestations), signer.SpendPKHash.Short())
}

func runReleaseVerify(args []string) {
	fs := flag.NewFlagSet("release verify", flag.ExitOnError)
	manifestPath := fs.String("manifest", "dist/RELEASE_MANIFEST.json", "path to RELEASE_MANIFEST.json")
	trustedCSV := fs.String("trusted-signers", "", "comma-separated 64-char hex ML-DSA-87 trusted signer IDs")
	minSigners := fs.Int("min-signers", 1, "minimum trusted ML-DSA-87 attestations required")
	constitution := fs.String("constitution", "", "optional expected Constitution digest hex")
	dir := fs.String("dir", "", "optional directory to verify local artifact SHA-256 files against manifest")
	_ = fs.Parse(args)

	raw, err := os.ReadFile(*manifestPath)
	if err != nil {
		fatal(err)
	}
	var m visor.ReleaseManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		fatal(err)
	}
	trusted, err := visor.ParseTrustedSigners(*trustedCSV)
	if err != nil {
		fatal(err)
	}
	if err := visor.VerifyManifest(&m, trusted, *minSigners, *constitution); err != nil {
		fatal(err)
	}
	if *dir != "" {
		for name, art := range m.Artifacts {
			if err := visor.VerifyFileSHA256(filepath.Join(*dir, name), art.SHA256); err != nil {
				fatal(err)
			}
		}
	}
	fmt.Printf("VERIFIED RELEASE %s (%d artifacts | %d ML-DSA-87 attestations | constitution=%s)\n",
		m.Version, len(m.Artifacts), len(m.Attestations), m.ConstitutionHash)
}

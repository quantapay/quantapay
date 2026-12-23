package visor

import (
	"strings"
	"testing"

	"pqpay/pkg/pqcrypto"
)

// TestReleaseManifestCreatedUTCIsSigned verifies Pass 6-4.
func TestReleaseManifestCreatedUTCIsSigned(t *testing.T) {
	signer, _ := pqcrypto.GenerateIdentity()
	m := &ReleaseManifest{
		SchemaVersion: ManifestSchemaVersion,
		Version:       "v0.23.16-testnet",
		Network:       "quantapay-testnet-1",
		MinThreshold:  1,
		CreatedUTC:    "2026-12-24T00:00:00Z",
		Artifacts: map[string]ReleaseArtifact{
			"pqpayd-linux-amd64": {
				Filename: "pqpayd-linux-amd64",
				SHA256:   strings.Repeat("a", 64),
				Size:     1234,
			},
		},
	}
	if err := SignManifest(m, signer); err != nil {
		t.Fatalf("SignManifest: %v", err)
	}
	trusted := map[pqcrypto.Hash]struct{}{signer.SpendPKHash: {}}
	if err := VerifyManifest(m, trusted, 1, ""); err != nil {
		t.Fatalf("VerifyManifest valid: %v", err)
	}
	m.CreatedUTC = "2099-01-01T00:00:00Z"
	if err := VerifyManifest(m, trusted, 1, ""); err == nil {
		t.Fatal("expected VerifyManifest to fail when CreatedUTC is tampered (Pass 6-4)")
	}
}

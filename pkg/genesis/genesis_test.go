package genesis

import (
	"path/filepath"
	"testing"
	"time"

	"pqpay/pkg/consensus"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

func TestMainnetGenesisDeterminismAndValidation(t *testing.T) {
	founderID, _ := pqcrypto.GenerateIdentity()
	founderAddr := zkpool.NewZKWallet(founderID).Address().Encode()

	vals := make([]ValidatorEntry, 4)
	for i := 0; i < 4; i++ {
		id, _ := pqcrypto.GenerateIdentity()
		vals[i] = ValidatorEntry{
			ValidatorID: consensus.ValidatorID(id).Hex(),
			Moniker:     "genesis-eu",
		}
	}

	launchTime := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	spec1, err := NewSpec("mainnet", launchTime, founderAddr, vals)
	if err != nil {
		t.Fatalf("NewSpec mainnet: %v", err)
	}
	// Reversed validator input order MUST produce the exact same canonical GenesisHash!
	rev := []ValidatorEntry{vals[3], vals[2], vals[1], vals[0]}
	spec2, err := NewSpec("mainnet", launchTime, founderAddr, rev)
	if err != nil {
		t.Fatalf("NewSpec mainnet reversed: %v", err)
	}
	h1, err := spec1.Hash()
	if err != nil {
		t.Fatalf("hash1: %v", err)
	}
	h2, err := spec2.Hash()
	if err != nil {
		t.Fatalf("hash2: %v", err)
	}
	if h1 != h2 {
		t.Fatalf("genesis hash not deterministic across input order: %s != %s", h1.Hex(), h2.Hex())
	}

	// Save & Load round-trip.
	p := filepath.Join(t.TempDir(), "genesis.json")
	if err := SaveFile(p, spec1); err != nil {
		t.Fatalf("SaveFile: %v", err)
	}
	loaded, err := LoadFile(p)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	h3, _ := loaded.Hash()
	if h3 != h1 {
		t.Fatalf("loaded genesis hash mismatch: %s != %s", h3.Hex(), h1.Hex())
	}

	// Adversarial checks: Mainnet MUST reject missing founder address, <3 validators,
	// inflated supply >21M, or short timelock!
	if _, err := NewSpec("mainnet", launchTime, "", vals); err == nil {
		t.Fatal("expected mainnet rejection without founder_address")
	}
	if _, err := NewSpec("mainnet", launchTime, founderAddr, vals[:2]); err == nil {
		t.Fatal("expected mainnet rejection with <3 validators")
	}
	badCap := *spec1
	badCap.MonetaryPolicy.MaxSupply = monetary.DefaultMaxSupply + 1
	if err := badCap.Validate(); err == nil {
		t.Fatal("expected rejection when MaxSupply > 21M")
	}
	badTL := *spec1
	badTL.TimelockBlocks = 4
	if err := badTL.Validate(); err == nil {
		t.Fatal("expected mainnet rejection with 4-block timelock")
	}
}

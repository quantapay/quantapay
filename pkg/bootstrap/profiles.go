// Package bootstrap implements QuantaPay's Phase 10.7 Safe Zero-Touch Validator
// Bootstrap ("pqpay init-validator") embedded directly inside the signed pqpay binary.
//
// Security invariants:
//   - Zero "curl | sudo bash": operators verify one signed pqpay binary once.
//   - Zero central key management: node.key is generated strictly locally (0700/0600)
//     under kernel flock(node.key.lock) and NEVER leaves the host.
//   - Hot/cold reward separation: requires operator's offline cold qtpzk1... --reward-addr.
//   - Anti-Eclipse & Anti-Sybil: pins multiple independent seeds, native ConstitutionHash,
//     and Weak Subjectivity Checkpoints; starts in sync-only mode until the operator
//     explicitly submits an on-chain QTP BondTx ("pqpay validator register").
package bootstrap

import (
	"fmt"
	"strings"

	pqruntime "pqpay/pkg/runtime"
	"pqpay/pkg/zkpool"
)

// NetworkProfile captures immutable consensus & bootstrap defaults for a QuantaPay network.
type NetworkProfile struct {
	Name                   string   `json:"name"`
	ChainID                string   `json:"chain_id"`
	Channel                string   `json:"channel"`
	DefaultSeeds           []string `json:"default_seeds"`
	GenesisValidators      []string `json:"genesis_validators"`
	TimelockBlocks         uint64   `json:"timelock_blocks"`
	ConstitutionHash       string   `json:"constitution_hash"`
	BlockInterval          string   `json:"block_interval"`
	RewardEpochBlocks      uint64   `json:"reward_epoch_blocks"`
	RewardActivationHeight uint64   `json:"reward_activation_height"`
	OracleEpochBlocks      uint64   `json:"oracle_epoch_blocks"`
	MainnetMonetary        bool     `json:"mainnet_monetary"`
	MainnetStaking         bool     `json:"mainnet_staking"`
	RequireOnChainBond     bool     `json:"require_on_chain_bond"`
	MinStakeBootstrapQTP   uint64   `json:"min_stake_bootstrap_qtp,omitempty"`
	MinStakeQTP            uint64   `json:"min_stake_qtp"`
	RequireManifestDefault bool     `json:"require_manifest_default"`
	RequireExplicitSeeds   bool     `json:"require_explicit_seeds"`
	RequireWSCheckpoint    bool     `json:"require_ws_checkpoint"`
}

// TestnetGenesisValidators are the 3 public on-chain Testnet Genesis ML-DSA-65 ValidatorIDs.
var TestnetGenesisValidators = []string{
	"b3d7aa61081f2420052746bd3980a5a71ef0a61c6196b71b0da70aeff448f6c9",
	"d1bc9d10754ca475805135b0589eeb28b92cecd59d1aab7e2c1c5bf8094bdd86",
	"dc12560293c05450af2a931d84f3da7a9d689b87734049ce626419d32047b4f7",
}

// ProfileByName returns the verified bootstrap profile for "testnet" or "mainnet".
func ProfileByName(name string) (*NetworkProfile, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "testnet":
		constDigest := pqruntime.DefaultConstitution(4).Digest().Hex()
		return &NetworkProfile{
			Name:    "testnet",
			ChainID: zkpool.TestnetChainID,
			Channel: "testnet",
			DefaultSeeds: []string{
				"seed1.quantapay.org:9000",
				"seed2.quantapay.org:9000",
				"seed3.quantapay.org:9000",
			},
			GenesisValidators:      append([]string(nil), TestnetGenesisValidators...),
			TimelockBlocks:         4,
			ConstitutionHash:       constDigest,
			BlockInterval:          "3s",
			RewardEpochBlocks:      60,
			RewardActivationHeight: 33801,
			OracleEpochBlocks:      60,
			MainnetStaking:         false,
			RequireOnChainBond:     false,
			MinStakeQTP:            1000,
			RequireManifestDefault: false,
			RequireExplicitSeeds:   false,
			RequireWSCheckpoint:    false,
		}, nil

	case "mainnet":
		// Mainnet enforces a 7-day constitutional timelock (~201,600 blocks at 3s),
		// canonical 3s 21M monetary schedule (0.24971460 QTP/blk, 42,048,000-blk 4-year halvings),
		// Day-0 to Day-90 progressive on-chain zk-STARK bond (250 QTP -> 10,000 QTP ceiling),
		// 14-day unbonding, 600-block reward/oracle epochs, mandatory M-of-N ML-DSA-87 release
		// manifests, and explicit operator-verified multi-seed & Weak Subjectivity Checkpoint anchors.
		constDigest := pqruntime.DefaultConstitution(201_600).Digest().Hex()
		return &NetworkProfile{
			Name:                   "mainnet",
			ChainID:                zkpool.MainnetChainID,
			Channel:                "mainnet",
			DefaultSeeds:           nil,
			GenesisValidators:      nil,
			TimelockBlocks:         201_600,
			ConstitutionHash:       constDigest,
			BlockInterval:          "3s",
			RewardEpochBlocks:      600,
			RewardActivationHeight: 1,
			OracleEpochBlocks:      600,
			MainnetMonetary:        true,
			MainnetStaking:         true,
			RequireOnChainBond:     true,
			MinStakeBootstrapQTP:   250,
			MinStakeQTP:            10_000,
			RequireManifestDefault: true,
			RequireExplicitSeeds:   true,
			RequireWSCheckpoint:    true,
		}, nil

	default:
		return nil, fmt.Errorf("unsupported network %q (expected testnet or mainnet)", name)
	}
}

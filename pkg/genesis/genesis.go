// Package genesis implements deterministic, SHA3-256-verifiable Genesis files
// (genesis.json) and synchronized UTC Fair-Launch gates for QuantaPay networks.
//
// Security invariants:
//   - Validates every MonetaryPolicy against the immutable Native Constitution
//     (MaxSupply <= 21M QTP, 0% pre-mine, Epoch-0 Founder <= 10%).
//   - Binds ChainID ("quantapay-mainnet-1" / "quantapay-testnet-1") to prevent
//     cross-network P2P peering and cross-chain transaction/QC replay.
//   - Canonicalizes validator ordering so every independent operator computes
//     the exact same GenesisHash before simultaneous Block #1 launch.
package genesis

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	pqruntime "pqpay/pkg/runtime"
	"pqpay/pkg/staking"
	"pqpay/pkg/zkpool"
)

const SpecVersion uint32 = 1

// ValidatorEntry describes one Genesis BFT validator in a deterministic Genesis Spec.
type ValidatorEntry struct {
	ValidatorID string `json:"validator_id"`
	Moniker     string `json:"moniker,omitempty"`
	P2PAddr     string `json:"p2p_addr,omitempty"`
}

// Spec is the canonical, auditable Genesis configuration shared by all nodes on a network.
type Spec struct {
	Version            uint32           `json:"version"`
	ChainID            string           `json:"chain_id"`
	GenesisTimeUnix    int64            `json:"genesis_time_unix"`
	GenesisTimeRFC3339 string           `json:"genesis_time_rfc3339,omitempty"`
	BlockIntervalMs    int64            `json:"block_interval_ms"`
	TimelockBlocks     uint64           `json:"timelock_blocks"`
	OracleEpochBlocks  uint64           `json:"oracle_epoch_blocks"`
	ConstitutionHash   string           `json:"constitution_hash"`
	FounderAddress     string           `json:"founder_address,omitempty"`
	Validators         []ValidatorEntry `json:"validators"`
	MonetaryPolicy     monetary.Policy  `json:"monetary_policy"`
	StakingPolicy      staking.Policy   `json:"staking_policy"`
}

// NewSpec constructs a canonically sorted, Constitution-verified Genesis Spec for
// "mainnet" or "testnet".
func NewSpec(network string, genesisTime time.Time, founderAddr string, validators []ValidatorEntry) (*Spec, error) {
	netName := strings.ToLower(strings.TrimSpace(network))
	var (
		chainID      string
		timelock     uint64
		oracleEpoch  uint64
		monPol       monetary.Policy
		stakePol     staking.Policy
	)
	switch netName {
	case "mainnet":
		chainID = zkpool.MainnetChainID
		timelock = 201_600 // 7 days at 3s blocks
		oracleEpoch = 600
		monPol = monetary.MainnetPolicy()
		stakePol = staking.DefaultMainnetPolicy()
	case "", "testnet":
		chainID = zkpool.TestnetChainID
		timelock = 4
		oracleEpoch = 60
		monPol = monetary.DevnetFullEconomicsPolicy()
		monPol.RewardBatchEpochBlocks = 60
		monPol.RewardBatchActivationHeight = 1
		stakePol = staking.DefaultTestnetPolicy()
	default:
		return nil, fmt.Errorf("unsupported network %q (expected mainnet or testnet)", network)
	}

	var gUnix int64
	var gRFC string
	if !genesisTime.IsZero() {
		utc := genesisTime.UTC().Truncate(time.Second)
		gUnix = utc.Unix()
		gRFC = utc.Format(time.RFC3339)
	}

	sortedVals := make([]ValidatorEntry, len(validators))
	for i, v := range validators {
		sortedVals[i] = ValidatorEntry{
			ValidatorID: strings.ToLower(strings.TrimSpace(v.ValidatorID)),
			Moniker:     strings.TrimSpace(v.Moniker),
			P2PAddr:     strings.TrimSpace(v.P2PAddr),
		}
	}
	sort.Slice(sortedVals, func(i, j int) bool {
		return sortedVals[i].ValidatorID < sortedVals[j].ValidatorID
	})

	spec := &Spec{
		Version:            SpecVersion,
		ChainID:            chainID,
		GenesisTimeUnix:    gUnix,
		GenesisTimeRFC3339: gRFC,
		BlockIntervalMs:    3000,
		TimelockBlocks:     timelock,
		OracleEpochBlocks:  oracleEpoch,
		ConstitutionHash:   pqruntime.DefaultConstitution(timelock).Digest().Hex(),
		FounderAddress:     strings.TrimSpace(founderAddr),
		Validators:         sortedVals,
		MonetaryPolicy:     monPol,
		StakingPolicy:      stakePol,
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	return spec, nil
}

// Validate strictly verifies all cryptographic, monetary, constitutional, and Mainnet
// launch safety invariants on a Genesis Spec.
func (s *Spec) Validate() error {
	if s == nil {
		return errors.New("nil genesis spec")
	}
	if s.Version != SpecVersion {
		return fmt.Errorf("unsupported genesis version %d (want %d)", s.Version, SpecVersion)
	}
	cid := strings.TrimSpace(s.ChainID)
	if cid == "" || len(cid) > 64 || strings.ContainsAny(cid, " \t\r\n/\\") {
		return fmt.Errorf("invalid chain_id %q", s.ChainID)
	}
	if s.BlockIntervalMs < 100 || s.BlockIntervalMs > 60_000 {
		return fmt.Errorf("block_interval_ms %d out of bounds [100, 60000]", s.BlockIntervalMs)
	}
	if s.TimelockBlocks == 0 {
		return errors.New("timelock_blocks must be >= 1")
	}
	expectedConst := pqruntime.DefaultConstitution(s.TimelockBlocks).Digest().Hex()
	if !strings.EqualFold(strings.TrimSpace(s.ConstitutionHash), expectedConst) {
		return fmt.Errorf("constitution_hash mismatch: got %q, want %q", s.ConstitutionHash, expectedConst)
	}
	if s.MonetaryPolicy.MaxSupply == 0 || s.MonetaryPolicy.MaxSupply > monetary.DefaultMaxSupply {
		return fmt.Errorf("monetary max_supply %d violates immutable 21M cap (%d)", s.MonetaryPolicy.MaxSupply, monetary.DefaultMaxSupply)
	}
	if s.MonetaryPolicy.FounderStreamEpochs > 1 {
		return fmt.Errorf("founder_stream_epochs %d exceeds constitutional limit 1", s.MonetaryPolicy.FounderStreamEpochs)
	}
	if s.MonetaryPolicy.FounderMaxTotal > s.MonetaryPolicy.MaxSupply/10 {
		return fmt.Errorf("founder_max_total %d exceeds constitutional 10%% cap", s.MonetaryPolicy.FounderMaxTotal)
	}
	if s.MonetaryPolicy.FounderShareBps > monetary.DefaultFounderShareBps {
		return fmt.Errorf("founder_share_bps %d exceeds constitutional 20%% Epoch-0 cap", s.MonetaryPolicy.FounderShareBps)
	}
	if s.FounderAddress != "" {
		if _, err := zkpool.ParseZKAddress(s.FounderAddress); err != nil {
			return fmt.Errorf("invalid founder_address: %w", err)
		}
	}
	if len(s.Validators) == 0 {
		return errors.New("at least 1 genesis validator is required")
	}
	seen := make(map[string]bool, len(s.Validators))
	for i, v := range s.Validators {
		id := strings.ToLower(strings.TrimSpace(v.ValidatorID))
		raw, err := hex.DecodeString(id)
		if err != nil || len(raw) != 32 {
			return fmt.Errorf("validator[%d] invalid 64-char hex validator_id %q", i, v.ValidatorID)
		}
		if seen[id] {
			return fmt.Errorf("duplicate genesis validator_id %s", id)
		}
		seen[id] = true
		if i > 0 && id < strings.ToLower(strings.TrimSpace(s.Validators[i-1].ValidatorID)) {
			return errors.New("genesis validators must be canonically sorted by validator_id")
		}
	}

	// Mainnet hard launch gates (prevent accidental misconfiguration at Block #0).
	if cid == zkpool.MainnetChainID {
		if s.FounderAddress == "" {
			return errors.New("mainnet genesis requires an explicit air-gapped founder_address (qtpzk1...)")
		}
		if len(s.Validators) < 3 {
			return fmt.Errorf("mainnet genesis requires at least 3 independent BFT validators (got %d)", len(s.Validators))
		}
		if s.TimelockBlocks < 201_600 {
			return fmt.Errorf("mainnet timelock_blocks %d below 7-day minimum (201600)", s.TimelockBlocks)
		}
		if !s.StakingPolicy.RequireOnChainBond {
			return errors.New("mainnet genesis must enforce require_on_chain_bond=true")
		}
		if s.StakingPolicy.UnbondDelayBlocks < 400_000 {
			return fmt.Errorf("mainnet unbond_delay_blocks %d below 14-day minimum", s.StakingPolicy.UnbondDelayBlocks)
		}
		canon := monetary.MainnetPolicy()
		if s.MonetaryPolicy.InitialReward != canon.InitialReward || s.MonetaryPolicy.HalvingInterval != canon.HalvingInterval {
			return fmt.Errorf("mainnet monetary schedule mismatch: got reward=%d halving=%d, want %d/%d",
				s.MonetaryPolicy.InitialReward, s.MonetaryPolicy.HalvingInterval, canon.InitialReward, canon.HalvingInterval)
		}
	}
	return nil
}

// Hash computes the canonical SHA3-256 GenesisHash over the normalized JSON encoding.
func (s *Spec) Hash() (pqcrypto.Hash, error) {
	if err := s.Validate(); err != nil {
		return pqcrypto.Hash{}, err
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return pqcrypto.Hash{}, err
	}
	return pqcrypto.HashDomain("pqpay.genesis.v1", raw), nil
}

// ValidatorIDs returns the canonically sorted slice of genesis ML-DSA-65 ValidatorID hex strings.
func (s *Spec) ValidatorIDs() []string {
	out := make([]string, len(s.Validators))
	for i, v := range s.Validators {
		out[i] = strings.ToLower(strings.TrimSpace(v.ValidatorID))
	}
	return out
}

// SaveFile atomically writes a validated Genesis Spec as indented JSON (mode 0644).
func SaveFile(path string, s *Spec) error {
	if err := s.Validate(); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// LoadFile reads, parses, and strictly validates a Genesis Spec from disk.
func LoadFile(path string) (*Spec, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read genesis %s: %w", path, err)
	}
	var spec Spec
	if err := json.Unmarshal(raw, &spec); err != nil {
		return nil, fmt.Errorf("parse genesis JSON: %w", err)
	}
	if err := spec.Validate(); err != nil {
		return nil, fmt.Errorf("invalid genesis spec: %w", err)
	}
	return &spec, nil
}

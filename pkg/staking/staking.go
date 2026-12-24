// Package staking implements QuantaPay's Phase 5 Permissionless Post-Quantum
// Validator Staking Registry with ML-DSA-65 proof-of-possession registration,
// deterministic epoch-boundary dynamic BFT roster activation, unbonding cooldowns,
// and automatic 50% Byzantine equivocation slashing.
package staking

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"sort"
	"strings"
	"sync"

	"pqpay/pkg/consensus"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

const (
	StatusPending   = "PENDING_ACTIVATION"
	StatusActive    = "ACTIVE"
	StatusUnbonding = "UNBONDING"
	StatusSlashed   = "SLASHED"

	DefaultMinStakeQTP          uint64 = 100       // 100 QTP minimum testnet validator bond
	MainnetBootstrapMinStakeQTP uint64 = 250       // 250 QTP Day-0 mainnet minimum validator bond (attainable on Day 1 under 0% pre-mine)
	MainnetMinStakeQTP          uint64 = 10_000    // 10,000 QTP permanent Day-90+ anti-Sybil mainnet validator bond ceiling
	MainnetMinStakeRampBlocks   uint64 = 10_368_000 // 360-day linear ramp at 3s blocks (360 * 28,800) tracking circulating supply growth for 15-64 validators
	DefaultMinDelegationQTP     uint64 = 10        // 10 QTP minimum delegation so everyday holders can stake under a validator
	DefaultCommissionBps        uint16 = 500       // 5.00% default validator commission on delegated block rewards
	MaxCommissionBps            uint16 = 5000      // 50.00% hard cap on validator commission
	DefaultEpochBlocks          uint64 = 20        // Dynamic BFT roster updates every 20 blocks (testnet)
	MainnetEpochBlocks          uint64 = 200       // Epoch boundary every 200 blocks (~10 min on 3s mainnet)
	DefaultUnbondBlocks         uint64 = 40        // 40-block unbonding cooldown (testnet)
	MainnetUnbondBlocks         uint64 = 403_200   // 14-day unbonding cooldown at 3s blocks (Long-Range Attack weak-subjectivity defense)
	DefaultMaxActivations             int    = 2         // Rate-limited validator entry per epoch (anti-flash-Sybil)
	MainnetMaxActivations             int    = 1         // Mainnet churn cap: 1 new validator activation per epoch
	MainnetBootstrapGuardBlks         uint64 = 57_600    // 48h mainnet bootstrap guard (57,600 blks @ 3s; exact multiple of 200/600 epochs, spans up to 30 Genesis vals hitting 250 QTP auto-bond)
	DefaultMaxDelegationMultiplier    uint64 = 20        // Hard ceiling: delegated stake <= 20x validator self-bond
	DefaultSaturationCapBps           uint16 = 1500      // Cardano-style 15.00% single-validator BFT voting & reward saturation cap
	DefaultMinValidatorsForSaturation int    = 8         // Saturation activates once >= 8 active validators exist (8 * 15% = 120% > 100%)
	MainnetGenesisAutoBondBps         uint16 = 7500      // 75% auto-bonded / 25% liquid from Block #1 until 250 QTP under 0% premine
	MaxValidators                            = 64
	MaxMonikerLen                            = 48
	MaxP2PAddrLen                            = 128

	CtxStakeRegister = "pqpay.stake.register.v1"
	CtxStakeUnbond   = "pqpay.stake.unbond.v1"
	CtxStakeDelegate = "pqpay.stake.delegate.v1"
	CtxStakeUndeleg  = "pqpay.stake.undelegate.v1"
	CtxStakeClaim    = "pqpay.stake.claim.v1"
)

// Policy configures validator staking thresholds, Sybil churn limits, anti-centralization caps, and epoch timings.
type Policy struct {
	MinStakeAtomic              uint64 `json:"min_stake_atomic"`
	MinStakeBootstrapAtomic     uint64 `json:"min_stake_bootstrap_atomic,omitempty"` // Optional Day-0 floor that ramps linearly to MinStakeAtomic over MinStakeRampBlocks
	MinStakeRampBlocks          uint64 `json:"min_stake_ramp_blocks,omitempty"`      // Block horizon over which Day-0 MinStakeBootstrapAtomic ramps to MinStakeAtomic (0 = flat)
	EpochBlocks                 uint64 `json:"epoch_blocks"`
	UnbondDelayBlocks           uint64 `json:"unbond_delay_blocks"`
	MaxActivationsPerEpoch      int    `json:"max_activations_per_epoch"`
	BootstrapGuardBlocks        uint64 `json:"bootstrap_guard_blocks"`
	RequireOnChainBond          bool   `json:"require_on_chain_bond"`
	MaxDelegationMultiplier     uint64 `json:"max_delegation_multiplier,omitempty"`     // Hard cap: delegated <= MaxDelegationMultiplier * self-bond (0 = disabled)
	SaturationCapBps            uint16 `json:"saturation_cap_bps,omitempty"`            // Max single-validator BFT weight & reward share in bps (1500 = 15%, 0 = disabled)
	MinValidatorsForSaturation  int    `json:"min_validators_for_saturation,omitempty"` // Minimum active validators before saturation cap engages
	GenesisAutoBondBps          uint16 `json:"genesis_auto_bond_bps,omitempty"`         // Basis points of proposer block rewards auto-bonded until target under 0% premine
	GenesisAutoBondTargetAtomic uint64 `json:"genesis_auto_bond_target_atomic,omitempty"`
}

// EffectiveMinStakeAtomic returns the deterministic consensus-enforced minimum validator
// bond (in atomic units) at block height h. On Testnet (flat policy) it returns MinStakeAtomic;
// on Mainnet it smoothly ramps linearly from Day-0 MinStakeBootstrapAtomic (250 QTP) up to
// the permanent anti-Sybil ceiling MinStakeAtomic (10,000 QTP) over MinStakeRampBlocks (90 days),
// keeping validator entry open on Day 1 (~1.5-2.5% of circulating validator supply) without
// weakening long-term Sybil resistance.
func (p Policy) EffectiveMinStakeAtomic(height uint64) uint64 {
	ceil := p.MinStakeAtomic
	if ceil == 0 {
		ceil = DefaultMinStakeQTP * monetary.AtomicUnitsPerCoin
	}
	floor := p.MinStakeBootstrapAtomic
	if floor == 0 || p.MinStakeRampBlocks == 0 || floor >= ceil {
		return ceil
	}
	if height >= p.MinStakeRampBlocks {
		return ceil
	}
	diff := ceil - floor
	hi, lo := bits.Mul64(diff, height)
	inc, _ := bits.Div64(hi, lo, p.MinStakeRampBlocks)
	return floor + inc
}

// DefaultTestnetPolicy returns testnet-friendly staking parameters with churn and anti-centralization protection.
func DefaultTestnetPolicy() Policy {
	return Policy{
		MinStakeAtomic:             DefaultMinStakeQTP * monetary.AtomicUnitsPerCoin,
		EpochBlocks:                DefaultEpochBlocks,
		UnbondDelayBlocks:          DefaultUnbondBlocks,
		MaxActivationsPerEpoch:     DefaultMaxActivations,
		BootstrapGuardBlocks:       0,
		RequireOnChainBond:         false,
		MaxDelegationMultiplier:    DefaultMaxDelegationMultiplier,
		SaturationCapBps:           DefaultSaturationCapBps,
		MinValidatorsForSaturation: DefaultMinValidatorsForSaturation,
	}
}

// DefaultMainnetPolicy returns Sybil-hardened mainnet staking parameters requiring
// cryptographically verified on-chain Goldilocks zk-STARK bond locking, a Day-0 to Day-90
// supply-aligned progressive MinStake ramp (250 QTP -> 10,000 QTP), strict churn limits,
// anti-centralization caps (20x self-bond delegation limit & 15% water-filling saturation cap),
// 14-day unbonding, and Day-1 bootstrap protection.
func DefaultMainnetPolicy() Policy {
	return Policy{
		MinStakeAtomic:              MainnetMinStakeQTP * monetary.AtomicUnitsPerCoin,
		MinStakeBootstrapAtomic:     MainnetBootstrapMinStakeQTP * monetary.AtomicUnitsPerCoin,
		MinStakeRampBlocks:          MainnetMinStakeRampBlocks,
		EpochBlocks:                 MainnetEpochBlocks,
		UnbondDelayBlocks:           MainnetUnbondBlocks,
		MaxActivationsPerEpoch:      MainnetMaxActivations,
		BootstrapGuardBlocks:        MainnetBootstrapGuardBlks,
		RequireOnChainBond:          true,
		MaxDelegationMultiplier:     DefaultMaxDelegationMultiplier,
		SaturationCapBps:            DefaultSaturationCapBps,
		MinValidatorsForSaturation:  DefaultMinValidatorsForSaturation,
		GenesisAutoBondBps:          MainnetGenesisAutoBondBps,
		GenesisAutoBondTargetAtomic: MainnetBootstrapMinStakeQTP * monetary.AtomicUnitsPerCoin,
	}
}

// ValidatorRecord tracks a bonded post-quantum ML-DSA-65 BFT validator and its delegated pool.
type ValidatorRecord struct {
	ValidatorID            pqcrypto.Hash `json:"validator_id"`
	Moniker                string        `json:"moniker"`
	P2PAddr                string        `json:"p2p_addr,omitempty"`
	RewardAddress          string        `json:"reward_address,omitempty"`
	StakeAtomic            uint64        `json:"stake_atomic"`
	StakeQTP               string        `json:"stake_qtp"`
	AutoBondedAtomic       uint64        `json:"auto_bonded_atomic,omitempty"`
	AutoBondedQTP          string        `json:"auto_bonded_qtp,omitempty"`
	PendingAutoBondAtomic  uint64        `json:"pending_auto_bond_atomic,omitempty"`
	PendingAutoBondQTP     string        `json:"pending_auto_bond_qtp,omitempty"`
	DelegatedStakeAtomic   uint64        `json:"delegated_stake_atomic,omitempty"`
	DelegatedStakeQTP      string        `json:"delegated_stake_qtp,omitempty"`
	TotalStakeAtomic       uint64        `json:"total_stake_atomic,omitempty"`
	TotalStakeQTP          string        `json:"total_stake_qtp,omitempty"`
	DelegatorCount         int           `json:"delegator_count,omitempty"`
	CommissionBps          uint16        `json:"commission_bps,omitempty"` // 0..5000 (default 500 = 5%)
	AccRewardPerStakeE12   uint64        `json:"acc_reward_per_stake_e12,omitempty"`
	CommissionEarnedAtomic uint64        `json:"commission_earned_atomic,omitempty"`
	CommissionEarnedQTP    string        `json:"commission_earned_qtp,omitempty"`
	BondTxHash             pqcrypto.Hash `json:"bond_tx_hash,omitempty"`
	BondVerified           bool          `json:"bond_verified"`
	Status                      string `json:"status"`
	Genesis                     bool   `json:"genesis"`
	RegisteredHeight            uint64 `json:"registered_height"`
	ActivationHeight            uint64 `json:"activation_height"`
	UnbondCompleteHeight        uint64 `json:"unbond_complete_height,omitempty"`
	SlashedCount                uint64 `json:"slashed_count"`
	EffectiveVotingWeightAtomic uint64 `json:"effective_voting_weight_atomic,omitempty"`
	EffectiveVotingWeightQTP    string `json:"effective_voting_weight_qtp,omitempty"`
	MaxDelegationAtomic         uint64 `json:"max_delegation_atomic,omitempty"`
	MaxDelegationQTP            string `json:"max_delegation_qtp,omitempty"`
	DelegationRemainingAtomic   uint64 `json:"delegation_remaining_atomic,omitempty"`
	DelegationRemainingQTP      string `json:"delegation_remaining_qtp,omitempty"`
	SaturationBps               uint64 `json:"saturation_bps,omitempty"`
	Saturated                   bool   `json:"saturated,omitempty"`
}

// EffectiveStake returns the validator's combined self-bond + delegated stake (atomic units).
func (v *ValidatorRecord) EffectiveStake() uint64 {
	if v == nil {
		return 0
	}
	if v.StakeAtomic+v.DelegatedStakeAtomic < v.StakeAtomic {
		return ^uint64(0)
	}
	return v.StakeAtomic + v.DelegatedStakeAtomic
}

func (v *ValidatorRecord) refreshFormatted() {
	v.StakeQTP = monetary.FormatQTP(v.StakeAtomic)
	v.AutoBondedQTP = monetary.FormatQTP(v.AutoBondedAtomic)
	v.PendingAutoBondQTP = monetary.FormatQTP(v.PendingAutoBondAtomic)
	v.DelegatedStakeQTP = monetary.FormatQTP(v.DelegatedStakeAtomic)
	v.TotalStakeAtomic = v.EffectiveStake()
	v.TotalStakeQTP = monetary.FormatQTP(v.TotalStakeAtomic)
	v.CommissionEarnedQTP = monetary.FormatQTP(v.CommissionEarnedAtomic)
}

// RegisterRequest carries an ML-DSA-65 proof-of-possession signature proving control
// of the validator's consensus signing key, plus an optional (mandatory on mainnet)
// Goldilocks zk-STARK BondTx locking real QTP into the protocol staking escrow.
type RegisterRequest struct {
	Moniker       string                      `json:"moniker"`
	P2PAddr       string                      `json:"p2p_addr,omitempty"`
	RewardAddress string                      `json:"reward_address,omitempty"`
	StakeAtomic   uint64                      `json:"stake_atomic"`
	ProofSig      *pqcrypto.SignatureEnvelope `json:"proof_sig"`
	BondTx        *zkpool.ZKTransaction       `json:"bond_tx,omitempty"`
}

// UnbondRequest is signed by the validator's ML-DSA-65 consensus key to exit the active set.
type UnbondRequest struct {
	ValidatorID pqcrypto.Hash               `json:"validator_id"`
	Height      uint64                      `json:"height"`
	ProofSig    *pqcrypto.SignatureEnvelope `json:"proof_sig"`
}

// Snapshot serializes the full staking registry for crash-safe disk persistence.
type Snapshot struct {
	Policy      Policy              `json:"policy"`
	Validators  []*ValidatorRecord  `json:"validators,omitempty"`
	UsedBonds   []pqcrypto.Hash     `json:"used_bonds,omitempty"`
	Delegations []*DelegationRecord `json:"delegations,omitempty"`
}

// Registry maintains the canonical validator staking set, delegators, and stake-weighted BFT rosters.
type Registry struct {
	mu          sync.RWMutex
	policy      Policy
	disk        *DiskStore
	parent      *Registry
	validators  map[pqcrypto.Hash]*ValidatorRecord
	usedBonds   map[pqcrypto.Hash]bool
	delegations map[pqcrypto.Hash]*DelegationRecord
}

// NewRegistry creates a staking registry pre-seeded with optional genesis BFT validator IDs.
func NewRegistry(pol Policy, genesisIDs []pqcrypto.Hash) *Registry {
	if pol.MinStakeAtomic == 0 {
		pol.MinStakeAtomic = DefaultMinStakeQTP * monetary.AtomicUnitsPerCoin
	}
	if pol.EpochBlocks == 0 {
		pol.EpochBlocks = DefaultEpochBlocks
	}
	if pol.UnbondDelayBlocks == 0 {
		pol.UnbondDelayBlocks = DefaultUnbondBlocks
	}
	if pol.MaxActivationsPerEpoch <= 0 {
		pol.MaxActivationsPerEpoch = DefaultMaxActivations
	}
	r := &Registry{
		policy:      pol,
		validators:  make(map[pqcrypto.Hash]*ValidatorRecord, len(genesisIDs)),
		usedBonds:   make(map[pqcrypto.Hash]bool),
		delegations: make(map[pqcrypto.Hash]*DelegationRecord),
	}
	r.SeedGenesis(genesisIDs)
	return r
}

// SeedGenesis idempotently ensures every genesis BFT validator ID is present and ACTIVE.
// On 0%-premine Mainnet policies with GenesisAutoBondBps > 0, genesis validators start at
// 0 bonded QTP (zero phantom supply) and auto-bond 75% of earned block rewards until reaching
// GenesisAutoBondTargetAtomic (250 QTP), leaving 25% liquid for the Day-0 shielded pool.
func (r *Registry) SeedGenesis(genesisIDs []pqcrypto.Hash) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for i, id := range genesisIDs {
		if id.IsZero() {
			continue
		}
		if _, exists := r.validators[id]; exists {
			continue
		}
		initStake := r.policy.EffectiveMinStakeAtomic(0) * 10
		if r.policy.GenesisAutoBondBps > 0 && r.policy.GenesisAutoBondTargetAtomic > 0 {
			initStake = 0
		}
		rec := &ValidatorRecord{
			ValidatorID:      id,
			Moniker:          fmt.Sprintf("genesis-validator-%d", i+1),
			StakeAtomic:      initStake,
			CommissionBps:    DefaultCommissionBps,
			Status:           StatusActive,
			Genesis:          true,
			RegisteredHeight: 0,
			ActivationHeight: 0,
		}
		rec.refreshFormatted()
		r.validators[id] = rec
	}
}

// AccrueGenesisAutoBond stages up to GenesisAutoBondBps (e.g. 75%) of a genesis proposer's
// earned block reward in PendingAutoBondAtomic and flushes into bonded StakeAtomic only at
// deterministic epoch boundaries (preventing mid-3-chain / mid-epoch BFT weight drift) until
// reaching GenesisAutoBondTargetAtomic (250 QTP), leaving 25% liquid from Block #1.
func (r *Registry) AccrueGenesisAutoBond(proposerID pqcrypto.Hash, rewardAtomic uint64) (autoBonded, liquid uint64) {
	if r.policy.GenesisAutoBondBps == 0 || r.policy.GenesisAutoBondTargetAtomic == 0 || rewardAtomic == 0 {
		return 0, rewardAtomic
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.validators[proposerID]
	if !ok || v.Status != StatusActive || !v.Genesis {
		return 0, rewardAtomic
	}
	accrued := v.StakeAtomic + v.PendingAutoBondAtomic
	if accrued < v.StakeAtomic || accrued >= r.policy.GenesisAutoBondTargetAtomic {
		return 0, rewardAtomic
	}
	bps := r.policy.GenesisAutoBondBps
	if bps > 10_000 {
		bps = 10_000
	}
	want := mulDivU64(rewardAtomic, uint64(bps), 10_000)
	if want == 0 {
		want = 1
	}
	rem := r.policy.GenesisAutoBondTargetAtomic - accrued
	if want > rem {
		want = rem
	}
	v.PendingAutoBondAtomic += want
	v.refreshFormatted()
	return want, rewardAtomic - want
}

// Restore rebuilds a Registry from a persisted Snapshot and ensures genesis validators exist.
func Restore(pol Policy, genesisIDs []pqcrypto.Hash, snap *Snapshot) *Registry {
	if snap != nil && snap.Policy.MinStakeAtomic > 0 {
		if snap.Policy.MaxActivationsPerEpoch <= 0 {
			snap.Policy.MaxActivationsPerEpoch = pol.MaxActivationsPerEpoch
		}
		if snap.Policy.MaxDelegationMultiplier == 0 {
			snap.Policy.MaxDelegationMultiplier = pol.MaxDelegationMultiplier
		}
		if snap.Policy.SaturationCapBps == 0 {
			snap.Policy.SaturationCapBps = pol.SaturationCapBps
		}
		if snap.Policy.MinValidatorsForSaturation == 0 {
			snap.Policy.MinValidatorsForSaturation = pol.MinValidatorsForSaturation
		}
		pol = snap.Policy
	}
	r := NewRegistry(pol, nil)
	if snap != nil {
		for _, rec := range snap.Validators {
			if rec != nil && !rec.ValidatorID.IsZero() {
				cp := *rec
				if cp.CommissionBps == 0 {
					cp.CommissionBps = DefaultCommissionBps
				}
				cp.refreshFormatted()
				r.validators[cp.ValidatorID] = &cp
			}
		}
		for _, h := range snap.UsedBonds {
			if !h.IsZero() {
				r.usedBonds[h] = true
			}
		}
		for _, d := range snap.Delegations {
			if d != nil && !d.ID.IsZero() {
				cp := *d
				cp.refreshFormatted()
				r.delegations[cp.ID] = &cp
			}
		}
		r.recomputeValidatorDelegationTotalsLocked()
	}
	r.SeedGenesis(genesisIDs)
	return r
}

// ReplaceFromSnapshot atomically replaces validator, delegation, and used-bond state
// from a verified snapshot while preserving any attached DiskStore in-place.
func (r *Registry) ReplaceFromSnapshot(snap *Snapshot) error {
	if snap == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.policy.MinStakeAtomic == 0 && snap.Policy.MinStakeAtomic > 0 {
		pol := snap.Policy
		if pol.MaxActivationsPerEpoch <= 0 {
			pol.MaxActivationsPerEpoch = r.policy.MaxActivationsPerEpoch
		}
		if pol.MaxDelegationMultiplier == 0 {
			pol.MaxDelegationMultiplier = r.policy.MaxDelegationMultiplier
		}
		if pol.SaturationCapBps == 0 {
			pol.SaturationCapBps = r.policy.SaturationCapBps
		}
		if pol.MinValidatorsForSaturation == 0 {
			pol.MinValidatorsForSaturation = r.policy.MinValidatorsForSaturation
		}
		r.policy = pol
	}

	nextVals := make(map[pqcrypto.Hash]*ValidatorRecord, len(snap.Validators))
	for _, rec := range snap.Validators {
		if rec == nil || rec.ValidatorID.IsZero() {
			continue
		}
		cp := *rec
		if cp.CommissionBps == 0 {
			cp.CommissionBps = DefaultCommissionBps
		}
		cp.refreshFormatted()
		nextVals[cp.ValidatorID] = &cp
	}
	r.validators = nextVals

	if r.disk != nil {
		if err := r.disk.ReplaceAll(snap.Delegations, snap.UsedBonds); err != nil {
			return err
		}
		r.delegations = make(map[pqcrypto.Hash]*DelegationRecord)
		r.usedBonds = make(map[pqcrypto.Hash]bool)
		totals, counts := r.disk.ValidatorTotals()
		for _, v := range r.validators {
			v.DelegatedStakeAtomic = totals[v.ValidatorID]
			v.DelegatorCount = counts[v.ValidatorID]
			v.refreshFormatted()
		}
		return nil
	}

	nextUsed := make(map[pqcrypto.Hash]bool, len(snap.UsedBonds))
	for _, h := range snap.UsedBonds {
		if !h.IsZero() {
			nextUsed[h] = true
		}
	}
	r.usedBonds = nextUsed

	nextDels := make(map[pqcrypto.Hash]*DelegationRecord, len(snap.Delegations))
	for _, d := range snap.Delegations {
		if d == nil || d.ID.IsZero() {
			continue
		}
		cp := *d
		cp.refreshFormatted()
		nextDels[cp.ID] = &cp
	}
	r.delegations = nextDels
	r.recomputeValidatorDelegationTotalsLocked()
	return nil
}

// Snapshot returns a deterministic deep copy of the registry.
func (r *Registry) Snapshot() *Snapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	list := make([]*ValidatorRecord, 0, len(r.validators))
	for _, v := range r.validators {
		cp := *v
		cp.refreshFormatted()
		list = append(list, &cp)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].ValidatorID.Hex() < list[j].ValidatorID.Hex()
	})
	var used []pqcrypto.Hash
	var dels []*DelegationRecord
	if r.disk != nil {
		used = r.disk.AllUsedBonds()
		dels = r.disk.AllDelegations()
	} else {
		used = make([]pqcrypto.Hash, 0, len(r.usedBonds))
		for h := range r.usedBonds {
			used = append(used, h)
		}
		sort.Slice(used, func(i, j int) bool {
			return used[i].Hex() < used[j].Hex()
		})
		dels = make([]*DelegationRecord, 0, len(r.delegations))
		for _, d := range r.delegations {
			cp := *d
			cp.refreshFormatted()
			dels = append(dels, &cp)
		}
		sort.Slice(dels, func(i, j int) bool {
			return dels[i].ID.Hex() < dels[j].ID.Hex()
		})
	}
	return &Snapshot{
		Policy:      r.policy,
		Validators:  list,
		UsedBonds:   used,
		Delegations: dels,
	}
}

// Policy returns the active staking policy.
func (r *Registry) Policy() Policy {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.policy
}

// List returns all validators sorted by status priority (ACTIVE first) then ValidatorID,
// populated with anti-centralization metrics (delegation ceiling & water-filling saturation).
func (r *Registry) List() []*ValidatorRecord {
	r.mu.RLock()
	defer r.mu.RUnlock()
	cappedWeights, satThreshold, satActive := r.cappedActiveWeightsLocked()
	mult := r.policy.MaxDelegationMultiplier

	out := make([]*ValidatorRecord, 0, len(r.validators))
	for _, v := range r.validators {
		cp := *v
		cp.refreshFormatted()
		if mult > 0 {
			maxDel := MaxDelegationForValidator(cp.StakeAtomic, mult)
			cp.MaxDelegationAtomic = maxDel
			cp.MaxDelegationQTP = monetary.FormatQTP(maxDel)
			if maxDel > cp.DelegatedStakeAtomic {
				cp.DelegationRemainingAtomic = maxDel - cp.DelegatedStakeAtomic
			} else {
				cp.DelegationRemainingAtomic = 0
			}
			cp.DelegationRemainingQTP = monetary.FormatQTP(cp.DelegationRemainingAtomic)
		}
		if cp.Status == StatusActive {
			if w, ok := cappedWeights[cp.ValidatorID]; ok {
				cp.EffectiveVotingWeightAtomic = w
				cp.EffectiveVotingWeightQTP = monetary.FormatQTP(w)
			}
			if satActive && satThreshold > 0 {
				eff := cp.EffectiveStake()
				cp.SaturationBps = mulDivU64(eff, 10_000, satThreshold)
				cp.Saturated = eff > satThreshold
			}
		}
		out = append(out, &cp)
	}
	rank := func(s string) int {
		switch s {
		case StatusActive:
			return 0
		case StatusPending:
			return 1
		case StatusUnbonding:
			return 2
		default:
			return 3
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if rank(out[i].Status) != rank(out[j].Status) {
			return rank(out[i].Status) < rank(out[j].Status)
		}
		return out[i].ValidatorID.Hex() < out[j].ValidatorID.Hex()
	})
	return out
}

func cmpMulU64(a, b, c, d uint64) int {
	hi1, lo1 := bits.Mul64(a, b)
	hi2, lo2 := bits.Mul64(c, d)
	if hi1 != hi2 {
		if hi1 < hi2 {
			return -1
		}
		return 1
	}
	if lo1 != lo2 {
		if lo1 < lo2 {
			return -1
		}
		return 1
	}
	return 0
}

type weightedValEntry struct {
	id    pqcrypto.Hash
	stake uint64
}

// computeCappedWeights applies Cardano-style exact 128-bit integer water-filling so no single
// active validator exceeds capBps/10000 of total voting weight once >= minVals active validators exist.
func computeCappedWeights(raw map[pqcrypto.Hash]uint64, capBps uint16, minVals int) (capped map[pqcrypto.Hash]uint64, satThreshold uint64, satActive bool) {
	capped = make(map[pqcrypto.Hash]uint64, len(raw))
	entries := make([]weightedValEntry, 0, len(raw))
	var rawTotal uint64
	for id, w := range raw {
		if w == 0 {
			continue
		}
		capped[id] = w
		entries = append(entries, weightedValEntry{id: id, stake: w})
		if rawTotal+w < rawTotal {
			rawTotal = ^uint64(0)
		} else {
			rawTotal += w
		}
	}
	n := len(entries)
	if minVals <= 0 {
		minVals = DefaultMinValidatorsForSaturation
	}
	if capBps == 0 || capBps >= 10_000 || n < minVals || uint64(n)*uint64(capBps) <= 10_000 || rawTotal == 0 {
		return capped, 0, false
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].stake != entries[j].stake {
			return entries[i].stake > entries[j].stake
		}
		return entries[i].id.Hex() < entries[j].id.Hex()
	})

	rawSat := mulDivU64(rawTotal, uint64(capBps), 10_000)
	if rawSat == 0 {
		rawSat = 1
	}
	if cmpMulU64(entries[0].stake, 10_000, rawTotal, uint64(capBps)) <= 0 {
		return capped, rawSat, true
	}

	// Suffix sums U_k = sum(entries[k:].stake) for O(n) exact water-filling cut discovery.
	suffix := make([]uint64, n+1)
	for i := n - 1; i >= 0; i-- {
		if suffix[i+1]+entries[i].stake < suffix[i+1] {
			suffix[i] = ^uint64(0)
		} else {
			suffix[i] = suffix[i+1] + entries[i].stake
		}
	}

	satThreshold = rawSat
	for k := 1; k < n && uint64(k)*uint64(capBps) < 10_000; k++ {
		denom := uint64(10_000) - uint64(k)*uint64(capBps)
		u := suffix[k]
		c := mulDivU64(u, uint64(capBps), denom)
		if c == 0 && u > 0 {
			c = 1
		}
		if entries[k-1].stake >= c && entries[k].stake <= c {
			satThreshold = c
			for i := 0; i < k; i++ {
				capped[entries[i].id] = c
			}
			return capped, satThreshold, true
		}
	}
	for i := range entries {
		if entries[i].stake > satThreshold {
			capped[entries[i].id] = satThreshold
		}
	}
	return capped, satThreshold, true
}

func (r *Registry) rawActiveWeightsLocked() map[pqcrypto.Hash]uint64 {
	weights := make(map[pqcrypto.Hash]uint64, len(r.validators))
	for _, v := range r.validators {
		if v.Status != StatusActive {
			continue
		}
		if eff := v.EffectiveStake(); eff > 0 {
			weights[v.ValidatorID] = eff
		} else if v.Genesis && r.policy.GenesisAutoBondBps > 0 {
			weights[v.ValidatorID] = 1
		}
	}
	return weights
}

func (r *Registry) cappedActiveWeightsLocked() (map[pqcrypto.Hash]uint64, uint64, bool) {
	return computeCappedWeights(r.rawActiveWeightsLocked(), r.policy.SaturationCapBps, r.policy.MinValidatorsForSaturation)
}

// ActiveWeights returns a map of ACTIVE validator IDs to their effective BFT voting weight
// (with Cardano-style water-filling saturation capping applied when enabled and >= MinValidatorsForSaturation).
func (r *Registry) ActiveWeights() map[pqcrypto.Hash]uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.activeWeightsLocked()
}

func (r *Registry) activeWeightsLocked() map[pqcrypto.Hash]uint64 {
	capped, _, _ := r.cappedActiveWeightsLocked()
	return capped
}

// TotalVotingWeight returns the sum of effective BFT voting weights (post saturation cap) across ACTIVE validators.
func (r *Registry) TotalVotingWeight() uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	weights := r.activeWeightsLocked()
	var total uint64
	for _, w := range weights {
		if total+w < total {
			return ^uint64(0)
		}
		total += w
	}
	return total
}

// SaturationInfo reports whether the saturation cap is currently active, the active saturation threshold
// (in atomic units), the configured cap in bps, and the minimum validator threshold.
func (r *Registry) SaturationInfo() (active bool, thresholdAtomic uint64, capBps uint16, minVals int) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	_, thresholdAtomic, active = r.cappedActiveWeightsLocked()
	return active, thresholdAtomic, r.policy.SaturationCapBps, r.policy.MinValidatorsForSaturation
}

// AttachDiskStore binds a pure-Go crash-safe DiskStore, migrating any in-memory delegations and
// used bond hashes onto disk so delegation capacity scales cleanly without RAM growth.
func (r *Registry) AttachDiskStore(ds *DiskStore) error {
	if ds == nil {
		return errors.New("nil staking disk store")
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	ids := make([]pqcrypto.Hash, 0, len(r.delegations))
	for id := range r.delegations {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		return ids[i].Hex() < ids[j].Hex()
	})
	for _, id := range ids {
		d := r.delegations[id]
		if d == nil {
			continue
		}
		if existing, ok := ds.Get(id); !ok || !delegationEqual(existing, d) {
			if err := ds.PutDelegation(d); err != nil {
				return err
			}
		}
	}
	used := make([]pqcrypto.Hash, 0, len(r.usedBonds))
	for h := range r.usedBonds {
		used = append(used, h)
	}
	sort.Slice(used, func(i, j int) bool {
		return used[i].Hex() < used[j].Hex()
	})
	for _, h := range used {
		if err := ds.RecordUsedBond(h); err != nil {
			return err
		}
	}

	totals, counts := ds.ValidatorTotals()
	for _, v := range r.validators {
		v.DelegatedStakeAtomic = totals[v.ValidatorID]
		v.DelegatorCount = counts[v.ValidatorID]
		v.refreshFormatted()
	}

	r.disk = ds
	r.delegations = make(map[pqcrypto.Hash]*DelegationRecord)
	r.usedBonds = make(map[pqcrypto.Hash]bool)
	return nil
}

// CloseDiskStore flushes and closes any attached staking DiskStore cleanly.
func (r *Registry) CloseDiskStore() error {
	r.mu.Lock()
	ds := r.disk
	r.disk = nil
	r.mu.Unlock()
	if ds != nil {
		return ds.Close()
	}
	return nil
}

// DiskStats returns live DiskStore metrics (Enabled=false when running RAM-only).
func (r *Registry) DiskStats() DiskStats {
	r.mu.RLock()
	ds := r.disk
	r.mu.RUnlock()
	if ds == nil {
		return DiskStats{}
	}
	return ds.Stats()
}

// DelegationCount returns total tracked delegation positions across DiskKV or RAM.
func (r *Registry) DelegationCount() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.disk != nil {
		return r.disk.Count()
	}
	return len(r.delegations)
}

// NewOverlay returns an O(1) copy-on-write overlay cloning only the small active validator set
// while delegating reads of delegations and used bonds to r without mutating r or DiskKV.
func (r *Registry) NewOverlay() *Registry {
	r.mu.RLock()
	defer r.mu.RUnlock()
	vals := make(map[pqcrypto.Hash]*ValidatorRecord, len(r.validators))
	for k, v := range r.validators {
		if v == nil {
			continue
		}
		cp := *v
		vals[k] = &cp
	}
	return &Registry{
		policy:      r.policy,
		parent:      r,
		validators:  vals,
		usedBonds:   make(map[pqcrypto.Hash]bool),
		delegations: make(map[pqcrypto.Hash]*DelegationRecord),
	}
}

func (r *Registry) hasUsedBondReadOnly(h pqcrypto.Hash) bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.hasUsedBondLocked(h)
}

func (r *Registry) hasUsedBondLocked(h pqcrypto.Hash) bool {
	if h.IsZero() {
		return false
	}
	if r.usedBonds[h] {
		return true
	}
	if r.disk != nil && r.disk.HasUsedBond(h) {
		return true
	}
	if r.parent != nil {
		return r.parent.hasUsedBondReadOnly(h)
	}
	return false
}

func (r *Registry) recordUsedBondLocked(h pqcrypto.Hash) error {
	if h.IsZero() {
		return nil
	}
	if r.disk != nil {
		return r.disk.RecordUsedBond(h)
	}
	r.usedBonds[h] = true
	return nil
}

func (r *Registry) getDelegationReadOnly(id pqcrypto.Hash) (*DelegationRecord, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.getDelegationLocked(id)
}

func (r *Registry) getDelegationLocked(id pqcrypto.Hash) (*DelegationRecord, bool) {
	if id.IsZero() {
		return nil, false
	}
	if d, ok := r.delegations[id]; ok {
		cp := *d
		cp.refreshFormatted()
		return &cp, true
	}
	if r.disk != nil {
		if d, ok := r.disk.Get(id); ok {
			return d, true
		}
	}
	if r.parent != nil {
		return r.parent.getDelegationReadOnly(id)
	}
	return nil, false
}

func (r *Registry) putDelegationLocked(d *DelegationRecord) error {
	if d == nil || d.ID.IsZero() {
		return errors.New("valid delegation record required")
	}
	cp := *d
	cp.refreshFormatted()
	if r.disk != nil {
		return r.disk.PutDelegation(&cp)
	}
	r.delegations[cp.ID] = &cp
	return nil
}

func (r *Registry) listByDelegatorReadOnly(delegatorFilter pqcrypto.Hash) []*DelegationRecord {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.collectDelegationsByDelegatorLocked(delegatorFilter)
}

func (r *Registry) collectDelegationsByDelegatorLocked(delegatorFilter pqcrypto.Hash) []*DelegationRecord {
	merged := make(map[pqcrypto.Hash]*DelegationRecord)
	if r.parent != nil {
		for _, d := range r.parent.listByDelegatorReadOnly(delegatorFilter) {
			cp := *d
			merged[cp.ID] = &cp
		}
	} else if r.disk != nil {
		for _, d := range r.disk.ListByDelegator(delegatorFilter) {
			cp := *d
			merged[cp.ID] = &cp
		}
	}
	for _, d := range r.delegations {
		if !delegatorFilter.IsZero() && d.DelegatorPKHash != delegatorFilter {
			continue
		}
		cp := *d
		merged[cp.ID] = &cp
	}
	out := make([]*DelegationRecord, 0, len(merged))
	for _, d := range merged {
		out = append(out, d)
	}
	return out
}

func (r *Registry) listValidatorDelegationsReadOnly(validatorID pqcrypto.Hash) []*DelegationRecord {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.listValidatorDelegationsLocked(validatorID)
}

func (r *Registry) listValidatorDelegationsLocked(validatorID pqcrypto.Hash) []*DelegationRecord {
	merged := make(map[pqcrypto.Hash]*DelegationRecord)
	if r.parent != nil {
		for _, d := range r.parent.listValidatorDelegationsReadOnly(validatorID) {
			cp := *d
			merged[cp.ID] = &cp
		}
	} else if r.disk != nil {
		for _, d := range r.disk.ListByValidator(validatorID) {
			cp := *d
			merged[cp.ID] = &cp
		}
	}
	for _, d := range r.delegations {
		if d.ValidatorID != validatorID {
			continue
		}
		cp := *d
		merged[cp.ID] = &cp
	}
	out := make([]*DelegationRecord, 0, len(merged))
	for _, d := range merged {
		out = append(out, d)
	}
	return out
}

// TotalActiveStake returns the sum of effective QTP stake (self-bond + delegated) across all ACTIVE validators.
func (r *Registry) TotalActiveStake() uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var total uint64
	for _, v := range r.validators {
		if v.Status == StatusActive {
			total += v.EffectiveStake()
		}
	}
	return total
}

// ActiveRoster returns the canonically sorted slice of currently ACTIVE ML-DSA-65 ValidatorIDs.
func (r *Registry) ActiveRoster() []pqcrypto.Hash {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.activeRosterLocked()
}

func (r *Registry) activeRosterLocked() []pqcrypto.Hash {
	ids := make([]pqcrypto.Hash, 0, len(r.validators))
	for _, v := range r.validators {
		if v.Status == StatusActive {
			ids = append(ids, v.ValidatorID)
		}
	}
	sort.Slice(ids, func(i, j int) bool {
		return ids[i].Hex() < ids[j].Hex()
	})
	return ids
}

// NextEpochBoundary returns the next staking epoch block height strictly > currentHeight.
func (r *Registry) NextEpochBoundary(currentHeight uint64) uint64 {
	r.mu.RLock()
	eb := r.policy.EpochBlocks
	r.mu.RUnlock()
	return ((currentHeight / eb) + 1) * eb
}

// RegisterDigest computes the canonical SHA3-256 digest signed with ML-DSA-65 for proof-of-possession.
func RegisterDigest(moniker, p2pAddr, rewardAddr string, stakeAtomic uint64) pqcrypto.Hash {
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], stakeAtomic)
	return pqcrypto.HashDomain(CtxStakeRegister,
		[]byte(strings.TrimSpace(moniker)),
		[]byte(strings.TrimSpace(p2pAddr)),
		[]byte(strings.TrimSpace(rewardAddr)),
		buf[:],
	)
}

// UnbondDigest computes the canonical SHA3-256 digest signed with ML-DSA-65 to unbond.
func UnbondDigest(validatorID pqcrypto.Hash, height uint64) pqcrypto.Hash {
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], height)
	return pqcrypto.HashDomain(CtxStakeUnbond, validatorID[:], buf[:])
}

// SignRegister creates a proof-of-possession signed RegisterRequest using id's ML-DSA-65 ConsensusKey.
func SignRegister(id *pqcrypto.Identity, moniker, p2pAddr, rewardAddr string, stakeAtomic uint64) (*RegisterRequest, error) {
	if id == nil {
		return nil, errors.New("nil validator identity")
	}
	digest := RegisterDigest(moniker, p2pAddr, rewardAddr, stakeAtomic)
	sig, err := pqcrypto.SignMessage(id.ConsensusKey, CtxStakeRegister, digest[:])
	if err != nil {
		return nil, err
	}
	return &RegisterRequest{
		Moniker:       strings.TrimSpace(moniker),
		P2PAddr:       strings.TrimSpace(p2pAddr),
		RewardAddress: strings.TrimSpace(rewardAddr),
		StakeAtomic:   stakeAtomic,
		ProofSig:      sig,
	}, nil
}

// SignUnbond creates a signed UnbondRequest using id's ML-DSA-65 ConsensusKey.
func SignUnbond(id *pqcrypto.Identity, height uint64) (*UnbondRequest, error) {
	if id == nil {
		return nil, errors.New("nil validator identity")
	}
	valID := consensus.ValidatorID(id)
	digest := UnbondDigest(valID, height)
	sig, err := pqcrypto.SignMessage(id.ConsensusKey, CtxStakeUnbond, digest[:])
	if err != nil {
		return nil, err
	}
	return &UnbondRequest{
		ValidatorID: valID,
		Height:      height,
		ProofSig:    sig,
	}, nil
}

// Register verifies the ML-DSA-65 proof-of-possession signature and schedules the validator
// for activation at the next staking epoch boundary (using nil pool — fails if RequireOnChainBond).
func (r *Registry) Register(req *RegisterRequest, currentHeight uint64) (*ValidatorRecord, error) {
	return r.RegisterWithPool(req, currentHeight, nil)
}

// RegisterWithPool verifies the ML-DSA-65 proof-of-possession signature, enforces real on-chain
// Goldilocks zk-STARK bond locking when Policy.RequireOnChainBond is true (or whenever BondTx is
// provided), prevents bond replay, and schedules activation under epoch churn limits.
func (r *Registry) RegisterWithPool(req *RegisterRequest, currentHeight uint64, pool *zkpool.ZKPool) (*ValidatorRecord, error) {
	return r.registerWithPoolMode(req, currentHeight, pool, false)
}

func (r *Registry) registerWithPoolMode(req *RegisterRequest, currentHeight uint64, pool *zkpool.ZKPool, allowCommittedBond bool) (*ValidatorRecord, error) {
	if req == nil || req.ProofSig == nil || req.ProofSig.Alg != pqcrypto.SigAlgMLDSA65 {
		return nil, errors.New("valid ML-DSA-65 proof_sig required")
	}
	moniker := strings.TrimSpace(req.Moniker)
	if moniker == "" {
		moniker = "community-validator"
	}
	if len(moniker) > MaxMonikerLen {
		return nil, fmt.Errorf("moniker exceeds %d chars", MaxMonikerLen)
	}
	p2pAddr := strings.TrimSpace(req.P2PAddr)
	if len(p2pAddr) > MaxP2PAddrLen {
		return nil, fmt.Errorf("p2p_addr exceeds %d chars", MaxP2PAddrLen)
	}
	rewardAddr := strings.TrimSpace(req.RewardAddress)
	if rewardAddr != "" {
		if _, err := zkpool.ParseZKAddress(rewardAddr); err != nil {
			return nil, fmt.Errorf("invalid reward_address: %w", err)
		}
	}

	digest := RegisterDigest(moniker, p2pAddr, rewardAddr, req.StakeAtomic)
	if err := pqcrypto.VerifyMessage(req.ProofSig, CtxStakeRegister, digest[:]); err != nil {
		return nil, fmt.Errorf("invalid ML-DSA-65 proof-of-possession signature: %w", err)
	}
	valID := pqcrypto.PubKeyHash(req.ProofSig)

	r.mu.RLock()
	requireBond := r.policy.RequireOnChainBond
	minStake := r.policy.EffectiveMinStakeAtomic(currentHeight)
	r.mu.RUnlock()

	effectiveStake := req.StakeAtomic
	var bondHash pqcrypto.Hash
	bondVerified := false

	if requireBond || req.BondTx != nil {
		if req.BondTx == nil {
			return nil, errors.New("on-chain zk-STARK bond_tx locking real QTP into protocol staking escrow is required by active staking policy")
		}
		if pool == nil {
			return nil, errors.New("ZKPool required to verify on-chain staking bond_tx")
		}
		bonded, bh, err := verifyValidatorBond(pool, req.BondTx, valID, minStake, allowCommittedBond)
		if err != nil {
			return nil, fmt.Errorf("on-chain staking bond verification failed: %w", err)
		}
		if req.StakeAtomic > 0 && bonded < req.StakeAtomic {
			return nil, fmt.Errorf("bond_tx locked %s, less than declared stake %s",
				monetary.FormatQTP(bonded), monetary.FormatQTP(req.StakeAtomic))
		}
		effectiveStake = bonded
		bondHash = bh
		bondVerified = true
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if bondVerified && r.hasUsedBondLocked(bondHash) {
		return nil, errors.New("bond_tx has already been consumed by a prior validator registration")
	}
	if effectiveStake < minStake {
		return nil, fmt.Errorf("stake %s below minimum required %s at height #%d",
			monetary.FormatQTP(effectiveStake), monetary.FormatQTP(minStake), currentHeight)
	}
	if existing, ok := r.validators[valID]; ok {
		if existing.Status == StatusSlashed {
			return nil, errors.New("slashed validator ID is jailed and cannot re-register")
		}
		if existing.Status == StatusUnbonding {
			return nil, errors.New("validator is currently unbonding and cannot re-register until unbonding completes")
		}
		if bondVerified {
			if err := r.recordUsedBondLocked(bondHash); err != nil {
				return nil, fmt.Errorf("persist used bond: %w", err)
			}
			existing.StakeAtomic += effectiveStake
			existing.BondTxHash = bondHash
			existing.BondVerified = true
		} else if !r.policy.RequireOnChainBond && effectiveStake > existing.StakeAtomic {
			existing.StakeAtomic = effectiveStake
		}
		existing.Moniker = moniker
		if p2pAddr != "" {
			existing.P2PAddr = p2pAddr
		}
		if rewardAddr != "" {
			existing.RewardAddress = rewardAddr
		}
		existing.refreshFormatted()
		cp := *existing
		return &cp, nil
	}

	if bondVerified {
		if err := r.recordUsedBondLocked(bondHash); err != nil {
			return nil, fmt.Errorf("persist used bond: %w", err)
		}
	}
	actHeight := ((currentHeight / r.policy.EpochBlocks) + 1) * r.policy.EpochBlocks
	if r.policy.BootstrapGuardBlocks > 0 && actHeight < r.policy.BootstrapGuardBlocks {
		actHeight = r.policy.BootstrapGuardBlocks
	}
	rec := &ValidatorRecord{
		ValidatorID:      valID,
		Moniker:          moniker,
		P2PAddr:          p2pAddr,
		RewardAddress:    rewardAddr,
		StakeAtomic:      effectiveStake,
		CommissionBps:    DefaultCommissionBps,
		BondTxHash:       bondHash,
		BondVerified:     bondVerified,
		Status:           StatusPending,
		RegisteredHeight: currentHeight,
		ActivationHeight: actHeight,
	}
	rec.refreshFormatted()
	r.validators[valID] = rec
	cp := *rec
	return &cp, nil
}

// Unbond verifies an ML-DSA-65 unbond signature and transitions the validator out of the active set.
func (r *Registry) Unbond(req *UnbondRequest, currentHeight uint64) (*ValidatorRecord, error) {
	if req == nil || req.ProofSig == nil || req.ProofSig.Alg != pqcrypto.SigAlgMLDSA65 {
		return nil, errors.New("valid ML-DSA-65 proof_sig required")
	}
	digest := UnbondDigest(req.ValidatorID, req.Height)
	if err := pqcrypto.VerifyMessage(req.ProofSig, CtxStakeUnbond, digest[:]); err != nil {
		return nil, fmt.Errorf("invalid ML-DSA-65 unbond signature: %w", err)
	}
	if pqcrypto.PubKeyHash(req.ProofSig) != req.ValidatorID {
		return nil, errors.New("unbond signature does not match validator_id")
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.validators[req.ValidatorID]
	if !ok {
		return nil, errors.New("validator not found")
	}
	if rec.Status == StatusSlashed {
		return nil, errors.New("cannot unbond a slashed validator")
	}
	if rec.Status == StatusUnbonding {
		return nil, errors.New("validator is already unbonding")
	}
	if rec.Status == StatusActive && len(r.activeRosterLocked()) <= 1 {
		return nil, errors.New("cannot unbond the last remaining active validator")
	}
	rec.Status = StatusUnbonding
	rec.PendingAutoBondAtomic = 0
	rec.UnbondCompleteHeight = currentHeight + r.policy.UnbondDelayBlocks
	rec.refreshFormatted()
	cp := *rec
	return &cp, nil
}

// SlashEquivocation slashes 50% of a Byzantine validator's bonded stake AND 50% of all active
// delegations under that validator upon double-vote detection, aligning delegator incentives
// with validator honesty, and jails the validator out of the active set.
func (r *Registry) SlashEquivocation(validatorID pqcrypto.Hash, currentHeight uint64) (slashedAtomic uint64, rec *ValidatorRecord, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	v, exists := r.validators[validatorID]
	if !exists {
		return 0, nil, false
	}
	penalty := v.StakeAtomic / 2
	v.StakeAtomic -= penalty
	v.PendingAutoBondAtomic = 0
	// Shared slashing: active delegations under the cheating validator are also slashed 50%.
	var totalDelSlashed uint64
	for _, d := range r.listValidatorDelegationsLocked(validatorID) {
		if d.Status == StatusActive && d.AmountAtomic > 0 {
			r.settleDelegationLocked(d, v)
			delPen := d.AmountAtomic / 2
			d.AmountAtomic -= delPen
			penalty += delPen
			totalDelSlashed += delPen
			d.SlashedCount++
			d.refreshFormatted()
			_ = r.putDelegationLocked(d)
		}
	}
	if v.DelegatedStakeAtomic >= totalDelSlashed {
		v.DelegatedStakeAtomic -= totalDelSlashed
	} else {
		v.DelegatedStakeAtomic = 0
	}
	v.SlashedCount++
	if len(r.activeRosterLocked()) > 1 {
		v.Status = StatusSlashed
	}
	v.refreshFormatted()
	cp := *v
	return penalty, &cp, true
}

// AdvanceEpoch activates eligible pending validators under strict Sybil protections:
//   - Day-1 BootstrapGuardBlocks window
//   - Highest-stake-first priority queue
//   - MaxActivationsPerEpoch churn limit (defeats flash-ambush validator floods)
//   - Top-MaxValidators (64) stake auction
//
// Returns (changed, sortedActiveRoster).
func (r *Registry) AdvanceEpoch(currentHeight uint64) (bool, []pqcrypto.Hash) {
	changed, _ := r.AdvanceEpochWeights(currentHeight)
	return changed, r.ActiveRoster()
}

// AdvanceEpochWeights flushes epoch-staged genesis auto-bond rewards and runs epoch-boundary
// validator activation with churn limits & Top-K stake auction, returning (changed, activeWeightsMap).
func (r *Registry) AdvanceEpochWeights(currentHeight uint64) (bool, map[pqcrypto.Hash]uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()

	changed := false
	isEpochBoundary := currentHeight > 0 && r.policy.EpochBlocks > 0 && currentHeight%r.policy.EpochBlocks == 0
	if isEpochBoundary {
		ids := make([]pqcrypto.Hash, 0, len(r.validators))
		for id := range r.validators {
			ids = append(ids, id)
		}
		sort.Slice(ids, func(i, j int) bool {
			return ids[i].Hex() < ids[j].Hex()
		})
		for _, id := range ids {
			v := r.validators[id]
			if v == nil || v.PendingAutoBondAtomic == 0 {
				continue
			}
			pending := v.PendingAutoBondAtomic
			v.PendingAutoBondAtomic = 0
			if v.Status != StatusActive {
				v.refreshFormatted()
				continue
			}
			apply := pending
			if r.policy.GenesisAutoBondTargetAtomic > 0 {
				if v.StakeAtomic >= r.policy.GenesisAutoBondTargetAtomic {
					apply = 0
				} else if rem := r.policy.GenesisAutoBondTargetAtomic - v.StakeAtomic; apply > rem {
					apply = rem
				}
			}
			if apply > 0 {
				v.StakeAtomic += apply
				v.AutoBondedAtomic += apply
				if r.policy.GenesisAutoBondTargetAtomic > 0 && v.StakeAtomic >= r.policy.GenesisAutoBondTargetAtomic {
					v.BondVerified = true
				}
				changed = true
			}
			v.refreshFormatted()
		}
	}

	if r.policy.BootstrapGuardBlocks > 0 && currentHeight < r.policy.BootstrapGuardBlocks {
		return changed, r.activeWeightsLocked()
	}

	var pending []*ValidatorRecord
	var active []*ValidatorRecord
	for _, v := range r.validators {
		switch v.Status {
		case StatusPending:
			if currentHeight >= v.ActivationHeight {
				pending = append(pending, v)
			}
		case StatusActive:
			active = append(active, v)
		}
	}
	if len(pending) == 0 {
		return changed, r.activeWeightsLocked()
	}

	// Highest bonded stake activates first (deterministic tie-break by height, then ID).
	sort.Slice(pending, func(i, j int) bool {
		if pending[i].StakeAtomic != pending[j].StakeAtomic {
			return pending[i].StakeAtomic > pending[j].StakeAtomic
		}
		if pending[i].RegisteredHeight != pending[j].RegisteredHeight {
			return pending[i].RegisteredHeight < pending[j].RegisteredHeight
		}
		return pending[i].ValidatorID.Hex() < pending[j].ValidatorID.Hex()
	})

	churnLimit := r.policy.MaxActivationsPerEpoch
	if churnLimit <= 0 {
		churnLimit = DefaultMaxActivations
	}

	activated := 0
	for _, cand := range pending {
		if activated >= churnLimit {
			// Defer remaining pending validators cleanly to the next epoch boundary.
			cand.ActivationHeight = ((currentHeight / r.policy.EpochBlocks) + 1) * r.policy.EpochBlocks
			continue
		}
		if len(active) < MaxValidators {
			cand.Status = StatusActive
			active = append(active, cand)
			activated++
			changed = true
			continue
		}
		// Active set full (64): Top-K stake auction — displace lowest active validator only if strictly higher stake.
		sort.Slice(active, func(i, j int) bool {
			if active[i].StakeAtomic != active[j].StakeAtomic {
				return active[i].StakeAtomic < active[j].StakeAtomic
			}
			return active[i].ValidatorID.Hex() > active[j].ValidatorID.Hex()
		})
		lowest := active[0]
		if cand.StakeAtomic > lowest.StakeAtomic {
			lowest.Status = StatusUnbonding
			lowest.UnbondCompleteHeight = currentHeight + r.policy.UnbondDelayBlocks
			cand.Status = StatusActive
			active[0] = cand
			activated++
			changed = true
		}
	}

	return changed, r.activeWeightsLocked()
}

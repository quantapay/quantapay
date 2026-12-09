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
	MainnetMinStakeRampBlocks   uint64 = 2_592_000 // 90-day linear ramp at 3s blocks (90 * 28,800) tracking circulating supply growth
	DefaultMinDelegationQTP     uint64 = 10        // 10 QTP minimum delegation so everyday holders can stake under a validator
	DefaultCommissionBps        uint16 = 500       // 5.00% default validator commission on delegated block rewards
	MaxCommissionBps            uint16 = 5000      // 50.00% hard cap on validator commission
	DefaultEpochBlocks          uint64 = 20        // Dynamic BFT roster updates every 20 blocks (testnet)
	MainnetEpochBlocks          uint64 = 200       // Epoch boundary every 200 blocks (~10 min on 3s mainnet)
	DefaultUnbondBlocks         uint64 = 40        // 40-block unbonding cooldown (testnet)
	MainnetUnbondBlocks         uint64 = 403_200   // 14-day unbonding cooldown at 3s blocks (Long-Range Attack weak-subjectivity defense)
	DefaultMaxActivations       int    = 2         // Rate-limited validator entry per epoch (anti-flash-Sybil)
	MainnetMaxActivations       int    = 1         // Mainnet churn cap: 1 new validator activation per epoch
	MainnetBootstrapGuardBlks   uint64 = 2000      // Day-1 mainnet guard (~1.67h at 3s) before permissionless entrants activate
	MaxValidators                      = 64
	MaxMonikerLen                      = 48
	MaxP2PAddrLen                      = 128

	CtxStakeRegister = "pqpay.stake.register.v1"
	CtxStakeUnbond   = "pqpay.stake.unbond.v1"
	CtxStakeDelegate = "pqpay.stake.delegate.v1"
	CtxStakeUndeleg  = "pqpay.stake.undelegate.v1"
	CtxStakeClaim    = "pqpay.stake.claim.v1"
)

// Policy configures validator staking thresholds, Sybil churn limits, and epoch timings.
type Policy struct {
	MinStakeAtomic          uint64 `json:"min_stake_atomic"`
	MinStakeBootstrapAtomic uint64 `json:"min_stake_bootstrap_atomic,omitempty"` // Optional Day-0 floor that ramps linearly to MinStakeAtomic over MinStakeRampBlocks
	MinStakeRampBlocks      uint64 `json:"min_stake_ramp_blocks,omitempty"`      // Block horizon over which Day-0 MinStakeBootstrapAtomic ramps to MinStakeAtomic (0 = flat)
	EpochBlocks             uint64 `json:"epoch_blocks"`
	UnbondDelayBlocks       uint64 `json:"unbond_delay_blocks"`
	MaxActivationsPerEpoch  int    `json:"max_activations_per_epoch"`
	BootstrapGuardBlocks    uint64 `json:"bootstrap_guard_blocks"`
	RequireOnChainBond      bool   `json:"require_on_chain_bond"`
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

// DefaultTestnetPolicy returns testnet-friendly staking parameters with churn protection.
func DefaultTestnetPolicy() Policy {
	return Policy{
		MinStakeAtomic:         DefaultMinStakeQTP * monetary.AtomicUnitsPerCoin,
		EpochBlocks:            DefaultEpochBlocks,
		UnbondDelayBlocks:      DefaultUnbondBlocks,
		MaxActivationsPerEpoch: DefaultMaxActivations,
		BootstrapGuardBlocks:   0,
		RequireOnChainBond:     false,
	}
}

// DefaultMainnetPolicy returns Sybil-hardened mainnet staking parameters requiring
// cryptographically verified on-chain Goldilocks zk-STARK bond locking, a Day-0 to Day-90
// supply-aligned progressive MinStake ramp (250 QTP -> 10,000 QTP), strict churn limits,
// 14-day unbonding, and Day-1 bootstrap protection.
func DefaultMainnetPolicy() Policy {
	return Policy{
		MinStakeAtomic:          MainnetMinStakeQTP * monetary.AtomicUnitsPerCoin,
		MinStakeBootstrapAtomic: MainnetBootstrapMinStakeQTP * monetary.AtomicUnitsPerCoin,
		MinStakeRampBlocks:      MainnetMinStakeRampBlocks,
		EpochBlocks:             MainnetEpochBlocks,
		UnbondDelayBlocks:       MainnetUnbondBlocks,
		MaxActivationsPerEpoch:  MainnetMaxActivations,
		BootstrapGuardBlocks:    MainnetBootstrapGuardBlks,
		RequireOnChainBond:      true,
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
	Status                 string        `json:"status"`
	Genesis                bool          `json:"genesis"`
	RegisteredHeight       uint64        `json:"registered_height"`
	ActivationHeight       uint64        `json:"activation_height"`
	UnbondCompleteHeight   uint64        `json:"unbond_complete_height,omitempty"`
	SlashedCount           uint64        `json:"slashed_count"`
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
		rec := &ValidatorRecord{
			ValidatorID:      id,
			Moniker:          fmt.Sprintf("genesis-validator-%d", i+1),
			StakeAtomic:      r.policy.EffectiveMinStakeAtomic(0) * 10,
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

// Restore rebuilds a Registry from a persisted Snapshot and ensures genesis validators exist.
func Restore(pol Policy, genesisIDs []pqcrypto.Hash, snap *Snapshot) *Registry {
	if snap != nil && snap.Policy.MinStakeAtomic > 0 {
		if snap.Policy.MaxActivationsPerEpoch <= 0 {
			snap.Policy.MaxActivationsPerEpoch = pol.MaxActivationsPerEpoch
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
	used := make([]pqcrypto.Hash, 0, len(r.usedBonds))
	for h := range r.usedBonds {
		used = append(used, h)
	}
	sort.Slice(used, func(i, j int) bool {
		return used[i].Hex() < used[j].Hex()
	})
	dels := make([]*DelegationRecord, 0, len(r.delegations))
	for _, d := range r.delegations {
		cp := *d
		cp.refreshFormatted()
		dels = append(dels, &cp)
	}
	sort.Slice(dels, func(i, j int) bool {
		return dels[i].ID.Hex() < dels[j].ID.Hex()
	})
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

// List returns all validators sorted by status priority (ACTIVE first) then ValidatorID.
func (r *Registry) List() []*ValidatorRecord {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*ValidatorRecord, 0, len(r.validators))
	for _, v := range r.validators {
		cp := *v
		cp.refreshFormatted()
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

// ActiveWeights returns a map of ACTIVE validator IDs to their bonded QTP stake (atomic units).
func (r *Registry) ActiveWeights() map[pqcrypto.Hash]uint64 {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.activeWeightsLocked()
}

func (r *Registry) activeWeightsLocked() map[pqcrypto.Hash]uint64 {
	weights := make(map[pqcrypto.Hash]uint64, len(r.validators))
	for _, v := range r.validators {
		if eff := v.EffectiveStake(); v.Status == StatusActive && eff > 0 {
			weights[v.ValidatorID] = eff
		}
	}
	return weights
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
	if bondVerified && r.usedBonds[bondHash] {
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
		existing.Moniker = moniker
		if p2pAddr != "" {
			existing.P2PAddr = p2pAddr
		}
		if rewardAddr != "" {
			existing.RewardAddress = rewardAddr
		}
		if bondVerified {
			r.usedBonds[bondHash] = true
			existing.StakeAtomic += effectiveStake
			existing.StakeQTP = monetary.FormatQTP(existing.StakeAtomic)
			existing.BondTxHash = bondHash
			existing.BondVerified = true
		} else if !r.policy.RequireOnChainBond && effectiveStake > existing.StakeAtomic {
			existing.StakeAtomic = effectiveStake
			existing.StakeQTP = monetary.FormatQTP(existing.StakeAtomic)
		}
		cp := *existing
		return &cp, nil
	}

	if bondVerified {
		r.usedBonds[bondHash] = true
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
	if rec.Status == StatusActive && len(r.activeRosterLocked()) <= 1 {
		return nil, errors.New("cannot unbond the last remaining active validator")
	}
	rec.Status = StatusUnbonding
	rec.UnbondCompleteHeight = currentHeight + r.policy.UnbondDelayBlocks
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
	// Shared slashing: active delegations under the cheating validator are also slashed 50%.
	for _, d := range r.delegations {
		if d.ValidatorID == validatorID && d.Status == StatusActive && d.AmountAtomic > 0 {
			r.settleDelegationLocked(d, v)
			delPen := d.AmountAtomic / 2
			d.AmountAtomic -= delPen
			penalty += delPen
			d.SlashedCount++
			d.refreshFormatted()
		}
	}
	r.recomputeValidatorDelegationTotalsLocked()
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

// AdvanceEpochWeights runs epoch-boundary validator activation with churn limits & Top-K stake
// auction and returns (changed, activeWeightsMap).
func (r *Registry) AdvanceEpochWeights(currentHeight uint64) (bool, map[pqcrypto.Hash]uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.policy.BootstrapGuardBlocks > 0 && currentHeight < r.policy.BootstrapGuardBlocks {
		return false, r.activeWeightsLocked()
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
		return false, r.activeWeightsLocked()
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
	changed := false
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

// Package staking implements QuantaPay's Phase 5 Permissionless Post-Quantum
// Validator Staking Registry with ML-DSA-65 proof-of-possession registration,
// deterministic epoch-boundary dynamic BFT roster activation, unbonding cooldowns,
// and automatic 50% Byzantine equivocation slashing.
package staking

import (
	"encoding/binary"
	"errors"
	"fmt"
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

	DefaultMinStakeQTP   uint64 = 100 // 100 QTP minimum testnet validator bond
	DefaultEpochBlocks   uint64 = 20  // Dynamic BFT roster updates every 20 blocks
	DefaultUnbondBlocks  uint64 = 40  // 40-block unbonding cooldown
	MaxValidators               = 64
	MaxMonikerLen               = 48
	MaxP2PAddrLen               = 128

	CtxStakeRegister = "pqpay.stake.register.v1"
	CtxStakeUnbond   = "pqpay.stake.unbond.v1"
)

// Policy configures validator staking thresholds and epoch timings.
type Policy struct {
	MinStakeAtomic    uint64 `json:"min_stake_atomic"`
	EpochBlocks       uint64 `json:"epoch_blocks"`
	UnbondDelayBlocks uint64 `json:"unbond_delay_blocks"`
}

// DefaultTestnetPolicy returns testnet-friendly staking parameters.
func DefaultTestnetPolicy() Policy {
	return Policy{
		MinStakeAtomic:    DefaultMinStakeQTP * monetary.AtomicUnitsPerCoin,
		EpochBlocks:       DefaultEpochBlocks,
		UnbondDelayBlocks: DefaultUnbondBlocks,
	}
}

// ValidatorRecord tracks a bonded post-quantum ML-DSA-65 BFT validator.
type ValidatorRecord struct {
	ValidatorID          pqcrypto.Hash `json:"validator_id"`
	Moniker              string        `json:"moniker"`
	P2PAddr              string        `json:"p2p_addr,omitempty"`
	RewardAddress        string        `json:"reward_address,omitempty"`
	StakeAtomic          uint64        `json:"stake_atomic"`
	StakeQTP             string        `json:"stake_qtp"`
	Status               string        `json:"status"`
	Genesis              bool          `json:"genesis"`
	RegisteredHeight     uint64        `json:"registered_height"`
	ActivationHeight     uint64        `json:"activation_height"`
	UnbondCompleteHeight uint64        `json:"unbond_complete_height,omitempty"`
	SlashedCount         uint64        `json:"slashed_count"`
}

// RegisterRequest carries an ML-DSA-65 proof-of-possession signature proving control
// of the validator's consensus signing key.
type RegisterRequest struct {
	Moniker       string                      `json:"moniker"`
	P2PAddr       string                      `json:"p2p_addr,omitempty"`
	RewardAddress string                      `json:"reward_address,omitempty"`
	StakeAtomic   uint64                      `json:"stake_atomic"`
	ProofSig      *pqcrypto.SignatureEnvelope `json:"proof_sig"`
}

// UnbondRequest is signed by the validator's ML-DSA-65 consensus key to exit the active set.
type UnbondRequest struct {
	ValidatorID pqcrypto.Hash               `json:"validator_id"`
	Height      uint64                      `json:"height"`
	ProofSig    *pqcrypto.SignatureEnvelope `json:"proof_sig"`
}

// Snapshot serializes the full staking registry for crash-safe disk persistence.
type Snapshot struct {
	Policy     Policy             `json:"policy"`
	Validators []*ValidatorRecord `json:"validators,omitempty"`
}

// Registry maintains the canonical validator staking set and computes active BFT rosters.
type Registry struct {
	mu         sync.RWMutex
	policy     Policy
	validators map[pqcrypto.Hash]*ValidatorRecord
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
	r := &Registry{
		policy:     pol,
		validators: make(map[pqcrypto.Hash]*ValidatorRecord, len(genesisIDs)),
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
		r.validators[id] = &ValidatorRecord{
			ValidatorID:      id,
			Moniker:          fmt.Sprintf("genesis-validator-%d", i+1),
			StakeAtomic:      r.policy.MinStakeAtomic * 10,
			StakeQTP:         monetary.FormatQTP(r.policy.MinStakeAtomic * 10),
			Status:           StatusActive,
			Genesis:          true,
			RegisteredHeight: 0,
			ActivationHeight: 0,
		}
	}
}

// Restore rebuilds a Registry from a persisted Snapshot and ensures genesis validators exist.
func Restore(pol Policy, genesisIDs []pqcrypto.Hash, snap *Snapshot) *Registry {
	if snap != nil && snap.Policy.MinStakeAtomic > 0 {
		pol = snap.Policy
	}
	r := NewRegistry(pol, nil)
	if snap != nil {
		for _, rec := range snap.Validators {
			if rec != nil && !rec.ValidatorID.IsZero() {
				cp := *rec
				cp.StakeQTP = monetary.FormatQTP(cp.StakeAtomic)
				r.validators[cp.ValidatorID] = &cp
			}
		}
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
		list = append(list, &cp)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].ValidatorID.Hex() < list[j].ValidatorID.Hex()
	})
	return &Snapshot{
		Policy:     r.policy,
		Validators: list,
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
		cp.StakeQTP = monetary.FormatQTP(cp.StakeAtomic)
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
// for activation at the next staking epoch boundary.
func (r *Registry) Register(req *RegisterRequest, currentHeight uint64) (*ValidatorRecord, error) {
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

	r.mu.Lock()
	defer r.mu.Unlock()
	if req.StakeAtomic < r.policy.MinStakeAtomic {
		return nil, fmt.Errorf("stake %s below minimum required %s",
			monetary.FormatQTP(req.StakeAtomic), monetary.FormatQTP(r.policy.MinStakeAtomic))
	}
	if existing, ok := r.validators[valID]; ok {
		if existing.Status == StatusSlashed {
			return nil, errors.New("slashed validator ID is jailed and cannot re-register")
		}
		// Allow topping up stake / updating moniker & P2P endpoint for an existing active/pending validator.
		existing.Moniker = moniker
		if p2pAddr != "" {
			existing.P2PAddr = p2pAddr
		}
		if rewardAddr != "" {
			existing.RewardAddress = rewardAddr
		}
		if req.StakeAtomic > existing.StakeAtomic {
			existing.StakeAtomic = req.StakeAtomic
			existing.StakeQTP = monetary.FormatQTP(existing.StakeAtomic)
		}
		cp := *existing
		return &cp, nil
	}
	if len(r.validators) >= MaxValidators {
		return nil, fmt.Errorf("maximum validator set size (%d) reached", MaxValidators)
	}

	actHeight := ((currentHeight / r.policy.EpochBlocks) + 1) * r.policy.EpochBlocks
	rec := &ValidatorRecord{
		ValidatorID:      valID,
		Moniker:          moniker,
		P2PAddr:          p2pAddr,
		RewardAddress:    rewardAddr,
		StakeAtomic:      req.StakeAtomic,
		StakeQTP:         monetary.FormatQTP(req.StakeAtomic),
		Status:           StatusPending,
		RegisteredHeight: currentHeight,
		ActivationHeight: actHeight,
	}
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

// SlashEquivocation slashes 50% of a Byzantine validator's bonded stake upon double-vote detection
// and jails the validator out of the active set (preserving liveness if > 1 validator active).
func (r *Registry) SlashEquivocation(validatorID pqcrypto.Hash, currentHeight uint64) (slashedAtomic uint64, rec *ValidatorRecord, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	v, exists := r.validators[validatorID]
	if !exists {
		return 0, nil, false
	}
	penalty := v.StakeAtomic / 2
	v.StakeAtomic -= penalty
	v.StakeQTP = monetary.FormatQTP(v.StakeAtomic)
	v.SlashedCount++
	if len(r.activeRosterLocked()) > 1 {
		v.Status = StatusSlashed
	}
	cp := *v
	return penalty, &cp, true
}

// AdvanceEpoch checks whether any pending validators activate at currentHeight and returns
// (changed, sortedActiveRoster).
func (r *Registry) AdvanceEpoch(currentHeight uint64) (bool, []pqcrypto.Hash) {
	r.mu.Lock()
	defer r.mu.Unlock()
	changed := false
	for _, v := range r.validators {
		if v.Status == StatusPending && currentHeight >= v.ActivationHeight {
			v.Status = StatusActive
			changed = true
		}
	}
	return changed, r.activeRosterLocked()
}

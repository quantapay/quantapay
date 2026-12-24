// Package runtime implements pqpay's thin native host, immutable Constitutional
// guardrails, versioned post-quantum Crypto-Agility registry, and timelocked
// forkless on-chain runtime upgrades (zero hard forks or manual node restarts).
package runtime

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"sync"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
)

// Constitution defines immutable protocol invariants enforced directly by the
// thin native host. Not even a 100% governance vote can violate these ceilings.
type Constitution struct {
	MaxSupplyCeiling       uint64 // Hard ceiling (21,000,000 QTP)
	MaxFounderCapBps       uint64 // Max cumulative founder share in bps (1000 = 10%)
	MaxFounderShareBps     uint64 // Max Epoch-0 per-block founder share in bps (2000 = 20%)
	MaxFounderStreamEpochs uint64 // Max halving epochs allowed for founder stream (1 = Epoch 0 only)
	MinTimelockBlocks      uint64 // Minimum mandatory delay before any upgrade activates
	RequirePostQuantum     bool   // Disallows downgrading to classical ECC/RSA
	RequireZeroKnowledge   bool   // Disallows removing shielded ZK verification
	LockMonetarySchedule   bool   // Freezes 21M cap, initial reward, halving curve & founder split immutably after Genesis
}

// DefaultConstitution returns pqpay's immutable security & scarcity guardrails.
func DefaultConstitution(minTimelockBlocks uint64) Constitution {
	if minTimelockBlocks == 0 {
		minTimelockBlocks = 5
	}
	return Constitution{
		MaxSupplyCeiling:       monetary.DefaultMaxSupply,
		MaxFounderCapBps:       1_000, // Strictly <= 10.0%
		MaxFounderShareBps:     2_000, // Strictly <= 20.0% of Epoch-0 subsidy
		MaxFounderStreamEpochs: 1,     // Epoch 0 only; 0% forever after
		MinTimelockBlocks:      minTimelockBlocks,
		RequirePostQuantum:     true,
		RequireZeroKnowledge:   true,
		LockMonetarySchedule:   true,
	}
}

// Digest returns a canonical SHA3-256 commitment to all immutable Constitutional invariants.
func (c Constitution) Digest() pqcrypto.Hash {
	var buf [43]byte
	binary.LittleEndian.PutUint64(buf[0:8], c.MaxSupplyCeiling)
	binary.LittleEndian.PutUint64(buf[8:16], c.MaxFounderCapBps)
	binary.LittleEndian.PutUint64(buf[16:24], c.MaxFounderShareBps)
	binary.LittleEndian.PutUint64(buf[24:32], c.MaxFounderStreamEpochs)
	binary.LittleEndian.PutUint64(buf[32:40], c.MinTimelockBlocks)
	if c.RequirePostQuantum {
		buf[40] = 1
	}
	if c.RequireZeroKnowledge {
		buf[41] = 1
	}
	if c.LockMonetarySchedule {
		buf[42] = 1
	}
	return pqcrypto.HashDomain("pqpay.constitution.v1", buf[:])
}

// AlgorithmSpec describes one versioned cryptographic algorithm in the Crypto-Agility registry.
type AlgorithmSpec struct {
	ID          uint8  `json:"id"`
	Name        string `json:"name"`
	PostQuantum bool   `json:"post_quantum"`
	Active      bool   `json:"active"`
}

// CryptoRegistry enables forkless post-quantum algorithm rotation (e.g., adding
// FN-DSA-512 / SLH-DSA-256 or migrating STARK proof versions without a hard fork).
type CryptoRegistry struct {
	SigAlgorithms      []AlgorithmSpec `json:"sig_algorithms"`
	KEMAlgorithms      []AlgorithmSpec `json:"kem_algorithms"`
	ActiveSTARKVersion uint32          `json:"active_stark_version"`
}

// DefaultCryptoRegistry initializes with NIST FIPS 203/204 + 138-bit PQ Goldilocks zk-STARK v6.
func DefaultCryptoRegistry() CryptoRegistry {
	return CryptoRegistry{
		SigAlgorithms: []AlgorithmSpec{
			{ID: uint8(pqcrypto.SigAlgMLDSA87), Name: "ML-DSA-87 (FIPS 204)", PostQuantum: true, Active: true},
			{ID: uint8(pqcrypto.SigAlgMLDSA65), Name: "ML-DSA-65 (FIPS 204)", PostQuantum: true, Active: true},
		},
		KEMAlgorithms: []AlgorithmSpec{
			{ID: uint8(pqcrypto.KEMAlgMLKEM1024), Name: "ML-KEM-1024 (FIPS 203)", PostQuantum: true, Active: true},
		},
		ActiveSTARKVersion: 6,
	}
}

// RuntimeBundle is the complete deterministic protocol runtime stored on-chain and
// swapped atomically across all validator nodes at ActivationHeight.
type RuntimeBundle struct {
	Version            uint32          `json:"version"`
	Name               string          `json:"name"`
	MinTxFee           uint64          `json:"min_tx_fee"`
	MaxBlockGas        uint64          `json:"max_block_gas"`
	ZeroKnowledgeMode  bool            `json:"zero_knowledge_mode"`
	Policy             monetary.Policy `json:"policy"`
	Crypto             CryptoRegistry  `json:"crypto"`
	PolicyHookBytecode []byte          `json:"policy_hook_bytecode,omitempty"`
}

// Clone returns an isolated deep copy of RuntimeBundle.
func (b *RuntimeBundle) Clone() *RuntimeBundle {
	if b == nil {
		return nil
	}
	cp := *b
	cp.Crypto.SigAlgorithms = append([]AlgorithmSpec(nil), b.Crypto.SigAlgorithms...)
	cp.Crypto.KEMAlgorithms = append([]AlgorithmSpec(nil), b.Crypto.KEMAlgorithms...)
	cp.PolicyHookBytecode = append([]byte(nil), b.PolicyHookBytecode...)
	return &cp
}

// CodeHash computes the canonical SHA3-256 commitment identifying this runtime version.
func (b *RuntimeBundle) CodeHash() pqcrypto.Hash {
	var nums [120]byte
	binary.LittleEndian.PutUint32(nums[0:4], b.Version)
	binary.LittleEndian.PutUint64(nums[4:12], b.MinTxFee)
	binary.LittleEndian.PutUint64(nums[12:20], b.MaxBlockGas)
	binary.LittleEndian.PutUint64(nums[20:28], b.Policy.MaxSupply)
	binary.LittleEndian.PutUint64(nums[28:36], b.Policy.InitialReward)
	binary.LittleEndian.PutUint64(nums[36:44], b.Policy.HalvingInterval)
	binary.LittleEndian.PutUint64(nums[44:52], b.Policy.FounderStreamEpochs)
	binary.LittleEndian.PutUint64(nums[52:60], b.Policy.FounderShareBps)
	binary.LittleEndian.PutUint64(nums[60:68], b.Policy.FounderMaxTotal)
	binary.LittleEndian.PutUint64(nums[68:76], b.Policy.FeeImmediateBps)
	binary.LittleEndian.PutUint64(nums[76:84], b.Policy.FeeVaultReleaseBps)
	binary.LittleEndian.PutUint64(nums[84:92], b.Policy.RewardBatchEpochBlocks)
	binary.LittleEndian.PutUint64(nums[92:100], b.Policy.RewardBatchActivationHeight)
	binary.LittleEndian.PutUint64(nums[100:108], b.Policy.FounderVestingStartHeight)
	binary.LittleEndian.PutUint32(nums[108:112], uint32(b.Crypto.ActiveSTARKVersion))
	if b.ZeroKnowledgeMode {
		nums[112] = 1
	}
	parts := [][]byte{
		nums[:113],
		[]byte(b.Name),
		b.PolicyHookBytecode,
	}
	for _, a := range b.Crypto.SigAlgorithms {
		var flags byte
		if a.PostQuantum {
			flags |= 1
		}
		if a.Active {
			flags |= 2
		}
		parts = append(parts, []byte{a.ID, flags}, []byte(a.Name))
	}
	for _, a := range b.Crypto.KEMAlgorithms {
		var flags byte
		if a.PostQuantum {
			flags |= 1
		}
		if a.Active {
			flags |= 2
		}
		parts = append(parts, []byte{a.ID, flags}, []byte(a.Name))
	}
	return pqcrypto.HashDomain("pqpay.runtime.bundle.v3", parts...)
}

// ScheduledUpgrade represents a governance-approved runtime waiting out its timelock.
type ScheduledUpgrade struct {
	ProposalID       uint64         `json:"proposal_id"`
	Bundle           *RuntimeBundle `json:"bundle"`
	CodeHash         pqcrypto.Hash  `json:"code_hash"`
	QueuedAtHeight   uint64         `json:"queued_at_height"`
	ActivationHeight uint64         `json:"activation_height"`
	Canceled         bool           `json:"canceled"`
	CancelReason     string         `json:"cancel_reason,omitempty"`
	Activated        bool           `json:"activated"`
}

// Host is the minimal native runtime host that guards Constitutional invariants
// and executes forkless runtime hot-swaps on exact finalized block boundaries.
type Host struct {
	mu           sync.RWMutex
	constitution Constitution
	active       *RuntimeBundle
	queued       map[uint64]*ScheduledUpgrade // keyed by ProposalID
	history      []*ScheduledUpgrade
}

// NewHost initializes the native host with Genesis Runtime v1 and Constitutional rules.
func NewHost(constitution Constitution, genesisBundle *RuntimeBundle) (*Host, error) {
	if genesisBundle == nil {
		genesisBundle = &RuntimeBundle{
			Version:           1,
			Name:              "quantapay-v1.0-genesis",
			MinTxFee:          10_000,
			MaxBlockGas:       10_000_000,
			ZeroKnowledgeMode: true,
			Policy:            monetary.MainnetPolicy(),
			Crypto:            DefaultCryptoRegistry(),
		}
	}
	h := &Host{
		constitution: constitution,
		queued:       make(map[uint64]*ScheduledUpgrade),
	}
	if err := h.checkConstitution(genesisBundle); err != nil {
		return nil, fmt.Errorf("invalid genesis runtime bundle: %w", err)
	}
	h.active = genesisBundle.Clone()
	return h, nil
}

// Constitution returns the host's immutable rules.
func (h *Host) Constitution() Constitution {
	return h.constitution
}

// ActiveRuntime returns a safe copy of the currently active on-chain runtime.
func (h *Host) ActiveRuntime() *RuntimeBundle {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.active.Clone()
}

// RestoreActiveRuntime atomically validates and replaces the active runtime bundle (e.g. after snapshot fast-sync).
func (h *Host) RestoreActiveRuntime(bundle *RuntimeBundle) error {
	if bundle == nil {
		return errors.New("nil runtime bundle")
	}
	if err := h.checkConstitution(bundle); err != nil {
		return fmt.Errorf("invalid snapshot runtime bundle: %w", err)
	}
	h.mu.Lock()
	h.active = bundle.Clone()
	h.mu.Unlock()
	return nil
}

// ValidateUpgradeBundle enforces monotonic versioning, immutable Constitutional rules,
// and strict post-Genesis immutability of the 21M monetary emission schedule.
func (h *Host) ValidateUpgradeBundle(b *RuntimeBundle) error {
	h.mu.RLock()
	active := h.active.Clone()
	h.mu.RUnlock()
	if b == nil {
		return errors.New("nil runtime bundle")
	}
	if b.Version <= active.Version {
		return fmt.Errorf("upgrade version %d must be > active version %d", b.Version, active.Version)
	}
	if b.Name == "" {
		return errors.New("runtime upgrade name required")
	}
	if err := h.checkConstitution(b); err != nil {
		return err
	}
	if h.constitution.RequirePostQuantum && b.Crypto.ActiveSTARKVersion < active.Crypto.ActiveSTARKVersion {
		return fmt.Errorf("constitutional violation: cannot downgrade STARK version %d -> %d",
			active.Crypto.ActiveSTARKVersion, b.Crypto.ActiveSTARKVersion)
	}
	if h.constitution.LockMonetarySchedule {
		if b.Policy.MaxSupply != active.Policy.MaxSupply {
			return fmt.Errorf("constitutional violation: MaxSupply is immutably locked at %d (proposed %d)",
				active.Policy.MaxSupply, b.Policy.MaxSupply)
		}
		if b.Policy.InitialReward != active.Policy.InitialReward {
			return fmt.Errorf("constitutional violation: InitialReward is immutably locked at %d (proposed %d)",
				active.Policy.InitialReward, b.Policy.InitialReward)
		}
		if b.Policy.HalvingInterval != active.Policy.HalvingInterval {
			return fmt.Errorf("constitutional violation: HalvingInterval is immutably locked at %d (proposed %d)",
				active.Policy.HalvingInterval, b.Policy.HalvingInterval)
		}
		if b.Policy.FounderStreamEpochs != active.Policy.FounderStreamEpochs ||
			b.Policy.FounderShareBps != active.Policy.FounderShareBps ||
			b.Policy.FounderMaxTotal != active.Policy.FounderMaxTotal ||
			b.Policy.FounderVestingStartHeight != active.Policy.FounderVestingStartHeight {
			return errors.New("constitutional violation: Epoch-0 founder stream parameters are immutably locked after Genesis")
		}
		if b.Policy.RewardBatchEpochBlocks != active.Policy.RewardBatchEpochBlocks ||
			b.Policy.RewardBatchActivationHeight != active.Policy.RewardBatchActivationHeight {
			return errors.New("constitutional violation: reward batching schedule is immutably locked after Genesis")
		}
	}
	return nil
}

func (h *Host) checkConstitution(b *RuntimeBundle) error {
	c := h.constitution
	if b.Policy.MaxSupply == 0 || b.Policy.MaxSupply > c.MaxSupplyCeiling {
		return fmt.Errorf("constitutional violation: MaxSupply %d exceeds immutable ceiling %d",
			b.Policy.MaxSupply, c.MaxSupplyCeiling)
	}
	if c.LockMonetarySchedule && (b.Policy.InitialReward == 0 || b.Policy.HalvingInterval == 0) {
		return errors.New("constitutional violation: InitialReward and HalvingInterval must be > 0")
	}
	if b.Policy.FounderStreamEpochs > c.MaxFounderStreamEpochs {
		return fmt.Errorf("constitutional violation: FounderStreamEpochs %d exceeds immutable limit %d",
			b.Policy.FounderStreamEpochs, c.MaxFounderStreamEpochs)
	}
	maxFounderShare := c.MaxFounderShareBps
	if maxFounderShare == 0 {
		maxFounderShare = 2_000
	}
	if b.Policy.FounderShareBps > maxFounderShare {
		return fmt.Errorf("constitutional violation: FounderShareBps %d exceeds immutable ceiling %d",
			b.Policy.FounderShareBps, maxFounderShare)
	}
	maxFounderAbs := (b.Policy.MaxSupply * c.MaxFounderCapBps) / 10_000
	if b.Policy.FounderMaxTotal > maxFounderAbs {
		return fmt.Errorf("constitutional violation: FounderMaxTotal %d exceeds immutable 10%% ceiling %d",
			b.Policy.FounderMaxTotal, maxFounderAbs)
	}
	if b.Policy.FeeImmediateBps > 10_000 || b.Policy.FeeVaultReleaseBps > 10_000 {
		return fmt.Errorf("constitutional violation: fee basis points out of [0, 10000] range (immediate=%d, vaultRelease=%d)",
			b.Policy.FeeImmediateBps, b.Policy.FeeVaultReleaseBps)
	}
	if b.Policy.RewardBatchEpochBlocks > 100_000 {
		return fmt.Errorf("constitutional violation: RewardBatchEpochBlocks %d exceeds 100,000 block cap",
			b.Policy.RewardBatchEpochBlocks)
	}
	if c.RequireZeroKnowledge && !b.ZeroKnowledgeMode {
		return errors.New("constitutional violation: cannot disable zero-knowledge privacy mode")
	}
	if b.MaxBlockGas == 0 {
		return errors.New("MaxBlockGas must be > 0")
	}
	if c.RequirePostQuantum {
		activeSig := 0
		for _, a := range b.Crypto.SigAlgorithms {
			if !a.PostQuantum {
				return fmt.Errorf("constitutional violation: non-post-quantum signature algorithm %q forbidden", a.Name)
			}
			if a.Active {
				activeSig++
			}
		}
		if activeSig == 0 {
			return errors.New("runtime must keep at least one active post-quantum signature algorithm")
		}
		activeKEM := 0
		for _, a := range b.Crypto.KEMAlgorithms {
			if !a.PostQuantum {
				return fmt.Errorf("constitutional violation: non-post-quantum KEM %q forbidden", a.Name)
			}
			if a.Active {
				activeKEM++
			}
		}
		if activeKEM == 0 {
			return errors.New("runtime must keep at least one active post-quantum KEM algorithm")
		}
		if b.Crypto.ActiveSTARKVersion < 2 {
			return errors.New("constitutional violation: STARK version must be >= 2")
		}
	}
	return nil
}

// QueueUpgrade schedules a governance-approved runtime bundle to activate forklessly
// after at least Constitution.MinTimelockBlocks blocks have finalized.
func (h *Host) QueueUpgrade(proposalID uint64, bundle *RuntimeBundle, currentHeight, timelockBlocks uint64) (*ScheduledUpgrade, error) {
	if err := h.ValidateUpgradeBundle(bundle); err != nil {
		return nil, err
	}
	if timelockBlocks < h.constitution.MinTimelockBlocks {
		return nil, fmt.Errorf("timelock %d below constitutional floor %d", timelockBlocks, h.constitution.MinTimelockBlocks)
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if _, exists := h.queued[proposalID]; exists {
		return nil, fmt.Errorf("proposal %d already queued", proposalID)
	}
	su := &ScheduledUpgrade{
		ProposalID:       proposalID,
		Bundle:           bundle.Clone(),
		CodeHash:         bundle.CodeHash(),
		QueuedAtHeight:   currentHeight,
		ActivationHeight: currentHeight + timelockBlocks,
	}
	h.queued[proposalID] = su
	cp := *su
	cp.Bundle = su.Bundle.Clone()
	return &cp, nil
}

// CancelQueuedUpgrade aborts a pending upgrade during its timelock window (e.g. via Citizen Veto).
func (h *Host) CancelQueuedUpgrade(proposalID uint64, reason string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	su, ok := h.queued[proposalID]
	if !ok {
		return fmt.Errorf("no queued upgrade for proposal %d", proposalID)
	}
	if su.Activated {
		return errors.New("cannot cancel already-activated upgrade")
	}
	su.Canceled = true
	su.CancelReason = reason
	delete(h.queued, proposalID)
	h.history = append(h.history, su)
	return nil
}

// OnBlockFinalized checks whether any queued upgrade has reached its ActivationHeight
// and atomically hot-swaps the active runtime without restarting the node or hard-forking.
func (h *Host) OnBlockFinalized(height uint64) (*RuntimeBundle, error) {
	h.mu.Lock()
	defer h.mu.Unlock()

	readyIDs := make([]uint64, 0)
	for id, su := range h.queued {
		if !su.Canceled && !su.Activated && height >= su.ActivationHeight {
			readyIDs = append(readyIDs, id)
		}
	}
	if len(readyIDs) == 0 {
		return nil, nil
	}
	sort.Slice(readyIDs, func(i, j int) bool { return readyIDs[i] < readyIDs[j] })

	var lastActivated *RuntimeBundle
	for _, id := range readyIDs {
		su := h.queued[id]
		if su.Bundle.Version <= h.active.Version {
			su.Canceled = true
			su.CancelReason = "superseded by newer active runtime version"
			delete(h.queued, id)
			h.history = append(h.history, su)
			continue
		}
		h.active = su.Bundle.Clone()
		su.Activated = true
		delete(h.queued, id)
		h.history = append(h.history, su)
		lastActivated = h.active.Clone()
	}
	return lastActivated, nil
}

// History returns past activated or canceled upgrades for transparent auditability.
func (h *Host) History() []*ScheduledUpgrade {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make([]*ScheduledUpgrade, len(h.history))
	for i, s := range h.history {
		cp := *s
		cp.Bundle = s.Bundle.Clone()
		out[i] = &cp
	}
	return out
}

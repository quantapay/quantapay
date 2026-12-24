// Package vault implements QuantaPay's Phase 5 Post-Quantum Timelocked Social
// Recovery Vaults (M-of-N ML-DSA-87 Guardian recovery with Owner cancel veto,
// backed directly by pkg/contracts deterministic Note-Predicate VM execution).
package vault

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"sort"
	"strings"
	"sync"
	"time"

	"pqpay/pkg/contracts"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

const (
	StatusActive          = "ACTIVE"
	StatusRecoveryPending = "RECOVERY_PENDING"

	MinDelayBlocks  uint64 = 2
	MaxDelayBlocks  uint64 = 105_120_000 // ~10 years at 3s blocks
	MaxVaults              = 1024
	MaxLabelLen            = 64
	MaxGuardianList        = 7
)

// VaultEvent logs auditable lifecycle transitions for a social recovery vault.
type VaultEvent struct {
	Type      string `json:"type"`
	Height    uint64 `json:"height"`
	Timestamp int64  `json:"timestamp"`
	Detail    string `json:"detail"`
}

// RecoveryRequest tracks an active M-of-N ML-DSA-87 guardian recovery attempt.
type RecoveryRequest struct {
	NewOwnerPKHash     pqcrypto.Hash                          `json:"new_owner_pk_hash"`
	NewOwnerAddress    string                                 `json:"new_owner_address"`
	InitiatedHeight    uint64                                 `json:"initiated_height"`
	ExecuteAfterHeight uint64                                 `json:"execute_after_height"`
	Approvals          map[string]*pqcrypto.SignatureEnvelope `json:"approvals"`
}

// Vault represents an on-chain Post-Quantum Timelocked Social Recovery Vault.
type Vault struct {
	ID                pqcrypto.Hash    `json:"id"`
	Label             string           `json:"label"`
	OwnerPKHash       pqcrypto.Hash    `json:"owner_pk_hash"`
	OwnerAddress      string           `json:"owner_address"`
	Guardians         []pqcrypto.Hash  `json:"guardians"`
	GuardianThreshold int              `json:"guardian_threshold"`
	DelayBlocks       uint64           `json:"delay_blocks"`
	CreatedHeight     uint64           `json:"created_height"`
	Nonce             uint64           `json:"nonce"`
	PredicateHash     pqcrypto.Hash    `json:"predicate_hash"`
	Status            string           `json:"status"`
	PendingRecovery   *RecoveryRequest `json:"pending_recovery,omitempty"`
	History           []VaultEvent     `json:"history,omitempty"`
}

// CreateVaultRequest is signed by the owner's ML-DSA-87 SpendKey.
type CreateVaultRequest struct {
	Label             string                      `json:"label"`
	OwnerAddress      string                      `json:"owner_address"`
	Guardians         []pqcrypto.Hash             `json:"guardians"`
	GuardianThreshold int                         `json:"guardian_threshold"`
	DelayBlocks       uint64                      `json:"delay_blocks"`
	Nonce             uint64                      `json:"nonce"`
	OwnerSig          *pqcrypto.SignatureEnvelope `json:"owner_sig"`
}

// ApproveRecoveryRequest is signed by a registered guardian's ML-DSA-87 SpendKey.
type ApproveRecoveryRequest struct {
	VaultID         pqcrypto.Hash               `json:"vault_id"`
	NewOwnerPKHash  pqcrypto.Hash               `json:"new_owner_pk_hash"`
	NewOwnerAddress string                      `json:"new_owner_address"`
	GuardianSig     *pqcrypto.SignatureEnvelope `json:"guardian_sig"`
}

// CancelRecoveryRequest is signed by the current vault owner's ML-DSA-87 SpendKey
// during the timelock veto window to abort a rogue or unwanted recovery.
type CancelRecoveryRequest struct {
	VaultID         pqcrypto.Hash               `json:"vault_id"`
	InitiatedHeight uint64                      `json:"initiated_height"`
	OwnerSig        *pqcrypto.SignatureEnvelope `json:"owner_sig"`
}

// Snapshot serializes all vaults cleanly into storage.DiskState.
type Snapshot struct {
	Vaults []*Vault `json:"vaults,omitempty"`
}

// Registry maintains all active Post-Quantum Timelocked Social Recovery Vaults.
type Registry struct {
	mu     sync.RWMutex
	vaults map[pqcrypto.Hash]*Vault
}

// NewRegistry creates an empty vault registry.
func NewRegistry() *Registry {
	return &Registry{
		vaults: make(map[pqcrypto.Hash]*Vault),
	}
}

// Restore rebuilds a Registry from a persisted Snapshot.
func Restore(snap *Snapshot) *Registry {
	r := NewRegistry()
	if snap == nil {
		return r
	}
	for _, v := range snap.Vaults {
		if v != nil {
			cp := cloneVault(v)
			r.vaults[cp.ID] = cp
		}
	}
	return r
}

// ReplaceFromSnapshot atomically replaces vault records from a verified remote snapshot.
func (r *Registry) ReplaceFromSnapshot(snap *Snapshot) {
	if snap == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	next := make(map[pqcrypto.Hash]*Vault, len(snap.Vaults))
	for _, v := range snap.Vaults {
		if v != nil {
			cp := cloneVault(v)
			next[cp.ID] = cp
		}
	}
	r.vaults = next
}

// Snapshot exports a deterministic copy of all vaults for crash-safe persistence.
func (r *Registry) Snapshot() *Snapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	list := make([]*Vault, 0, len(r.vaults))
	for _, v := range r.vaults {
		list = append(list, cloneVault(v))
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].ID.Hex() < list[j].ID.Hex()
	})
	return &Snapshot{Vaults: list}
}

// List returns all registered vaults sorted by creation height descending.
func (r *Registry) List() []*Vault {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*Vault, 0, len(r.vaults))
	for _, v := range r.vaults {
		out = append(out, cloneVault(v))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedHeight != out[j].CreatedHeight {
			return out[i].CreatedHeight > out[j].CreatedHeight
		}
		return out[i].ID.Hex() < out[j].ID.Hex()
	})
	return out
}

// Get returns a copy of a single vault by ID.
func (r *Registry) Get(id pqcrypto.Hash) (*Vault, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	v, ok := r.vaults[id]
	if !ok {
		return nil, false
	}
	return cloneVault(v), true
}

// CreateDigest computes the canonical SHA3-256 digest signed by the owner when creating a vault.
func CreateDigest(label, ownerAddr string, guardians []pqcrypto.Hash, threshold int, delayBlocks, nonce uint64) pqcrypto.Hash {
	sorted := canonicalGuardians(guardians)
	var meta [20]byte
	binary.LittleEndian.PutUint32(meta[0:4], uint32(threshold))
	binary.LittleEndian.PutUint64(meta[4:12], delayBlocks)
	binary.LittleEndian.PutUint64(meta[12:20], nonce)
	parts := make([][]byte, 0, 3+len(sorted))
	parts = append(parts, []byte(strings.TrimSpace(label)), []byte(strings.TrimSpace(ownerAddr)), meta[:])
	for _, g := range sorted {
		cp := g
		parts = append(parts, cp[:])
	}
	return pqcrypto.HashDomain("pqpay.vault.create.v1", parts...)
}

// RecoverDigest computes the canonical SHA3-256 digest signed by each guardian approving a recovery.
// Signed under pqcrypto.CtxSpendAuth so the exact signatures execute directly in pkg/contracts VM!
func RecoverDigest(vaultID, newOwnerPKHash pqcrypto.Hash, newOwnerAddr string) pqcrypto.Hash {
	return pqcrypto.HashDomain("pqpay.vault.recover.v1", vaultID[:], newOwnerPKHash[:], []byte(strings.TrimSpace(newOwnerAddr)))
}

// CancelDigest computes the canonical SHA3-256 digest signed by the current owner to veto a recovery.
func CancelDigest(vaultID pqcrypto.Hash, initiatedHeight uint64) pqcrypto.Hash {
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], initiatedHeight)
	return pqcrypto.HashDomain("pqpay.vault.cancel.v1", vaultID[:], buf[:])
}

// SignCreateVault signs a CreateVaultRequest with the owner's ML-DSA-87 SpendKey.
func SignCreateVault(owner *pqcrypto.Identity, label, ownerAddr string, guardians []pqcrypto.Hash, threshold int, delayBlocks, nonce uint64) (*CreateVaultRequest, error) {
	if owner == nil {
		return nil, errors.New("nil owner identity")
	}
	sorted := canonicalGuardians(guardians)
	digest := CreateDigest(label, ownerAddr, sorted, threshold, delayBlocks, nonce)
	sig, err := pqcrypto.SignMessage(owner.SpendKey, pqcrypto.CtxSpendAuth, digest[:])
	if err != nil {
		return nil, err
	}
	return &CreateVaultRequest{
		Label:             strings.TrimSpace(label),
		OwnerAddress:      strings.TrimSpace(ownerAddr),
		Guardians:         sorted,
		GuardianThreshold: threshold,
		DelayBlocks:       delayBlocks,
		Nonce:             nonce,
		OwnerSig:          sig,
	}, nil
}

// SignApproveRecovery signs a guardian's ML-DSA-87 approval for rotating a vault to a new owner.
func SignApproveRecovery(guardian *pqcrypto.Identity, vaultID, newOwnerPKHash pqcrypto.Hash, newOwnerAddr string) (*ApproveRecoveryRequest, error) {
	if guardian == nil {
		return nil, errors.New("nil guardian identity")
	}
	digest := RecoverDigest(vaultID, newOwnerPKHash, newOwnerAddr)
	sig, err := pqcrypto.SignMessage(guardian.SpendKey, pqcrypto.CtxSpendAuth, digest[:])
	if err != nil {
		return nil, err
	}
	return &ApproveRecoveryRequest{
		VaultID:         vaultID,
		NewOwnerPKHash:  newOwnerPKHash,
		NewOwnerAddress: strings.TrimSpace(newOwnerAddr),
		GuardianSig:     sig,
	}, nil
}

// SignCancelRecovery signs an owner veto canceling an in-flight recovery during the timelock window.
func SignCancelRecovery(owner *pqcrypto.Identity, vaultID pqcrypto.Hash, initiatedHeight uint64) (*CancelRecoveryRequest, error) {
	if owner == nil {
		return nil, errors.New("nil owner identity")
	}
	digest := CancelDigest(vaultID, initiatedHeight)
	sig, err := pqcrypto.SignMessage(owner.SpendKey, pqcrypto.CtxSpendAuth, digest[:])
	if err != nil {
		return nil, err
	}
	return &CancelRecoveryRequest{
		VaultID:         vaultID,
		InitiatedHeight: initiatedHeight,
		OwnerSig:        sig,
	}, nil
}

// CreateVault verifies the owner's ML-DSA-87 signature, compiles the pkg/contracts
// timelocked social recovery bytecode predicate, and registers the vault.
func (r *Registry) CreateVault(req *CreateVaultRequest, currentHeight uint64) (*Vault, error) {
	if req == nil {
		return nil, errors.New("nil CreateVaultRequest")
	}
	label := strings.TrimSpace(req.Label)
	if label == "" {
		label = "QuantaPay PQ Vault"
	}
	if len(label) > MaxLabelLen {
		return nil, fmt.Errorf("vault label exceeds %d characters", MaxLabelLen)
	}
	ownerAddr := strings.TrimSpace(req.OwnerAddress)
	if _, err := zkpool.ParseZKAddress(ownerAddr); err != nil {
		return nil, fmt.Errorf("invalid owner_address: %w", err)
	}
	if req.DelayBlocks < MinDelayBlocks {
		return nil, fmt.Errorf("delay_blocks must be >= %d", MinDelayBlocks)
	}
	if req.DelayBlocks > MaxDelayBlocks {
		return nil, fmt.Errorf("delay_blocks %d exceeds maximum %d", req.DelayBlocks, MaxDelayBlocks)
	}
	if req.OwnerSig == nil || req.OwnerSig.Alg != pqcrypto.SigAlgMLDSA87 {
		return nil, errors.New("valid ML-DSA-87 owner_sig required")
	}

	sorted := canonicalGuardians(req.Guardians)
	if len(sorted) < 2 || len(sorted) > MaxGuardianList {
		return nil, fmt.Errorf("require 2..%d unique guardians, got %d", MaxGuardianList, len(sorted))
	}
	if req.GuardianThreshold < 2 || req.GuardianThreshold > len(sorted) {
		return nil, fmt.Errorf("guardian_threshold must be between 2 and %d", len(sorted))
	}

	digest := CreateDigest(label, ownerAddr, sorted, req.GuardianThreshold, req.DelayBlocks, req.Nonce)
	if err := pqcrypto.VerifyMessage(req.OwnerSig, pqcrypto.CtxSpendAuth, digest[:]); err != nil {
		return nil, fmt.Errorf("invalid ML-DSA-87 owner signature: %w", err)
	}
	ownerPKHash := pqcrypto.PubKeyHash(req.OwnerSig)
	for _, g := range sorted {
		if g == ownerPKHash {
			return nil, errors.New("owner cannot also be listed as a guardian")
		}
	}

	unlockHeight, carry := bits.Add64(currentHeight, req.DelayBlocks, 0)
	if carry != 0 {
		return nil, errors.New("vault unlock height overflow")
	}
	prog, err := contracts.NewSocialRecoveryPredicate(ownerPKHash, uint64(req.GuardianThreshold), sorted, unlockHeight)
	if err != nil {
		return nil, err
	}

	vaultID := pqcrypto.HashDomain("pqpay.vault.id.v1", ownerPKHash[:], digest[:])

	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.vaults) >= MaxVaults {
		return nil, errors.New("maximum active vaults limit reached")
	}
	if _, exists := r.vaults[vaultID]; exists {
		return nil, errors.New("vault already exists (use a different nonce)")
	}

	v := &Vault{
		ID:                vaultID,
		Label:             label,
		OwnerPKHash:       ownerPKHash,
		OwnerAddress:      ownerAddr,
		Guardians:         sorted,
		GuardianThreshold: req.GuardianThreshold,
		DelayBlocks:       req.DelayBlocks,
		CreatedHeight:     currentHeight,
		Nonce:             req.Nonce,
		PredicateHash:     prog.Hash(),
		Status:            StatusActive,
		History: []VaultEvent{{
			Type:      "CREATED",
			Height:    currentHeight,
			Timestamp: time.Now().Unix(),
			Detail:    fmt.Sprintf("%d-of-%d ML-DSA-87 guardians, %d-block veto timelock", req.GuardianThreshold, len(sorted), req.DelayBlocks),
		}},
	}
	r.vaults[vaultID] = v
	return cloneVault(v), nil
}

// ApproveRecovery verifies a guardian's ML-DSA-87 signature and advances the vault
// to RECOVERY_PENDING once guardian_threshold approvals are collected.
func (r *Registry) ApproveRecovery(req *ApproveRecoveryRequest, currentHeight uint64) (*Vault, error) {
	if req == nil || req.GuardianSig == nil || req.GuardianSig.Alg != pqcrypto.SigAlgMLDSA87 {
		return nil, errors.New("valid ML-DSA-87 guardian_sig required")
	}
	newAddr := strings.TrimSpace(req.NewOwnerAddress)
	if _, err := zkpool.ParseZKAddress(newAddr); err != nil {
		return nil, fmt.Errorf("invalid new_owner_address: %w", err)
	}
	if req.NewOwnerPKHash.IsZero() {
		return nil, errors.New("new_owner_pk_hash is required")
	}

	digest := RecoverDigest(req.VaultID, req.NewOwnerPKHash, newAddr)
	if err := pqcrypto.VerifyMessage(req.GuardianSig, pqcrypto.CtxSpendAuth, digest[:]); err != nil {
		return nil, fmt.Errorf("invalid ML-DSA-87 guardian signature: %w", err)
	}
	guardianPKHash := pqcrypto.PubKeyHash(req.GuardianSig)

	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.vaults[req.VaultID]
	if !ok {
		return nil, errors.New("vault not found")
	}
	isGuardian := false
	for _, g := range v.Guardians {
		if g == guardianPKHash {
			isGuardian = true
			break
		}
	}
	if !isGuardian {
		return nil, fmt.Errorf("signer %s is not a registered guardian of this vault", guardianPKHash.Short())
	}

	if v.PendingRecovery == nil {
		v.PendingRecovery = &RecoveryRequest{
			NewOwnerPKHash:  req.NewOwnerPKHash,
			NewOwnerAddress: newAddr,
			InitiatedHeight: currentHeight,
			Approvals:       make(map[string]*pqcrypto.SignatureEnvelope),
		}
	} else {
		if v.PendingRecovery.NewOwnerPKHash != req.NewOwnerPKHash || v.PendingRecovery.NewOwnerAddress != newAddr {
			return nil, errors.New("conflicting recovery request already in progress (owner must cancel first)")
		}
	}
	gHex := guardianPKHash.Hex()
	if _, dup := v.PendingRecovery.Approvals[gHex]; dup {
		return nil, errors.New("guardian already approved this recovery")
	}
	v.PendingRecovery.Approvals[gHex] = req.GuardianSig

	detail := fmt.Sprintf("guardian %s approved (%d/%d)", guardianPKHash.Short(), len(v.PendingRecovery.Approvals), v.GuardianThreshold)
	if len(v.PendingRecovery.Approvals) >= v.GuardianThreshold && v.Status != StatusRecoveryPending {
		v.Status = StatusRecoveryPending
		unlockHeight, carry := bits.Add64(currentHeight, v.DelayBlocks, 0)
		if carry != 0 {
			unlockHeight = ^uint64(0)
		}
		v.PendingRecovery.ExecuteAfterHeight = unlockHeight
		detail = fmt.Sprintf("quorum %d/%d reached — timelock veto window until block #%d",
			len(v.PendingRecovery.Approvals), v.GuardianThreshold, v.PendingRecovery.ExecuteAfterHeight)
	}
	v.History = append(v.History, VaultEvent{
		Type:      "RECOVERY_APPROVED",
		Height:    currentHeight,
		Timestamp: time.Now().Unix(),
		Detail:    detail,
	})
	return cloneVault(v), nil
}

// CancelRecovery verifies the current owner's ML-DSA-87 veto signature and aborts
// any pending recovery request before timelock expiration.
func (r *Registry) CancelRecovery(req *CancelRecoveryRequest, currentHeight uint64) (*Vault, error) {
	if req == nil || req.OwnerSig == nil || req.OwnerSig.Alg != pqcrypto.SigAlgMLDSA87 {
		return nil, errors.New("valid ML-DSA-87 owner_sig required")
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.vaults[req.VaultID]
	if !ok {
		return nil, errors.New("vault not found")
	}
	if v.PendingRecovery == nil {
		return nil, errors.New("no pending recovery to cancel")
	}
	if req.InitiatedHeight != v.PendingRecovery.InitiatedHeight {
		return nil, fmt.Errorf("initiated_height mismatch: got %d, want %d", req.InitiatedHeight, v.PendingRecovery.InitiatedHeight)
	}

	digest := CancelDigest(req.VaultID, req.InitiatedHeight)
	if err := pqcrypto.VerifyMessage(req.OwnerSig, pqcrypto.CtxSpendAuth, digest[:]); err != nil {
		return nil, fmt.Errorf("invalid ML-DSA-87 owner cancel signature: %w", err)
	}
	if pqcrypto.PubKeyHash(req.OwnerSig) != v.OwnerPKHash {
		return nil, errors.New("only the current vault owner can veto a pending recovery")
	}

	// Verify owner cancel branch via pkg/contracts deterministic VM too!
	prog, err := contracts.NewSocialRecoveryPredicate(v.OwnerPKHash, uint64(v.GuardianThreshold), v.Guardians, v.PendingRecovery.ExecuteAfterHeight)
	if err != nil {
		return nil, err
	}
	res, err := contracts.Execute(prog, &contracts.Witness{
		StackItems: [][]byte{{1}}, // Owner override branch
		Signatures: []*pqcrypto.SignatureEnvelope{req.OwnerSig},
	}, contracts.EvalContext{
		BlockHeight: currentHeight,
		SigHash:     digest,
	})
	if err != nil || !res.Passed {
		return nil, fmt.Errorf("contracts VM rejected owner cancel witness: %v", err)
	}

	v.PendingRecovery = nil
	v.Status = StatusActive
	v.History = append(v.History, VaultEvent{
		Type:      "RECOVERY_CANCELED_BY_OWNER",
		Height:    currentHeight,
		Timestamp: time.Now().Unix(),
		Detail:    fmt.Sprintf("owner %s vetoed recovery (VM gas=%d)", v.OwnerPKHash.Short(), res.GasUsed),
	})
	return cloneVault(v), nil
}

// ExecuteRecovery permissionlessly finalizes a timelocked recovery once BlockHeight >= ExecuteAfterHeight,
// verifying the collected guardian ML-DSA-87 signatures through the pkg/contracts deterministic VM.
func (r *Registry) ExecuteRecovery(vaultID pqcrypto.Hash, currentHeight uint64) (*Vault, uint64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	v, ok := r.vaults[vaultID]
	if !ok {
		return nil, 0, errors.New("vault not found")
	}
	if v.Status != StatusRecoveryPending || v.PendingRecovery == nil {
		return nil, 0, errors.New("vault has no quorum-approved pending recovery")
	}
	if currentHeight < v.PendingRecovery.ExecuteAfterHeight {
		return nil, 0, fmt.Errorf("timelock still active: current height #%d < unlock #%d (%d blocks remaining)",
			currentHeight, v.PendingRecovery.ExecuteAfterHeight, v.PendingRecovery.ExecuteAfterHeight-currentHeight)
	}

	prog, err := contracts.NewSocialRecoveryPredicate(v.OwnerPKHash, uint64(v.GuardianThreshold), v.Guardians, v.PendingRecovery.ExecuteAfterHeight)
	if err != nil {
		return nil, 0, err
	}
	sigs := make([]*pqcrypto.SignatureEnvelope, 0, len(v.PendingRecovery.Approvals))
	for _, s := range v.PendingRecovery.Approvals {
		sigs = append(sigs, s)
	}
	digest := RecoverDigest(v.ID, v.PendingRecovery.NewOwnerPKHash, v.PendingRecovery.NewOwnerAddress)
	res, err := contracts.Execute(prog, &contracts.Witness{
		StackItems: [][]byte{{0}}, // Timelocked guardian recovery branch
		Signatures: sigs,
	}, contracts.EvalContext{
		BlockHeight: currentHeight,
		SigHash:     digest,
	})
	if err != nil || !res.Passed {
		return nil, 0, fmt.Errorf("contracts VM rejected recovery execution: %v", err)
	}

	oldOwner := v.OwnerPKHash
	v.OwnerPKHash = v.PendingRecovery.NewOwnerPKHash
	v.OwnerAddress = v.PendingRecovery.NewOwnerAddress
	v.PendingRecovery = nil
	v.Status = StatusActive
	if nextProg, err := contracts.NewSocialRecoveryPredicate(v.OwnerPKHash, uint64(v.GuardianThreshold), v.Guardians, currentHeight+v.DelayBlocks); err == nil {
		v.PredicateHash = nextProg.Hash()
	}
	v.History = append(v.History, VaultEvent{
		Type:      "RECOVERY_EXECUTED",
		Height:    currentHeight,
		Timestamp: time.Now().Unix(),
		Detail:    fmt.Sprintf("rotated owner %s -> %s via %d-of-%d ML-DSA-87 VM proof (gas=%d)", oldOwner.Short(), v.OwnerPKHash.Short(), v.GuardianThreshold, len(v.Guardians), res.GasUsed),
	})
	return cloneVault(v), res.GasUsed, nil
}

func canonicalGuardians(in []pqcrypto.Hash) []pqcrypto.Hash {
	seen := make(map[pqcrypto.Hash]struct{}, len(in))
	out := make([]pqcrypto.Hash, 0, len(in))
	for _, h := range in {
		if h.IsZero() {
			continue
		}
		if _, ok := seen[h]; !ok {
			seen[h] = struct{}{}
			out = append(out, h)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Hex() < out[j].Hex()
	})
	return out
}

func cloneVault(v *Vault) *Vault {
	cp := *v
	cp.Guardians = append([]pqcrypto.Hash(nil), v.Guardians...)
	cp.History = append([]VaultEvent(nil), v.History...)
	if v.PendingRecovery != nil {
		pr := *v.PendingRecovery
		pr.Approvals = make(map[string]*pqcrypto.SignatureEnvelope, len(v.PendingRecovery.Approvals))
		for k, s := range v.PendingRecovery.Approvals {
			pr.Approvals[k] = s
		}
		cp.PendingRecovery = &pr
	}
	return &cp
}

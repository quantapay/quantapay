// Package directory implements QuantaPay's Phase 10.5A+ consensus-replicated short PQ address
// pointer directory ("qtp1s..." = 69 chars, 100% SHA3-256 self-verifying against full 3,210-char
// ML-KEM-1024 qtpzk1... addresses), ML-DSA-87 owned @handles with Mainnet anti-squatting fee
// tiers, DiskKV storage, and infinite-scale .well-known/quantapay.json / DNS TXT domain naming.
package directory

import (
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

const (
	// ShortPointerPrefix identifies a 69-char SHA3-256 verified pointer to a full qtpzk1... address.
	ShortPointerPrefix = "qtp1s"

	// ShortPointerLen is len("qtp1s") + 64 hex chars = 69 characters (fits in QR Version 4!).
	ShortPointerLen = len(ShortPointerPrefix) + 64

	// CtxDirectoryRegister domain-separates ML-DSA-87 directory registration signatures.
	CtxDirectoryRegister = "pqpay.dir.register.v1"

	MaxHandleLen        = 32
	MinHandleLen        = 3
	MaxLabelLen         = 48
	MaxDirectoryEntries = 100_000
)

// Record stores a consensus-replicated short address pointer and optional ML-DSA-87 owned @handle.
type Record struct {
	Pointer          string                      `json:"pointer"`
	Handle           string                      `json:"handle,omitempty"`
	Label            string                      `json:"label,omitempty"`
	Address          string                      `json:"address"`
	SpendPKHash      pqcrypto.Hash               `json:"spend_pk_hash"`
	RegisteredHeight uint64                      `json:"registered_height"`
	UpdatedHeight    uint64                      `json:"updated_height"`
	ExpiresHeight    uint64                      `json:"expires_height,omitempty"`
	FeePaidAtomic    uint64                      `json:"fee_paid_atomic,omitempty"`
	Sig              *pqcrypto.SignatureEnvelope `json:"sig,omitempty"`
}

// RegisterRequest is an ML-DSA-87 signed request to register a qtpzk1... address under its
// deterministic 69-char qtp1s... pointer and optional human-readable @handle.
type RegisterRequest struct {
	Address     string                      `json:"address"`
	Handle      string                      `json:"handle,omitempty"`
	Label       string                      `json:"label,omitempty"`
	SpendPKHash pqcrypto.Hash               `json:"spend_pk_hash"`
	FeeTx       *zkpool.ZKTransaction       `json:"fee_tx,omitempty"`
	Sig         *pqcrypto.SignatureEnvelope `json:"sig"`
}

// Snapshot persists the full deterministic directory state across restarts.
type Snapshot struct {
	Records    []*Record       `json:"records,omitempty"`
	UsedFeeTxs []pqcrypto.Hash `json:"used_fee_txs,omitempty"`
}

// ComputePointer deterministically derives the 69-character SHA3-256 short pointer ("qtp1s...")
// for any valid full ML-KEM-1024 qtpzk1... stealth address.
func ComputePointer(zkAddrEncoded string) (string, error) {
	addr, err := zkpool.ParseZKAddress(strings.TrimSpace(zkAddrEncoded))
	if err != nil {
		return "", fmt.Errorf("invalid qtpzk1 address: %w", err)
	}
	canonical := addr.Encode()
	h := pqcrypto.HashDomain("pqpay.addr.ptr.v1", []byte(canonical))
	return ShortPointerPrefix + h.Hex(), nil
}

// IsShortPointer reports whether s is a syntactically valid 69-char qtp1s... short pointer.
func IsShortPointer(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) != ShortPointerLen || !strings.HasPrefix(s, ShortPointerPrefix) {
		return false
	}
	_, err := hex.DecodeString(s[len(ShortPointerPrefix):])
	return err == nil
}

// VerifyPointer cryptographically verifies that zkAddrEncoded hashes to exact short pointer ptr.
// Guarantees ZERO trust in any RPC node or directory server when resolving qtp1s... QR codes!
func VerifyPointer(pointer, zkAddrEncoded string) error {
	want := strings.ToLower(strings.TrimSpace(pointer))
	if !IsShortPointer(want) {
		return errors.New("invalid qtp1s short pointer format")
	}
	got, err := ComputePointer(zkAddrEncoded)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
		return fmt.Errorf("short pointer cryptographic mismatch: resolved address hashes to %s, want %s", got[:17], want[:17])
	}
	return nil
}

// NormalizeHandle validates and canonicalizes an optional human-readable @handle
// (returns empty string if raw is empty).
func NormalizeHandle(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "@")
	if s == "" {
		return "", nil
	}
	if len(s) < MinHandleLen || len(s) > MaxHandleLen {
		return "", fmt.Errorf("handle length must be %d..%d chars", MinHandleLen, MaxHandleLen)
	}
	for _, reserved := range []string{"qtp1", "qtpzk", "qtpvk", "qtpinv", "qtppay", "admin", "system", "quantapay"} {
		if s == reserved || strings.HasPrefix(s, reserved) && (reserved == "qtp1" || reserved == "qtpzk" || reserved == "qtpvk" || reserved == "qtpinv") {
			return "", fmt.Errorf("handle %q uses a reserved prefix", s)
		}
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		isSep := c == '-' || c == '_' || c == '.'
		if i == 0 || i == len(s)-1 {
			if !isAlphaNum {
				return "", errors.New("handle must start and end with a lowercase letter or digit")
			}
		} else if !isAlphaNum && !isSep {
			return "", fmt.Errorf("invalid character %q in handle (allowed: a-z, 0-9, -, _, .)", c)
		}
	}
	return s, nil
}

func registerDigest(canonicalAddr, normHandle, label string, spendPKHash pqcrypto.Hash) pqcrypto.Hash {
	return pqcrypto.HashDomain(
		CtxDirectoryRegister,
		[]byte(canonicalAddr),
		[]byte{0},
		[]byte(normHandle),
		[]byte{0},
		[]byte(label),
		spendPKHash[:],
	)
}

func registerDigestWithFee(canonicalAddr, normHandle, label string, spendPKHash pqcrypto.Hash, feeTx *zkpool.ZKTransaction) pqcrypto.Hash {
	if feeTx == nil {
		return registerDigest(canonicalAddr, normHandle, label, spendPKHash)
	}
	fh := pqcrypto.Hash(feeTx.SigHash())
	return pqcrypto.HashDomain(
		CtxDirectoryRegister,
		[]byte(canonicalAddr),
		[]byte{0},
		[]byte(normHandle),
		[]byte{0},
		[]byte(label),
		spendPKHash[:],
		fh[:],
	)
}

// SignRegisterRequest builds an ML-DSA-87 signed directory registration payload for id.
func SignRegisterRequest(id *pqcrypto.Identity, zkAddrEncoded, handle, label string) (*RegisterRequest, error) {
	return SignRegisterRequestWithFee(id, zkAddrEncoded, handle, label, nil)
}

// SignRegisterRequestWithFee builds an ML-DSA-87 signed directory registration payload
// optionally bound to a shielded FeeTx for Mainnet @handle anti-squatting registration/renewal.
func SignRegisterRequestWithFee(id *pqcrypto.Identity, zkAddrEncoded, handle, label string, feeTx *zkpool.ZKTransaction) (*RegisterRequest, error) {
	if id == nil {
		return nil, errors.New("identity required")
	}
	addr, err := zkpool.ParseZKAddress(strings.TrimSpace(zkAddrEncoded))
	if err != nil {
		return nil, err
	}
	canonical := addr.Encode()
	normHandle, err := NormalizeHandle(handle)
	if err != nil {
		return nil, err
	}
	label = strings.TrimSpace(label)
	if len(label) > MaxLabelLen {
		return nil, fmt.Errorf("label exceeds %d chars", MaxLabelLen)
	}
	d := registerDigestWithFee(canonical, normHandle, label, id.SpendPKHash, feeTx)
	sig, err := pqcrypto.SignMessage(id.SpendKey, CtxDirectoryRegister, d[:])
	if err != nil {
		return nil, fmt.Errorf("sign directory registration: %w", err)
	}
	return &RegisterRequest{
		Address:     canonical,
		Handle:      normHandle,
		Label:       label,
		SpendPKHash: id.SpendPKHash,
		FeeTx:       feeTx,
		Sig:         sig,
	}, nil
}

// VerifyRegisterRequest cryptographically verifies an ML-DSA-87 signed RegisterRequest and
// returns its canonical 69-char short pointer and normalized handle.
func VerifyRegisterRequest(req *RegisterRequest) (pointer, canonicalAddr, normHandle, label string, err error) {
	if req == nil || req.Sig == nil {
		return "", "", "", "", errors.New("missing registration request or ML-DSA-87 signature")
	}
	if req.Sig.Alg != pqcrypto.SigAlgMLDSA87 {
		return "", "", "", "", fmt.Errorf("directory registration requires ML-DSA-87 signature (got alg %d)", req.Sig.Alg)
	}
	if pqcrypto.PubKeyHash(req.Sig) != req.SpendPKHash {
		return "", "", "", "", errors.New("directory signature public key does not match spend_pk_hash")
	}
	addr, err := zkpool.ParseZKAddress(strings.TrimSpace(req.Address))
	if err != nil {
		return "", "", "", "", err
	}
	canonicalAddr = addr.Encode()
	pointer, err = ComputePointer(canonicalAddr)
	if err != nil {
		return "", "", "", "", err
	}
	normHandle, err = NormalizeHandle(req.Handle)
	if err != nil {
		return "", "", "", "", err
	}
	label = strings.TrimSpace(req.Label)
	if len(label) > MaxLabelLen {
		return "", "", "", "", fmt.Errorf("label exceeds %d chars", MaxLabelLen)
	}
	d := registerDigestWithFee(canonicalAddr, normHandle, label, req.SpendPKHash, req.FeeTx)
	if err := pqcrypto.VerifyMessage(req.Sig, CtxDirectoryRegister, d[:]); err != nil {
		return "", "", "", "", fmt.Errorf("invalid ML-DSA-87 directory signature: %w", err)
	}
	return pointer, canonicalAddr, normHandle, label, nil
}

// EncodeStateOp wraps a signed RegisterRequest into a consensus-replicated zkpool.StateOp.
func EncodeStateOp(req *RegisterRequest) (zkpool.StateOp, error) {
	if _, _, _, _, err := VerifyRegisterRequest(req); err != nil {
		return zkpool.StateOp{}, err
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return zkpool.StateOp{}, err
	}
	return zkpool.StateOp{
		Kind:    zkpool.StateOpDirectoryRegister,
		Payload: raw,
	}, nil
}

// ExtractFeeTx decodes an optional shielded FeeTx carried inside a StateOpDirectoryRegister.
func ExtractFeeTx(op zkpool.StateOp) *zkpool.ZKTransaction {
	if op.Kind != zkpool.StateOpDirectoryRegister || len(op.Payload) == 0 {
		return nil
	}
	var req RegisterRequest
	if err := json.Unmarshal(op.Payload, &req); err != nil {
		return nil
	}
	return req.FeeTx
}

// Registry maintains the consensus-replicated mapping of qtp1s... pointers and @handles.
type Registry struct {
	mu             sync.RWMutex
	policy         Policy
	disk           *DiskStore
	parent         *Registry
	byPtr          map[string]*Record // qtp1s... -> *Record
	byHandle       map[string]string  // normalized handle -> qtp1s...
	deletedHandles map[string]struct{}
	usedFeeTxs     map[pqcrypto.Hash]struct{}
}

// New creates an empty Registry.
func New() *Registry {
	return &Registry{
		policy:         DefaultTestnetPolicy(),
		byPtr:          make(map[string]*Record),
		byHandle:       make(map[string]string),
		deletedHandles: make(map[string]struct{}),
		usedFeeTxs:     make(map[pqcrypto.Hash]struct{}),
	}
}

// SetPolicy configures the @handle anti-squatting fee & renewal policy.
func (r *Registry) SetPolicy(p Policy) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.policy = p
}

// Policy returns the active directory policy.
func (r *Registry) Policy() Policy {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.policy
}

// Restore rebuilds a Registry from a persisted Snapshot.
func Restore(snap *Snapshot) *Registry {
	r := New()
	if snap == nil {
		return r
	}
	for _, rec := range snap.Records {
		if rec == nil || !IsShortPointer(rec.Pointer) {
			continue
		}
		if err := VerifyPointer(rec.Pointer, rec.Address); err != nil {
			continue
		}
		cp := *rec
		r.byPtr[cp.Pointer] = &cp
		if cp.Handle != "" {
			r.byHandle[cp.Handle] = cp.Pointer
		}
	}
	for _, h := range snap.UsedFeeTxs {
		if !h.IsZero() {
			r.usedFeeTxs[h] = struct{}{}
		}
	}
	return r
}

// ReplaceFromSnapshot atomically replaces all directory pointers, handles, and used fee hashes
// from a verified snapshot while preserving any attached DiskStore in-place.
func (r *Registry) ReplaceFromSnapshot(snap *Snapshot) error {
	if snap == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.disk != nil {
		if err := r.disk.ReplaceAll(snap.Records, snap.UsedFeeTxs); err != nil {
			return err
		}
		r.byPtr = make(map[string]*Record)
		r.byHandle = make(map[string]string)
		r.deletedHandles = make(map[string]struct{})
		r.usedFeeTxs = make(map[pqcrypto.Hash]struct{})
		return nil
	}

	nextPtr := make(map[string]*Record, len(snap.Records))
	nextHandle := make(map[string]string, len(snap.Records))
	for _, rec := range snap.Records {
		if rec == nil || !IsShortPointer(rec.Pointer) {
			continue
		}
		if err := VerifyPointer(rec.Pointer, rec.Address); err != nil {
			continue
		}
		cp := *rec
		nextPtr[cp.Pointer] = &cp
		if cp.Handle != "" {
			nextHandle[cp.Handle] = cp.Pointer
		}
	}
	nextFees := make(map[pqcrypto.Hash]struct{}, len(snap.UsedFeeTxs))
	for _, h := range snap.UsedFeeTxs {
		if !h.IsZero() {
			nextFees[h] = struct{}{}
		}
	}
	r.byPtr = nextPtr
	r.byHandle = nextHandle
	r.deletedHandles = make(map[string]struct{})
	r.usedFeeTxs = nextFees
	return nil
}

// AttachDiskStore binds a pure-Go crash-safe DiskStore, migrating any in-memory entries
// onto disk and releasing in-RAM maps so directory growth has bounded RAM overhead.
func (r *Registry) AttachDiskStore(ds *DiskStore) error {
	if ds == nil {
		return errors.New("nil disk store")
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	ptrs := make([]string, 0, len(r.byPtr))
	for ptr := range r.byPtr {
		ptrs = append(ptrs, ptr)
	}
	sort.Strings(ptrs)
	for _, ptr := range ptrs {
		rec := r.byPtr[ptr]
		if rec == nil {
			continue
		}
		if existing, ok := ds.GetByPointer(ptr); !ok || rec.UpdatedHeight >= existing.UpdatedHeight {
			if err := ds.PutRecord(rec, ""); err != nil {
				return err
			}
		}
	}
	for h := range r.usedFeeTxs {
		if err := ds.RecordFeeTx(h); err != nil {
			return err
		}
	}
	r.disk = ds
	r.byPtr = make(map[string]*Record)
	r.byHandle = make(map[string]string)
	r.deletedHandles = make(map[string]struct{})
	r.usedFeeTxs = make(map[pqcrypto.Hash]struct{})
	return nil
}

// CloseDiskStore flushes and closes any attached DiskStore cleanly.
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

// DiskStats returns live DiskStore metrics (Enabled=false if running RAM-only).
func (r *Registry) DiskStats() DiskStats {
	r.mu.RLock()
	ds := r.disk
	r.mu.RUnlock()
	if ds == nil {
		return DiskStats{}
	}
	return ds.Stats()
}

// NewOverlay returns an O(1) in-memory copy-on-write overlay backed read-only by r
// so block StateOp validation never scans or mutates DiskKV.
func (r *Registry) NewOverlay() *Registry {
	r.mu.RLock()
	pol := r.policy
	r.mu.RUnlock()
	return &Registry{
		policy:         pol,
		parent:         r,
		byPtr:          make(map[string]*Record),
		byHandle:       make(map[string]string),
		deletedHandles: make(map[string]struct{}),
		usedFeeTxs:     make(map[pqcrypto.Hash]struct{}),
	}
}

// HasFeeTx reports whether feeTxHash has already been consumed.
func (r *Registry) HasFeeTx(h pqcrypto.Hash) bool {
	if h.IsZero() {
		return false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.hasFeeTxLocked(h)
}

func (r *Registry) hasFeeTxLocked(h pqcrypto.Hash) bool {
	if h.IsZero() {
		return false
	}
	if _, ok := r.usedFeeTxs[h]; ok {
		return true
	}
	if r.disk != nil && r.disk.HasFeeTx(h) {
		return true
	}
	if r.parent != nil {
		return r.parent.HasFeeTx(h)
	}
	return false
}

func (r *Registry) getPtrLocked(ptr string) (*Record, bool) {
	if rec, ok := r.byPtr[ptr]; ok {
		cp := *rec
		return &cp, true
	}
	if r.disk != nil {
		if rec, ok := r.disk.GetByPointer(ptr); ok {
			return rec, true
		}
	}
	if r.parent != nil {
		return r.parent.Resolve(ptr)
	}
	return nil, false
}

func (r *Registry) getHandlePtrLocked(normHandle string) (string, bool) {
	if normHandle == "" {
		return "", false
	}
	if _, deleted := r.deletedHandles[normHandle]; deleted {
		return "", false
	}
	if ptr, ok := r.byHandle[normHandle]; ok {
		return ptr, true
	}
	if r.disk != nil {
		if rec, ok := r.disk.GetByHandle(normHandle); ok {
			return rec.Pointer, true
		}
	}
	if r.parent != nil {
		if rec, ok := r.parent.Resolve("@" + normHandle); ok {
			return rec.Pointer, true
		}
	}
	return "", false
}

func (r *Registry) putRecordLocked(rec *Record, oldHandle string) error {
	if rec == nil {
		return errors.New("nil record")
	}
	cp := *rec
	if oldHandle != "" && oldHandle != cp.Handle {
		delete(r.byHandle, oldHandle)
		if r.parent != nil {
			r.deletedHandles[oldHandle] = struct{}{}
		}
	}
	if cp.Handle != "" {
		delete(r.deletedHandles, cp.Handle)
	}
	if r.disk != nil {
		return r.disk.PutRecord(&cp, oldHandle)
	}
	r.byPtr[cp.Pointer] = &cp
	if cp.Handle != "" {
		r.byHandle[cp.Handle] = cp.Pointer
	}
	return nil
}

func (r *Registry) recordFeeTxLocked(h pqcrypto.Hash) error {
	if h.IsZero() {
		return nil
	}
	if r.disk != nil {
		return r.disk.RecordFeeTx(h)
	}
	r.usedFeeTxs[h] = struct{}{}
	return nil
}

// Snapshot exports the complete directory for crash-safe disk checkpoints & WAL metadata.
func (r *Registry) Snapshot() *Snapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.disk != nil {
		return r.disk.Snapshot()
	}
	recs := make([]*Record, 0, len(r.byPtr))
	for _, rec := range r.byPtr {
		cp := *rec
		recs = append(recs, &cp)
	}
	sort.Slice(recs, func(i, j int) bool {
		return recs[i].Pointer < recs[j].Pointer
	})
	fees := make([]pqcrypto.Hash, 0, len(r.usedFeeTxs))
	for h := range r.usedFeeTxs {
		fees = append(fees, h)
	}
	sort.Slice(fees, func(i, j int) bool {
		return fees[i].Hex() < fees[j].Hex()
	})
	return &Snapshot{
		Records:    recs,
		UsedFeeTxs: fees,
	}
}

// Count returns total registered short pointers and named @handles.
func (r *Registry) Count() (pointers, handles int) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.disk != nil {
		return r.disk.Count()
	}
	return len(r.byPtr), len(r.byHandle)
}

func (r *Registry) processRegisterLocked(
	req *RegisterRequest,
	height uint64,
	pool *zkpool.ZKPool,
	mutate bool,
	allowCommitted bool,
) (*Record, error) {
	pointer, canonicalAddr, normHandle, label, err := VerifyRegisterRequest(req)
	if err != nil {
		return nil, err
	}

	existingPtrRec, ptrExists := r.getPtrLocked(pointer)
	if ptrExists && existingPtrRec != nil && existingPtrRec.SpendPKHash != req.SpendPKHash {
		return nil, errors.New("directory pointer is already registered to another ML-DSA-87 identity")
	}
	if r.disk == nil && r.parent == nil && !ptrExists && len(r.byPtr) >= MaxDirectoryEntries {
		return nil, fmt.Errorf("directory capacity reached (%d entries)", MaxDirectoryEntries)
	}

	var oldOwnerRec *Record
	if normHandle != "" {
		if ownerPtr, taken := r.getHandlePtrLocked(normHandle); taken && ownerPtr != pointer {
			ownerRec, found := r.getPtrLocked(ownerPtr)
			if found && ownerRec != nil && ownerRec.SpendPKHash != req.SpendPKHash {
				reclaimable := r.policy.EnforceHandleFees &&
					ownerRec.ExpiresHeight > 0 &&
					height > ownerRec.ExpiresHeight+r.policy.GracePeriodBlocks
				if !reclaimable {
					return nil, fmt.Errorf("handle @%s is already owned by another ML-DSA-87 identity", normHandle)
				}
			}
			oldOwnerRec = ownerRec
		}
	}

	var feePaid uint64
	var consumedFeeTx pqcrypto.Hash
	var newExpiresHeight uint64

	if r.policy.EnforceHandleFees && normHandle != "" {
		feeTier := r.policy.HandleFeeAtomic(normHandle)
		sameOwnerActive := ptrExists &&
			existingPtrRec.SpendPKHash == req.SpendPKHash &&
			existingPtrRec.Handle == normHandle &&
			(existingPtrRec.ExpiresHeight == 0 || height <= existingPtrRec.ExpiresHeight)

		needFee := !sameOwnerActive || req.FeeTx != nil
		if needFee && feeTier > 0 {
			if req.FeeTx == nil {
				return nil, fmt.Errorf("handle @%s requires an on-chain fee transaction of at least %d atomic QTP", normHandle, feeTier)
			}
			fh := pqcrypto.Hash(req.FeeTx.SigHash())
			if r.hasFeeTxLocked(fh) {
				return nil, errors.New("directory handle fee_tx already consumed")
			}
			verifiedHash, fErr := zkpool.VerifyHandleFeeTx(pool, req.FeeTx, feeTier, allowCommitted)
			if fErr != nil {
				return nil, fErr
			}
			feePaid = req.FeeTx.Fee
			consumedFeeTx = verifiedHash
			baseH := height
			if sameOwnerActive && existingPtrRec.ExpiresHeight > baseH {
				baseH = existingPtrRec.ExpiresHeight
			}
			newExpiresHeight = baseH + r.policy.RenewalPeriodBlocks
		}
	}

	if !mutate {
		return nil, nil
	}

	if oldOwnerRec != nil && oldOwnerRec.Pointer != pointer && oldOwnerRec.Handle == normHandle {
		oldOwnerRec.Handle = ""
		oldOwnerRec.ExpiresHeight = 0
		if err := r.putRecordLocked(oldOwnerRec, normHandle); err != nil {
			return nil, err
		}
	}

	if ptrExists {
		if existingPtrRec.SpendPKHash == req.SpendPKHash {
			oldHandle := existingPtrRec.Handle
			if normHandle != "" {
				existingPtrRec.Handle = normHandle
			}
			if label != "" {
				existingPtrRec.Label = label
			}
			existingPtrRec.UpdatedHeight = height
			existingPtrRec.Sig = req.Sig
			if newExpiresHeight > 0 {
				existingPtrRec.ExpiresHeight = newExpiresHeight
				existingPtrRec.FeePaidAtomic += feePaid
			}
			if err := r.putRecordLocked(existingPtrRec, oldHandle); err != nil {
				return nil, err
			}
		}
		if !consumedFeeTx.IsZero() {
			if err := r.recordFeeTxLocked(consumedFeeTx); err != nil {
				return nil, err
			}
		}
		cp := *existingPtrRec
		return &cp, nil
	}

	rec := &Record{
		Pointer:          pointer,
		Handle:           normHandle,
		Label:            label,
		Address:          canonicalAddr,
		SpendPKHash:      req.SpendPKHash,
		RegisteredHeight: height,
		UpdatedHeight:    height,
		ExpiresHeight:    newExpiresHeight,
		FeePaidAtomic:    feePaid,
		Sig:              req.Sig,
	}
	if err := r.putRecordLocked(rec, ""); err != nil {
		return nil, err
	}
	if !consumedFeeTx.IsZero() {
		if err := r.recordFeeTxLocked(consumedFeeTx); err != nil {
			return nil, err
		}
	}
	cp := *rec
	return &cp, nil
}

// ValidateRegister checks whether req can be cleanly admitted without mutating state.
func (r *Registry) ValidateRegister(req *RegisterRequest) error {
	return r.ValidateRegisterWithPool(req, 0, nil)
}

// ValidateRegisterWithPool validates req against pool, height, and anti-squatting fee policy.
func (r *Registry) ValidateRegisterWithPool(req *RegisterRequest, height uint64, pool *zkpool.ZKPool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, err := r.processRegisterLocked(req, height, pool, false, false)
	return err
}

// ApplyRegister validates and applies a signed RegisterRequest at block height.
func (r *Registry) ApplyRegister(req *RegisterRequest, height uint64) (*Record, error) {
	return r.ApplyRegisterWithPool(req, height, nil)
}

// ApplyRegisterWithPool validates and commits req against pool, height, and fee policy.
func (r *Registry) ApplyRegisterWithPool(req *RegisterRequest, height uint64, pool *zkpool.ZKPool) (*Record, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.processRegisterLocked(req, height, pool, true, true)
}

// ValidateStateOp validates a consensus-replicated StateOpDirectoryRegister without mutating state.
func (r *Registry) ValidateStateOp(op zkpool.StateOp) error {
	return r.ValidateStateOpWithPool(op, 0, nil)
}

// ValidateStateOpWithPool validates a consensus-replicated StateOpDirectoryRegister against pool & height.
func (r *Registry) ValidateStateOpWithPool(op zkpool.StateOp, height uint64, pool *zkpool.ZKPool) error {
	if op.Kind != zkpool.StateOpDirectoryRegister {
		return fmt.Errorf("unexpected state op kind %d for directory", op.Kind)
	}
	var req RegisterRequest
	if err := json.Unmarshal(op.Payload, &req); err != nil {
		return fmt.Errorf("decode directory state op: %w", err)
	}
	return r.ValidateRegisterWithPool(&req, height, pool)
}

// ApplyStateOp applies a consensus-replicated StateOpDirectoryRegister at block height.
func (r *Registry) ApplyStateOp(op zkpool.StateOp, height uint64) (*Record, error) {
	return r.ApplyStateOpWithPool(op, height, nil)
}

// ApplyStateOpWithPool applies a consensus-replicated StateOpDirectoryRegister against pool & height.
func (r *Registry) ApplyStateOpWithPool(op zkpool.StateOp, height uint64, pool *zkpool.ZKPool) (*Record, error) {
	if op.Kind != zkpool.StateOpDirectoryRegister {
		return nil, fmt.Errorf("unexpected state op kind %d for directory", op.Kind)
	}
	var req RegisterRequest
	if err := json.Unmarshal(op.Payload, &req); err != nil {
		return nil, fmt.Errorf("decode directory state op: %w", err)
	}
	return r.ApplyRegisterWithPool(&req, height, pool)
}

// Resolve looks up either a 69-char qtp1s... pointer OR an @handle (case-insensitive).
func (r *Registry) Resolve(query string) (*Record, bool) {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return nil, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if IsShortPointer(q) {
		return r.getPtrLocked(q)
	}
	q = strings.TrimPrefix(q, "@")
	if ptr, ok := r.getHandlePtrLocked(q); ok {
		return r.getPtrLocked(ptr)
	}
	return nil, false
}

// List returns up to limit registered records sorted with named @handles first.
func (r *Registry) List(limit int) []*Record {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.disk != nil {
		return r.disk.AllRecords(limit)
	}
	out := make([]*Record, 0, len(r.byPtr))
	for _, rec := range r.byPtr {
		cp := *rec
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool {
		hi, hj := out[i].Handle != "", out[j].Handle != ""
		if hi != hj {
			return hi
		}
		if out[i].Handle != out[j].Handle {
			return out[i].Handle < out[j].Handle
		}
		return out[i].RegisteredHeight > out[j].RegisteredHeight
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

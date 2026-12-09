// Package directory implements QuantaPay's Phase 10.5A consensus-replicated short PQ address
// pointer directory ("qtp1s..." = 69 chars, 100% SHA3-256 self-verifying against full 3,210-char
// ML-KEM-1024 qtpzk1... addresses) and optional ML-DSA-87 owned @handles for PayPay-speed QR
// scanning and Venmo/PayPal-style commerce.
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
	Sig              *pqcrypto.SignatureEnvelope `json:"sig,omitempty"`
}

// RegisterRequest is an ML-DSA-87 signed request to register a qtpzk1... address under its
// deterministic 69-char qtp1s... pointer and optional human-readable @handle.
type RegisterRequest struct {
	Address     string                      `json:"address"`
	Handle      string                      `json:"handle,omitempty"`
	Label       string                      `json:"label,omitempty"`
	SpendPKHash pqcrypto.Hash               `json:"spend_pk_hash"`
	Sig         *pqcrypto.SignatureEnvelope `json:"sig"`
}

// Snapshot persists the full deterministic directory state across restarts.
type Snapshot struct {
	Records []*Record `json:"records,omitempty"`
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

// SignRegisterRequest builds an ML-DSA-87 signed directory registration payload for id.
func SignRegisterRequest(id *pqcrypto.Identity, zkAddrEncoded, handle, label string) (*RegisterRequest, error) {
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
	d := registerDigest(canonical, normHandle, label, id.SpendPKHash)
	sig, err := pqcrypto.SignMessage(id.SpendKey, CtxDirectoryRegister, d[:])
	if err != nil {
		return nil, fmt.Errorf("sign directory registration: %w", err)
	}
	return &RegisterRequest{
		Address:     canonical,
		Handle:      normHandle,
		Label:       label,
		SpendPKHash: id.SpendPKHash,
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
	d := registerDigest(canonicalAddr, normHandle, label, req.SpendPKHash)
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

// Registry maintains the consensus-replicated mapping of qtp1s... pointers and @handles.
type Registry struct {
	mu       sync.RWMutex
	byPtr    map[string]*Record // qtp1s... -> *Record
	byHandle map[string]string  // normalized handle -> qtp1s...
}

// New creates an empty Registry.
func New() *Registry {
	return &Registry{
		byPtr:    make(map[string]*Record),
		byHandle: make(map[string]string),
	}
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
	return r
}

// Snapshot exports the complete directory for crash-safe disk checkpoints & WAL metadata.
func (r *Registry) Snapshot() *Snapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	recs := make([]*Record, 0, len(r.byPtr))
	for _, rec := range r.byPtr {
		cp := *rec
		recs = append(recs, &cp)
	}
	sort.Slice(recs, func(i, j int) bool {
		return recs[i].Pointer < recs[j].Pointer
	})
	return &Snapshot{Records: recs}
}

// Count returns total registered short pointers and named @handles.
func (r *Registry) Count() (pointers, handles int) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.byPtr), len(r.byHandle)
}

// ValidateRegister checks whether req can be cleanly admitted without mutating state.
func (r *Registry) ValidateRegister(req *RegisterRequest) error {
	pointer, _, normHandle, _, err := VerifyRegisterRequest(req)
	if err != nil {
		return err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if _, exists := r.byPtr[pointer]; !exists && len(r.byPtr) >= MaxDirectoryEntries {
		return fmt.Errorf("directory capacity reached (%d entries)", MaxDirectoryEntries)
	}
	if normHandle != "" {
		if existingPtr, taken := r.byHandle[normHandle]; taken {
			if existingRec := r.byPtr[existingPtr]; existingRec != nil && existingRec.SpendPKHash != req.SpendPKHash {
				return fmt.Errorf("handle @%s is already owned by another ML-DSA-87 identity", normHandle)
			}
		}
	}
	return nil
}

// ApplyRegister validates and applies a signed RegisterRequest at block height.
func (r *Registry) ApplyRegister(req *RegisterRequest, height uint64) (*Record, error) {
	pointer, canonicalAddr, normHandle, label, err := VerifyRegisterRequest(req)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if _, exists := r.byPtr[pointer]; !exists && len(r.byPtr) >= MaxDirectoryEntries {
		return nil, fmt.Errorf("directory capacity reached (%d entries)", MaxDirectoryEntries)
	}
	if normHandle != "" {
		if existingPtr, taken := r.byHandle[normHandle]; taken {
			if existingRec := r.byPtr[existingPtr]; existingRec != nil && existingRec.SpendPKHash != req.SpendPKHash {
				return nil, fmt.Errorf("handle @%s is already owned by another ML-DSA-87 identity", normHandle)
			}
			// Owner re-pointing their handle to a new address: clear old handle link cleanly.
			if existingPtr != pointer {
				if oldRec := r.byPtr[existingPtr]; oldRec != nil && oldRec.Handle == normHandle {
					oldRec.Handle = ""
				}
			}
		}
	}

	if existing, ok := r.byPtr[pointer]; ok {
		// Same pointer always maps to the exact same canonical address (SHA3-256 collision-resistant).
		if existing.SpendPKHash == req.SpendPKHash {
			if normHandle != "" {
				if existing.Handle != "" && existing.Handle != normHandle {
					delete(r.byHandle, existing.Handle)
				}
				existing.Handle = normHandle
				r.byHandle[normHandle] = pointer
			}
			if label != "" {
				existing.Label = label
			}
			existing.UpdatedHeight = height
			existing.Sig = req.Sig
		}
		cp := *existing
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
		Sig:              req.Sig,
	}
	r.byPtr[pointer] = rec
	if normHandle != "" {
		r.byHandle[normHandle] = pointer
	}
	cp := *rec
	return &cp, nil
}

// ValidateStateOp validates a consensus-replicated StateOpDirectoryRegister without mutating state.
func (r *Registry) ValidateStateOp(op zkpool.StateOp) error {
	if op.Kind != zkpool.StateOpDirectoryRegister {
		return fmt.Errorf("unexpected state op kind %d for directory", op.Kind)
	}
	var req RegisterRequest
	if err := json.Unmarshal(op.Payload, &req); err != nil {
		return fmt.Errorf("decode directory state op: %w", err)
	}
	return r.ValidateRegister(&req)
}

// ApplyStateOp applies a consensus-replicated StateOpDirectoryRegister at block height.
func (r *Registry) ApplyStateOp(op zkpool.StateOp, height uint64) (*Record, error) {
	if op.Kind != zkpool.StateOpDirectoryRegister {
		return nil, fmt.Errorf("unexpected state op kind %d for directory", op.Kind)
	}
	var req RegisterRequest
	if err := json.Unmarshal(op.Payload, &req); err != nil {
		return nil, fmt.Errorf("decode directory state op: %w", err)
	}
	return r.ApplyRegister(&req, height)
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
		if rec, ok := r.byPtr[q]; ok {
			cp := *rec
			return &cp, true
		}
		return nil, false
	}
	q = strings.TrimPrefix(q, "@")
	if ptr, ok := r.byHandle[q]; ok {
		if rec, found := r.byPtr[ptr]; found {
			cp := *rec
			return &cp, true
		}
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

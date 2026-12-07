// Package swap implements QuantaPay's Phase 6 Trustless Cross-Chain Atomic Swap
// Registry (QTP <-> USDC/USDT on Base, Arbitrum, Polygon, and Ethereum) using
// standard NIST SHA-256 Hash Time-Lock Contracts (OpSHA256) verified directly by
// the deterministic pkg/contracts Note-Predicate VM with ML-DSA-87 signatures.
package swap

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"

	"pqpay/pkg/contracts"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

const (
	StatusLocked   = "LOCKED"
	StatusClaimed  = "CLAIMED"
	StatusRefunded = "REFUNDED"

	MinRefundBlocks uint64 = 4
	MaxSwaps               = 2048
)

// Swap tracks a trustless cross-chain HTLC atomic swap between QTP and EVM USDC/USDT.
type Swap struct {
	ID               pqcrypto.Hash `json:"id"`
	Direction        string        `json:"direction"` // "QTP_TO_EVM" or "EVM_TO_QTP"
	InitiatorPKHash  pqcrypto.Hash `json:"initiator_pk_hash"`
	RecipientPKHash  pqcrypto.Hash `json:"recipient_pk_hash"`
	RecipientAddress string        `json:"recipient_address,omitempty"`
	QTPAmountAtomic  uint64        `json:"qtp_amount_atomic"`
	QTPAmount        string        `json:"qtp_amount"`
	HashLock         pqcrypto.Hash `json:"hash_lock"` // 32-byte NIST SHA-256(preimage), identical to Solidity sha256()
	PredicateHash    pqcrypto.Hash `json:"predicate_hash"`
	EVMChain         string        `json:"evm_chain"`
	EVMToken         string        `json:"evm_token"` // "USDC" or "USDT"
	EVMAmount        string        `json:"evm_amount"`
	EVMTokenContract string        `json:"evm_token_contract,omitempty"`
	EVMHTLCContract  string        `json:"evm_htlc_contract,omitempty"`
	EVMMode          string        `json:"evm_mode,omitempty"` // "EPHEMERAL_CREATE2", "STANDARD_HTLC", or "BTC_HTLC"
	EVMSwapID        string        `json:"evm_swap_id,omitempty"`
	CreatedHeight    uint64        `json:"created_height"`
	RefundHeight     uint64        `json:"refund_height"`
	Nonce            uint64        `json:"nonce"`
	Status           string        `json:"status"`
	RevealedPreimage string        `json:"revealed_preimage,omitempty"` // 0x-prefixed 32-byte hex revealed upon verified Claim
	ClaimedHeight    uint64        `json:"claimed_height,omitempty"`
	RefundedHeight   uint64        `json:"refunded_height,omitempty"`
	VMGasUsed        uint64        `json:"vm_gas_used,omitempty"`
}

// CreateSwapRequest is signed by the QTP HTLC initiator's ML-DSA-87 SpendKey.
type CreateSwapRequest struct {
	Direction        string                      `json:"direction"`
	RecipientPKHash  pqcrypto.Hash               `json:"recipient_pk_hash"`
	RecipientAddress string                      `json:"recipient_address,omitempty"`
	QTPAmountAtomic  uint64                      `json:"qtp_amount_atomic"`
	HashLock         pqcrypto.Hash               `json:"hash_lock"`
	EVMChain         string                      `json:"evm_chain"`
	EVMToken         string                      `json:"evm_token"`
	EVMAmount        string                      `json:"evm_amount"`
	EVMTokenContract string                      `json:"evm_token_contract,omitempty"`
	EVMHTLCContract  string                      `json:"evm_htlc_contract,omitempty"`
	EVMMode          string                      `json:"evm_mode,omitempty"`
	EVMSwapID        string                      `json:"evm_swap_id,omitempty"`
	RefundBlocks     uint64                      `json:"refund_blocks"`
	Nonce            uint64                      `json:"nonce"`
	InitiatorSig     *pqcrypto.SignatureEnvelope `json:"initiator_sig"`
}

// ClaimSwapRequest reveals the 32-byte preimage and is signed by the recipient's ML-DSA-87 SpendKey.
type ClaimSwapRequest struct {
	SwapID       pqcrypto.Hash               `json:"swap_id"`
	PreimageHex  string                      `json:"preimage_hex"` // 64 hex chars (optional 0x prefix)
	RecipientSig *pqcrypto.SignatureEnvelope `json:"recipient_sig"`
}

// RefundSwapRequest reclaims an expired HTLC once BlockHeight >= RefundHeight, signed by initiator.
type RefundSwapRequest struct {
	SwapID       pqcrypto.Hash               `json:"swap_id"`
	InitiatorSig *pqcrypto.SignatureEnvelope `json:"initiator_sig"`
}

// Snapshot serializes all swaps for crash-safe persistence in storage.DiskState.
type Snapshot struct {
	Swaps []*Swap `json:"swaps,omitempty"`
}

// Registry manages trustless cross-chain HTLC swaps.
type Registry struct {
	mu    sync.RWMutex
	swaps map[pqcrypto.Hash]*Swap
}

// NewRegistry returns an empty swap registry.
func NewRegistry() *Registry {
	return &Registry{swaps: make(map[pqcrypto.Hash]*Swap)}
}

// Restore rebuilds a Registry from a persisted Snapshot.
func Restore(snap *Snapshot) *Registry {
	r := NewRegistry()
	if snap == nil {
		return r
	}
	for _, s := range snap.Swaps {
		if s != nil && !s.ID.IsZero() {
			cp := *s
			cp.QTPAmount = monetary.FormatQTP(cp.QTPAmountAtomic)
			r.swaps[cp.ID] = &cp
		}
	}
	return r
}

// Snapshot exports a deterministic copy of all swaps.
func (r *Registry) Snapshot() *Snapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*Swap, 0, len(r.swaps))
	for _, s := range r.swaps {
		cp := *s
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ID.Hex() < out[j].ID.Hex()
	})
	return &Snapshot{Swaps: out}
}

// List returns all swaps sorted by creation height descending.
func (r *Registry) List() []*Swap {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*Swap, 0, len(r.swaps))
	for _, s := range r.swaps {
		cp := *s
		cp.QTPAmount = monetary.FormatQTP(cp.QTPAmountAtomic)
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedHeight != out[j].CreatedHeight {
			return out[i].CreatedHeight > out[j].CreatedHeight
		}
		return out[i].ID.Hex() < out[j].ID.Hex()
	})
	return out
}

// Get fetches a copy of a swap by ID.
func (r *Registry) Get(id pqcrypto.Hash) (*Swap, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s, ok := r.swaps[id]
	if !ok {
		return nil, false
	}
	cp := *s
	return &cp, true
}

// GenerateSecret generates a fresh 32-byte CSPRNG preimage and its NIST SHA-256 HashLock
// (byte-for-byte compatible with Solidity sha256(abi.encodePacked(preimage))).
func GenerateSecret() (preimage [32]byte, hashLock pqcrypto.Hash, err error) {
	if _, err = rand.Read(preimage[:]); err != nil {
		return [32]byte{}, pqcrypto.Hash{}, fmt.Errorf("generate HTLC preimage: %w", err)
	}
	return preimage, contracts.CrossChainHashLock(preimage[:]), nil
}

// CreateDigest computes the canonical SHA3-256 digest signed by the swap initiator.
func CreateDigest(req *CreateSwapRequest) pqcrypto.Hash {
	var nums [24]byte
	binary.LittleEndian.PutUint64(nums[0:8], req.QTPAmountAtomic)
	binary.LittleEndian.PutUint64(nums[8:16], req.RefundBlocks)
	binary.LittleEndian.PutUint64(nums[16:24], req.Nonce)
	return pqcrypto.HashDomain("pqpay.swap.create.v1",
		[]byte(strings.TrimSpace(req.Direction)),
		req.RecipientPKHash[:],
		[]byte(strings.TrimSpace(req.RecipientAddress)),
		req.HashLock[:],
		[]byte(strings.TrimSpace(req.EVMChain)),
		[]byte(strings.TrimSpace(req.EVMToken)),
		[]byte(strings.TrimSpace(req.EVMAmount)),
		[]byte(strings.TrimSpace(req.EVMTokenContract)),
		[]byte(strings.TrimSpace(req.EVMHTLCContract)),
		[]byte(strings.TrimSpace(req.EVMMode)),
		[]byte(strings.TrimSpace(req.EVMSwapID)),
		nums[:],
	)
}

// ClaimDigest computes the canonical SigHash signed by the recipient under pqcrypto.CtxSpendAuth
// so the exact ML-DSA-87 signature executes inside pkg/contracts VM!
func ClaimDigest(swapID pqcrypto.Hash, preimage []byte) pqcrypto.Hash {
	return pqcrypto.HashDomain("pqpay.swap.claim.v1", swapID[:], preimage)
}

// RefundDigest computes the canonical SigHash signed by the initiator under pqcrypto.CtxSpendAuth
// for the pkg/contracts VM refund branch.
func RefundDigest(swapID pqcrypto.Hash, refundHeight uint64) pqcrypto.Hash {
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], refundHeight)
	return pqcrypto.HashDomain("pqpay.swap.refund.v1", swapID[:], buf[:])
}

// SignCreateSwap populates InitiatorSig on req using initiator's ML-DSA-87 SpendKey.
func SignCreateSwap(initiator *pqcrypto.Identity, req *CreateSwapRequest) (*CreateSwapRequest, error) {
	if initiator == nil || req == nil {
		return nil, errors.New("initiator identity and request required")
	}
	cp := *req
	digest := CreateDigest(&cp)
	sig, err := pqcrypto.SignMessage(initiator.SpendKey, pqcrypto.CtxSpendAuth, digest[:])
	if err != nil {
		return nil, err
	}
	cp.InitiatorSig = sig
	return &cp, nil
}

// SignClaimSwap creates an ML-DSA-87 signed ClaimSwapRequest revealing preimage.
func SignClaimSwap(recipient *pqcrypto.Identity, swapID pqcrypto.Hash, preimage []byte) (*ClaimSwapRequest, error) {
	if recipient == nil {
		return nil, errors.New("nil recipient identity")
	}
	if len(preimage) != 32 {
		return nil, errors.New("preimage must be exactly 32 bytes")
	}
	digest := ClaimDigest(swapID, preimage)
	sig, err := pqcrypto.SignMessage(recipient.SpendKey, pqcrypto.CtxSpendAuth, digest[:])
	if err != nil {
		return nil, err
	}
	return &ClaimSwapRequest{
		SwapID:       swapID,
		PreimageHex:  "0x" + hex.EncodeToString(preimage),
		RecipientSig: sig,
	}, nil
}

// SignRefundSwap creates an ML-DSA-87 signed RefundSwapRequest for an expired HTLC.
func SignRefundSwap(initiator *pqcrypto.Identity, swapID pqcrypto.Hash, refundHeight uint64) (*RefundSwapRequest, error) {
	if initiator == nil {
		return nil, errors.New("nil initiator identity")
	}
	digest := RefundDigest(swapID, refundHeight)
	sig, err := pqcrypto.SignMessage(initiator.SpendKey, pqcrypto.CtxSpendAuth, digest[:])
	if err != nil {
		return nil, err
	}
	return &RefundSwapRequest{
		SwapID:       swapID,
		InitiatorSig: sig,
	}, nil
}

// Create verifies the initiator's ML-DSA-87 signature, compiles the OpSHA256 cross-chain
// HTLC predicate bytecode, and locks the swap on-chain.
func (r *Registry) Create(req *CreateSwapRequest, currentHeight uint64) (*Swap, error) {
	if req == nil || req.InitiatorSig == nil || req.InitiatorSig.Alg != pqcrypto.SigAlgMLDSA87 {
		return nil, errors.New("valid ML-DSA-87 initiator_sig required")
	}
	if req.QTPAmountAtomic == 0 {
		return nil, errors.New("qtp_amount_atomic must be > 0")
	}
	if req.HashLock.IsZero() {
		return nil, errors.New("32-byte SHA-256 hash_lock is required")
	}
	if req.RecipientPKHash.IsZero() {
		return nil, errors.New("recipient_pk_hash is required")
	}
	if req.RefundBlocks < MinRefundBlocks {
		return nil, fmt.Errorf("refund_blocks must be >= %d", MinRefundBlocks)
	}
	if addr := strings.TrimSpace(req.RecipientAddress); addr != "" {
		if _, err := zkpool.ParseZKAddress(addr); err != nil {
			return nil, fmt.Errorf("invalid recipient_address: %w", err)
		}
	}
	token := strings.ToUpper(strings.TrimSpace(req.EVMToken))
	if token == "" {
		token = "LUSD"
	}
	switch token {
	case "USDC", "USDT", "LUSD", "DAI", "ETH", "POL", "BTC":
	default:
		return nil, fmt.Errorf("unsupported asset %q (use LUSD, DAI, ETH, POL, USDC, USDT, or BTC)", token)
	}
	mode := strings.ToUpper(strings.TrimSpace(req.EVMMode))
	if mode == "" {
		if token == "BTC" {
			mode = "BTC_HTLC"
		} else {
			mode = "EPHEMERAL_CREATE2"
		}
	}
	chain := strings.TrimSpace(req.EVMChain)
	if chain == "" {
		chain = "Base"
	}
	dir := strings.TrimSpace(req.Direction)
	if dir == "" {
		dir = "QTP_TO_EVM"
	}

	digest := CreateDigest(req)
	if err := pqcrypto.VerifyMessage(req.InitiatorSig, pqcrypto.CtxSpendAuth, digest[:]); err != nil {
		return nil, fmt.Errorf("invalid ML-DSA-87 initiator signature: %w", err)
	}
	initiatorPK := pqcrypto.PubKeyHash(req.InitiatorSig)
	refundHeight := currentHeight + req.RefundBlocks

	prog := contracts.NewCrossChainHTLCPredicate(req.HashLock, req.RecipientPKHash, initiatorPK, refundHeight)
	swapID := pqcrypto.HashDomain("pqpay.swap.id.v1", initiatorPK[:], digest[:])

	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.swaps) >= MaxSwaps {
		return nil, errors.New("maximum swaps limit reached")
	}
	if _, dup := r.swaps[swapID]; dup {
		return nil, errors.New("swap already exists (use a different nonce)")
	}

	s := &Swap{
		ID:               swapID,
		Direction:        dir,
		InitiatorPKHash:  initiatorPK,
		RecipientPKHash:  req.RecipientPKHash,
		RecipientAddress: strings.TrimSpace(req.RecipientAddress),
		QTPAmountAtomic:  req.QTPAmountAtomic,
		QTPAmount:        monetary.FormatQTP(req.QTPAmountAtomic),
		HashLock:         req.HashLock,
		PredicateHash:    prog.Hash(),
		EVMChain:         chain,
		EVMToken:         token,
		EVMAmount:        strings.TrimSpace(req.EVMAmount),
		EVMTokenContract: strings.TrimSpace(req.EVMTokenContract),
		EVMHTLCContract:  strings.TrimSpace(req.EVMHTLCContract),
		EVMMode:          mode,
		EVMSwapID:        strings.TrimSpace(req.EVMSwapID),
		CreatedHeight:    currentHeight,
		RefundHeight:     refundHeight,
		Nonce:            req.Nonce,
		Status:           StatusLocked,
	}
	r.swaps[swapID] = s
	cp := *s
	return &cp, nil
}

// Claim executes the OpSHA256 + ML-DSA-87 Claim branch inside pkg/contracts VM,
// settling the QTP leg and publicly revealing the exact 0x-prefixed 32-byte preimage
// so the counterparty can immediately call claim() on QuantaPayHTLC.sol for USDC/USDT!
func (r *Registry) Claim(req *ClaimSwapRequest, currentHeight uint64) (*Swap, error) {
	if req == nil || req.RecipientSig == nil || req.RecipientSig.Alg != pqcrypto.SigAlgMLDSA87 {
		return nil, errors.New("valid ML-DSA-87 recipient_sig required")
	}
	preHex := strings.TrimPrefix(strings.TrimSpace(strings.ToLower(req.PreimageHex)), "0x")
	preimage, err := hex.DecodeString(preHex)
	if err != nil || len(preimage) != 32 {
		return nil, errors.New("preimage_hex must be 64 hex chars (32 bytes)")
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.swaps[req.SwapID]
	if !ok {
		return nil, errors.New("swap not found")
	}
	if s.Status != StatusLocked {
		return nil, fmt.Errorf("swap is not LOCKED (status=%s)", s.Status)
	}

	prog := contracts.NewCrossChainHTLCPredicate(s.HashLock, s.RecipientPKHash, s.InitiatorPKHash, s.RefundHeight)
	digest := ClaimDigest(s.ID, preimage)
	res, err := contracts.Execute(prog, &contracts.Witness{
		StackItems: [][]byte{{1}, preimage}, // Claim branch + 32-byte preimage
		Signatures: []*pqcrypto.SignatureEnvelope{req.RecipientSig},
	}, contracts.EvalContext{
		BlockHeight: currentHeight,
		SigHash:     digest,
	})
	if err != nil || !res.Passed {
		return nil, fmt.Errorf("contracts VM rejected HTLC claim (wrong preimage or signature): %v", err)
	}

	s.Status = StatusClaimed
	s.RevealedPreimage = "0x" + hex.EncodeToString(preimage)
	s.ClaimedHeight = currentHeight
	s.VMGasUsed = res.GasUsed
	cp := *s
	return &cp, nil
}

// Refund executes the timelocked Refund branch inside pkg/contracts VM once BlockHeight >= RefundHeight.
func (r *Registry) Refund(req *RefundSwapRequest, currentHeight uint64) (*Swap, error) {
	if req == nil || req.InitiatorSig == nil || req.InitiatorSig.Alg != pqcrypto.SigAlgMLDSA87 {
		return nil, errors.New("valid ML-DSA-87 initiator_sig required")
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.swaps[req.SwapID]
	if !ok {
		return nil, errors.New("swap not found")
	}
	if s.Status != StatusLocked {
		return nil, fmt.Errorf("swap is not LOCKED (status=%s)", s.Status)
	}

	prog := contracts.NewCrossChainHTLCPredicate(s.HashLock, s.RecipientPKHash, s.InitiatorPKHash, s.RefundHeight)
	digest := RefundDigest(s.ID, s.RefundHeight)
	res, err := contracts.Execute(prog, &contracts.Witness{
		StackItems: [][]byte{{0}}, // Refund branch
		Signatures: []*pqcrypto.SignatureEnvelope{req.InitiatorSig},
	}, contracts.EvalContext{
		BlockHeight: currentHeight,
		SigHash:     digest,
	})
	if err != nil || !res.Passed {
		return nil, fmt.Errorf("contracts VM rejected HTLC refund (timelock #%d vs current #%d or bad sig): %v",
			s.RefundHeight, currentHeight, err)
	}

	s.Status = StatusRefunded
	s.RefundedHeight = currentHeight
	s.VMGasUsed = res.GasUsed
	cp := *s
	return &cp, nil
}

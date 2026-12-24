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
	"math/bits"
	"sort"
	"strings"
	"sync"

	"pqpay/pkg/contracts"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
	"pqpay/pkg/zkpool"
)

const (
	StatusLocked   = "UNESCROWED_INTENT"
	StatusClaimed  = "UNESCROWED_PREIMAGE_REVEALED"
	StatusRefunded = "UNESCROWED_REFUND_RECORDED"
	StatusPunished = "UNESCROWED_PUNISH_RECORDED"

	// Canonical on-chain escrow-backed swap statuses (GHSA-w724-mmcx-95fc resolved).
	StatusEscrowLocked   = "LOCKED"
	StatusEscrowClaimed  = "CLAIMED"
	StatusEscrowRefunded = "REFUNDED"
	StatusEscrowPunished = "PUNISHED"

	MinRefundBlocks           uint64 = 4
	MaxRefundBlocks           uint64 = 10_512_000 // ~1 year at 3s blocks
	MinStrictRefundBlocks     uint64 = 28_800     // 24 hours at 3s blocks (safe against BTC tail & L2 force-inclusion delays)
	MinDirectedTimelockGapSec uint64 = 43_200     // 12 hours directed first-locked > second-locked safety gap
	MinPunishGap              uint64 = 4
	MaxPunishBlocks           uint64 = 10_512_000 // ~1 year at 3s blocks
	MaxSwaps                       = 2048 // Maximum simultaneous active/open swaps
	MaxRetainedSettledSwaps        = 4096 // Maximum total map size before pruning oldest settled records
	MinEscrowSwapAtomic     uint64 = 100_000 // 0.001 QTP anti-dust floor for L1 escrow swaps

	RoleInitiatorFirst  = "INITIATOR_FIRST"
	RoleResponderSecond = "RESPONDER_SECOND"
)

func normalizeSwapStatusFor(s string, escrowBacked bool) string {
	upper := strings.ToUpper(strings.TrimSpace(s))
	if escrowBacked {
		switch upper {
		case "", StatusLocked, StatusEscrowLocked:
			return StatusEscrowLocked
		case StatusClaimed, StatusEscrowClaimed:
			return StatusEscrowClaimed
		case StatusRefunded, StatusEscrowRefunded:
			return StatusEscrowRefunded
		case StatusPunished, StatusEscrowPunished:
			return StatusEscrowPunished
		default:
			return s
		}
	}
	return normalizeSwapStatus(s)
}

func normalizeSwapStatus(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "", "LOCKED", StatusLocked:
		return StatusLocked
	case "CLAIMED", StatusClaimed:
		return StatusClaimed
	case "REFUNDED", StatusRefunded:
		return StatusRefunded
	case "PUNISHED", StatusPunished:
		return StatusPunished
	default:
		return s
	}
}

// Swap tracks a trustless cross-chain atomic swap between QTP and EVM (LUSD/DAI/ETH/POL/USDC/USDT),
// Bitcoin (BTC P2WSH), Zcash (ZEC P2SH t3/t2), or Monero (XMR Ed25519 split-key Cancel/Punish).
type Swap struct {
	ID                   pqcrypto.Hash `json:"id"`
	Direction            string        `json:"direction"` // "QTP_TO_EVM", "EVM_TO_QTP", "QTP_TO_XMR", "QTP_TO_ZEC", etc.
	InitiatorPKHash      pqcrypto.Hash `json:"initiator_pk_hash"`
	RecipientPKHash        pqcrypto.Hash `json:"recipient_pk_hash"`
	RecipientAddress       string        `json:"recipient_address,omitempty"`
	RefundAddress          string        `json:"refund_address,omitempty"`
	QTPAmountAtomic        uint64        `json:"qtp_amount_atomic"`
	QTPAmount              string        `json:"qtp_amount"`
	HashLock               pqcrypto.Hash `json:"hash_lock"`                // SHA-256(preimage) for EVM/BTC/ZEC; xmrClaimPub (P_A) for XMR_ED25519
	HashLockPoseidon       stark.Digest  `json:"hash_lock_poseidon,omitempty"` // Split-boundary 8x32-bit Goldilocks commitment
	XMRRefundPub           pqcrypto.Hash `json:"xmr_refund_pub,omitempty"` // P_B = s_B*B required on XMR_ED25519 Refund-Reveal
	PredicateHash          pqcrypto.Hash `json:"predicate_hash"`
	EVMChain               string        `json:"evm_chain"`
	EVMToken               string        `json:"evm_token"` // "LUSD", "DAI", "ETH", "POL", "USDC", "USDT", "BTC", "ZEC", or "XMR"
	EVMAmount              string        `json:"evm_amount"`
	EVMTokenContract       string        `json:"evm_token_contract,omitempty"`
	EVMHTLCContract        string        `json:"evm_htlc_contract,omitempty"`
	EVMMode                string        `json:"evm_mode,omitempty"` // "EPHEMERAL_CREATE2", "STANDARD_HTLC", "BTC_HTLC", "ZEC_P2SH", or "XMR_ED25519"
	EVMSwapID              string        `json:"evm_swap_id,omitempty"`
	CreatedHeight          uint64        `json:"created_height"`
	RefundHeight           uint64        `json:"refund_height"`
	PunishHeight           uint64        `json:"punish_height,omitempty"` // For XMR_ED25519: height after which recipient can seize QTP if initiator fails to reveal s_B
	CounterpartyTimeoutSec uint64        `json:"counterparty_timeout_sec,omitempty"`
	SwapRole               string        `json:"swap_role,omitempty"`
	Nonce                  uint64        `json:"nonce"`
	Status                 string        `json:"status"`
	EscrowBacked           bool          `json:"escrow_backed"` // True only when backed by verified on-chain L1 FundingTx
	FundingTxHash          pqcrypto.Hash `json:"funding_tx_hash,omitempty"`
	ReleaseCommitment      stark.Digest  `json:"release_commitment,omitempty"`
	ReleaseParentRoot      stark.Digest  `json:"release_parent_root,omitempty"`
	RevealedPreimage     string        `json:"revealed_preimage,omitempty"`      // Revealed 32-byte secret (or XMR s_A) upon Claim
	RevealedRefundSecret string        `json:"revealed_refund_secret,omitempty"` // Revealed XMR s_B upon Refund-Reveal
	ClaimedHeight        uint64        `json:"claimed_height,omitempty"`
	RefundedHeight       uint64        `json:"refunded_height,omitempty"`
	PunishedHeight       uint64        `json:"punished_height,omitempty"`
	VMGasUsed            uint64        `json:"vm_gas_used,omitempty"`
}

// CreateSwapRequest is signed by the QTP swap initiator's ML-DSA-87 SpendKey.
type CreateSwapRequest struct {
	Direction              string                      `json:"direction"`
	RecipientPKHash        pqcrypto.Hash               `json:"recipient_pk_hash"`
	RecipientAddress       string                      `json:"recipient_address,omitempty"`
	RefundAddress          string                      `json:"refund_address,omitempty"`
	QTPAmountAtomic        uint64                      `json:"qtp_amount_atomic"`
	HashLock               pqcrypto.Hash               `json:"hash_lock"`
	XMRRefundPub           pqcrypto.Hash               `json:"xmr_refund_pub,omitempty"`
	EVMChain               string                      `json:"evm_chain"`
	EVMToken               string                      `json:"evm_token"`
	EVMAmount              string                      `json:"evm_amount"`
	EVMTokenContract       string                      `json:"evm_token_contract,omitempty"`
	EVMHTLCContract        string                      `json:"evm_htlc_contract,omitempty"`
	EVMMode                string                      `json:"evm_mode,omitempty"`
	EVMSwapID              string                      `json:"evm_swap_id,omitempty"`
	RefundBlocks           uint64                      `json:"refund_blocks"`
	PunishBlocks           uint64                      `json:"punish_blocks,omitempty"` // Extra blocks past RefundHeight for XMR Punish window
	CounterpartyTimeoutSec uint64                      `json:"counterparty_timeout_sec,omitempty"`
	SwapRole               string                      `json:"swap_role,omitempty"`
	Nonce                  uint64                      `json:"nonce"`
	FundingTx              *zkpool.ZKTransaction       `json:"funding_tx,omitempty"` // Optional on-chain L1 shielded funding tx into SwapEscrowAddress()
	InitiatorSig           *pqcrypto.SignatureEnvelope `json:"initiator_sig"`
}

// ClaimSwapRequest reveals the 32-byte preimage (or Monero spend-key share s_A) signed by recipient.
type ClaimSwapRequest struct {
	SwapID       pqcrypto.Hash               `json:"swap_id"`
	PreimageHex  string                      `json:"preimage_hex"` // 64 hex chars (optional 0x prefix)
	RecipientSig *pqcrypto.SignatureEnvelope `json:"recipient_sig"`
}

// RefundSwapRequest reclaims an expired swap once BlockHeight >= RefundHeight, signed by initiator.
// For XMR_ED25519 swaps, RefundSecretHex MUST carry initiator's Monero spend-key share s_B (s_B*B == P_B).
type RefundSwapRequest struct {
	SwapID          pqcrypto.Hash               `json:"swap_id"`
	RefundSecretHex string                      `json:"refund_secret_hex,omitempty"`
	InitiatorSig    *pqcrypto.SignatureEnvelope `json:"initiator_sig"`
}

// PunishSwapRequest lets the XMR recipient seize locked QTP if initiator fails to reveal s_B by PunishHeight.
type PunishSwapRequest struct {
	SwapID       pqcrypto.Hash               `json:"swap_id"`
	RecipientSig *pqcrypto.SignatureEnvelope `json:"recipient_sig"`
}

// Snapshot serializes all swaps, used funding tx hashes, orderbook offers, and order fills for crash-safe persistence.
type Snapshot struct {
	Swaps                 []*Swap          `json:"swaps,omitempty"`
	UsedFundingTxs        []pqcrypto.Hash  `json:"used_funding_txs,omitempty"`
	UsedSwapIDs           []pqcrypto.Hash  `json:"used_swap_ids,omitempty"`
	UsedEscrowCommitments []stark.Digest   `json:"used_escrow_commitments,omitempty"`
	Offers                []*SwapOffer     `json:"offers,omitempty"`
	Fills                 []*SwapOrderFill `json:"fills,omitempty"`
}

// Registry manages trustless cross-chain HTLC/XMR swaps and the P2P Maker/Taker orderbook.
type Registry struct {
	mu                    sync.RWMutex
	swaps                 map[pqcrypto.Hash]*Swap
	usedFundingTxs        map[pqcrypto.Hash]struct{}
	usedSwapIDs           map[pqcrypto.Hash]struct{}
	usedEscrowCommitments map[stark.Digest]struct{}
	offers                map[pqcrypto.Hash]*SwapOffer
	fills                 map[pqcrypto.Hash]*SwapOrderFill
}

// NewRegistry returns an empty swap & orderbook registry.
func NewRegistry() *Registry {
	return &Registry{
		swaps:                 make(map[pqcrypto.Hash]*Swap),
		usedFundingTxs:        make(map[pqcrypto.Hash]struct{}),
		usedSwapIDs:           make(map[pqcrypto.Hash]struct{}),
		usedEscrowCommitments: make(map[stark.Digest]struct{}),
		offers:                make(map[pqcrypto.Hash]*SwapOffer),
		fills:                 make(map[pqcrypto.Hash]*SwapOrderFill),
	}
}

// Restore rebuilds a Registry from a persisted Snapshot (100% backwards-compatible with legacy snapshots).
func Restore(snap *Snapshot) *Registry {
	r := NewRegistry()
	if snap == nil {
		return r
	}
	for _, s := range snap.Swaps {
		if s != nil && !s.ID.IsZero() {
			cp := *s
			cp.EscrowBacked = s.EscrowBacked && !s.FundingTxHash.IsZero()
			cp.Status = normalizeSwapStatusFor(cp.Status, cp.EscrowBacked)
			cp.QTPAmount = monetary.FormatQTP(cp.QTPAmountAtomic)
			r.swaps[cp.ID] = &cp
			r.usedSwapIDs[cp.ID] = struct{}{}
			if cp.EscrowBacked {
				r.usedFundingTxs[cp.FundingTxHash] = struct{}{}
			}
		}
	}
	for _, h := range snap.UsedFundingTxs {
		if !h.IsZero() {
			r.usedFundingTxs[h] = struct{}{}
		}
	}
	for _, h := range snap.UsedSwapIDs {
		if !h.IsZero() {
			r.usedSwapIDs[h] = struct{}{}
		}
	}
	for _, cm := range snap.UsedEscrowCommitments {
		if !cm.IsZero() {
			r.usedEscrowCommitments[cm] = struct{}{}
		}
	}
	for _, o := range snap.Offers {
		if o != nil && !o.ID.IsZero() {
			cp := *o
			cp.refreshFormatted()
			r.offers[cp.ID] = &cp
		}
	}
	for _, f := range snap.Fills {
		if f != nil && !f.ID.IsZero() {
			cp := *f
			cp.QTPAmount = monetary.FormatQTP(cp.QTPAmountAtomic)
			r.fills[cp.ID] = &cp
		}
	}
	return r
}

// ReplaceFromSnapshot atomically replaces swaps, used funding hashes, offers, and fills from a verified remote snapshot.
func (r *Registry) ReplaceFromSnapshot(snap *Snapshot) {
	if snap == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	nextSwaps := make(map[pqcrypto.Hash]*Swap, len(snap.Swaps))
	nextUsed := make(map[pqcrypto.Hash]struct{}, len(snap.UsedFundingTxs))
	nextUsedSwapIDs := make(map[pqcrypto.Hash]struct{}, len(snap.UsedSwapIDs)+len(snap.Swaps))
	nextUsedEscrowCms := make(map[stark.Digest]struct{}, len(snap.UsedEscrowCommitments))
	for _, s := range snap.Swaps {
		if s != nil && !s.ID.IsZero() {
			cp := *s
			cp.EscrowBacked = s.EscrowBacked && !s.FundingTxHash.IsZero()
			cp.Status = normalizeSwapStatusFor(cp.Status, cp.EscrowBacked)
			cp.QTPAmount = monetary.FormatQTP(cp.QTPAmountAtomic)
			nextSwaps[cp.ID] = &cp
			nextUsedSwapIDs[cp.ID] = struct{}{}
			if cp.EscrowBacked {
				nextUsed[cp.FundingTxHash] = struct{}{}
			}
		}
	}
	for _, h := range snap.UsedFundingTxs {
		if !h.IsZero() {
			nextUsed[h] = struct{}{}
		}
	}
	for _, h := range snap.UsedSwapIDs {
		if !h.IsZero() {
			nextUsedSwapIDs[h] = struct{}{}
		}
	}
	for _, cm := range snap.UsedEscrowCommitments {
		if !cm.IsZero() {
			nextUsedEscrowCms[cm] = struct{}{}
		}
	}
	nextOffers := make(map[pqcrypto.Hash]*SwapOffer, len(snap.Offers))
	for _, o := range snap.Offers {
		if o != nil && !o.ID.IsZero() {
			cp := *o
			cp.refreshFormatted()
			nextOffers[cp.ID] = &cp
		}
	}
	nextFills := make(map[pqcrypto.Hash]*SwapOrderFill, len(snap.Fills))
	for _, f := range snap.Fills {
		if f != nil && !f.ID.IsZero() {
			cp := *f
			cp.QTPAmount = monetary.FormatQTP(cp.QTPAmountAtomic)
			nextFills[cp.ID] = &cp
		}
	}
	r.swaps = nextSwaps
	r.usedFundingTxs = nextUsed
	r.usedSwapIDs = nextUsedSwapIDs
	r.usedEscrowCommitments = nextUsedEscrowCms
	r.offers = nextOffers
	r.fills = nextFills
}

// Snapshot exports a deterministic copy of all swaps, used funding tx hashes, offers, and fills.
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
	used := make([]pqcrypto.Hash, 0, len(r.usedFundingTxs))
	for h := range r.usedFundingTxs {
		used = append(used, h)
	}
	sort.Slice(used, func(i, j int) bool {
		return used[i].Hex() < used[j].Hex()
	})
	usedIDs := make([]pqcrypto.Hash, 0, len(r.usedSwapIDs))
	for h := range r.usedSwapIDs {
		usedIDs = append(usedIDs, h)
	}
	sort.Slice(usedIDs, func(i, j int) bool {
		return usedIDs[i].Hex() < usedIDs[j].Hex()
	})
	usedCms := make([]stark.Digest, 0, len(r.usedEscrowCommitments))
	for cm := range r.usedEscrowCommitments {
		usedCms = append(usedCms, cm)
	}
	sort.Slice(usedCms, func(i, j int) bool {
		return usedCms[i].Hex() < usedCms[j].Hex()
	})
	offers := make([]*SwapOffer, 0, len(r.offers))
	for _, o := range r.offers {
		cp := *o
		cp.refreshFormatted()
		offers = append(offers, &cp)
	}
	sort.Slice(offers, func(i, j int) bool {
		return offers[i].ID.Hex() < offers[j].ID.Hex()
	})
	fills := make([]*SwapOrderFill, 0, len(r.fills))
	for _, f := range r.fills {
		cp := *f
		fills = append(fills, &cp)
	}
	sort.Slice(fills, func(i, j int) bool {
		return fills[i].ID.Hex() < fills[j].ID.Hex()
	})
	return &Snapshot{
		Swaps:                 out,
		UsedFundingTxs:        used,
		UsedSwapIDs:           usedIDs,
		UsedEscrowCommitments: usedCms,
		Offers:                offers,
		Fills:                 fills,
	}
}

// List returns all swaps sorted by creation height descending.
func (r *Registry) List() []*Swap {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*Swap, 0, len(r.swaps))
	for _, s := range r.swaps {
		cp := *s
		cp.EscrowBacked = s.EscrowBacked && !s.FundingTxHash.IsZero()
		cp.Status = normalizeSwapStatusFor(cp.Status, cp.EscrowBacked)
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
	parts := [][]byte{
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
	}
	if !req.XMRRefundPub.IsZero() || req.PunishBlocks > 0 {
		var pb [8]byte
		binary.LittleEndian.PutUint64(pb[:], req.PunishBlocks)
		parts = append(parts, req.XMRRefundPub[:], pb[:])
	}
	if ra := strings.TrimSpace(req.RefundAddress); ra != "" || req.CounterpartyTimeoutSec > 0 || strings.TrimSpace(req.SwapRole) != "" {
		var ct [8]byte
		binary.LittleEndian.PutUint64(ct[:], req.CounterpartyTimeoutSec)
		parts = append(parts, []byte("pqpay.swap.escrow.create.v2:"), []byte(ra), ct[:], []byte(strings.ToUpper(strings.TrimSpace(req.SwapRole))))
	}
	return pqcrypto.HashDomain("pqpay.swap.create.v1", parts...)
}

// ValidateDirectedTimelocks enforces directed HTLC lock safety: the first-locked leg MUST
// have at least MinDirectedTimelockGapSec more timeout than the second-locked leg so it
// never expires before counterparty finality. On strict networks (Mainnet), also requires
// CounterpartyTimeoutSec > 0 and RefundBlocks >= MinStrictRefundBlocks (24 hours at 3s).
func ValidateDirectedTimelocks(req *CreateSwapRequest, blockIntervalSec uint64, strict bool) error {
	if req == nil {
		return errors.New("nil CreateSwapRequest")
	}
	if blockIntervalSec == 0 {
		blockIntervalSec = 3
	}
	if req.RefundBlocks > MaxRefundBlocks {
		return fmt.Errorf("refund_blocks %d exceeds maximum %d", req.RefundBlocks, MaxRefundBlocks)
	}
	if req.PunishBlocks > MaxPunishBlocks {
		return fmt.Errorf("punish_blocks %d exceeds maximum %d", req.PunishBlocks, MaxPunishBlocks)
	}
	if strict && req.RefundBlocks < MinStrictRefundBlocks {
		return fmt.Errorf("mainnet escrow swap refund_blocks %d below strict minimum %d (20m finality safety)",
			req.RefundBlocks, MinStrictRefundBlocks)
	}
	if strict && req.CounterpartyTimeoutSec == 0 {
		return errors.New("mainnet escrow swap requires non-zero counterparty_timeout_sec for directed timelock safety")
	}
	if req.CounterpartyTimeoutSec == 0 {
		return nil
	}
	qtpSec := req.RefundBlocks * blockIntervalSec
	if req.RefundBlocks > 0 && qtpSec/req.RefundBlocks != blockIntervalSec {
		return errors.New("refund_blocks timeout seconds overflow")
	}
	role := strings.ToUpper(strings.TrimSpace(req.SwapRole))
	if role == "" {
		role = RoleInitiatorFirst
	}
	switch role {
	case RoleInitiatorFirst:
		minQtpSec, carry := bits.Add64(req.CounterpartyTimeoutSec, MinDirectedTimelockGapSec, 0)
		if carry != 0 || qtpSec < minQtpSec {
			return fmt.Errorf("directed timelock violation (%s): QTP timeout %ds must exceed counterparty %ds by >=%ds",
				role, qtpSec, req.CounterpartyTimeoutSec, MinDirectedTimelockGapSec)
		}
	case RoleResponderSecond:
		minCpSec, carry := bits.Add64(qtpSec, MinDirectedTimelockGapSec, 0)
		if carry != 0 || req.CounterpartyTimeoutSec < minCpSec {
			return fmt.Errorf("directed timelock violation (%s): counterparty timeout %ds must exceed QTP %ds by >=%ds",
				role, req.CounterpartyTimeoutSec, qtpSec, MinDirectedTimelockGapSec)
		}
	default:
		return fmt.Errorf("invalid swap_role %q (use %s or %s)", req.SwapRole, RoleInitiatorFirst, RoleResponderSecond)
	}
	return nil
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

// PunishDigest computes the canonical SigHash signed by the XMR recipient under pqcrypto.CtxSpendAuth
// for the pkg/contracts VM anti-grief Punish branch (BlockHeight >= PunishHeight).
func PunishDigest(swapID pqcrypto.Hash, punishHeight uint64) pqcrypto.Hash {
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], punishHeight)
	return pqcrypto.HashDomain("pqpay.swap.punish.v1", swapID[:], buf[:])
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

// SignClaimSwap creates an ML-DSA-87 signed ClaimSwapRequest revealing preimage (or XMR s_A).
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
	return SignRefundSwapWithSecret(initiator, swapID, refundHeight, nil)
}

// SignRefundSwapWithSecret creates an ML-DSA-87 signed RefundSwapRequest carrying initiator's
// 32-byte Monero spend-key share s_B (required for XMR_ED25519 swaps so XMR maker recovers funds).
func SignRefundSwapWithSecret(initiator *pqcrypto.Identity, swapID pqcrypto.Hash, refundHeight uint64, refundSecret []byte) (*RefundSwapRequest, error) {
	if initiator == nil {
		return nil, errors.New("nil initiator identity")
	}
	if len(refundSecret) > 0 && len(refundSecret) != 32 {
		return nil, errors.New("refundSecret must be 32 bytes")
	}
	digest := RefundDigest(swapID, refundHeight)
	sig, err := pqcrypto.SignMessage(initiator.SpendKey, pqcrypto.CtxSpendAuth, digest[:])
	if err != nil {
		return nil, err
	}
	req := &RefundSwapRequest{
		SwapID:       swapID,
		InitiatorSig: sig,
	}
	if len(refundSecret) == 32 {
		req.RefundSecretHex = "0x" + hex.EncodeToString(refundSecret)
	}
	return req, nil
}

// SignPunishSwap creates an ML-DSA-87 signed PunishSwapRequest for an XMR_ED25519 swap once
// BlockHeight >= PunishHeight and initiator failed to reveal s_B.
func SignPunishSwap(recipient *pqcrypto.Identity, swapID pqcrypto.Hash, punishHeight uint64) (*PunishSwapRequest, error) {
	if recipient == nil {
		return nil, errors.New("nil recipient identity")
	}
	digest := PunishDigest(swapID, punishHeight)
	sig, err := pqcrypto.SignMessage(recipient.SpendKey, pqcrypto.CtxSpendAuth, digest[:])
	if err != nil {
		return nil, err
	}
	return &PunishSwapRequest{
		SwapID:       swapID,
		RecipientSig: sig,
	}, nil
}

func swapPredicate(s *Swap) *contracts.Program {
	if strings.EqualFold(s.EVMMode, "XMR_ED25519") {
		return contracts.NewXMREd25519SwapPredicate(
			s.HashLock, s.XMRRefundPub, s.RecipientPKHash, s.InitiatorPKHash,
			s.RefundHeight, s.PunishHeight,
		)
	}
	return contracts.NewCrossChainHTLCPredicate(s.HashLock, s.RecipientPKHash, s.InitiatorPKHash, s.RefundHeight)
}

// Create verifies the initiator's ML-DSA-87 signature, compiles the OpSHA256 HTLC or
// OpEd25519PubCheck (Monero Cancel/Punish) predicate bytecode, and locks the swap on-chain.
func (r *Registry) Create(req *CreateSwapRequest, currentHeight uint64) (*Swap, error) {
	if req == nil || req.InitiatorSig == nil || req.InitiatorSig.Alg != pqcrypto.SigAlgMLDSA87 {
		return nil, errors.New("valid ML-DSA-87 initiator_sig required")
	}
	if req.QTPAmountAtomic == 0 {
		return nil, errors.New("qtp_amount_atomic must be > 0")
	}
	if req.HashLock.IsZero() {
		return nil, errors.New("32-byte hash_lock (or XMR Ed25519 claim pubkey) is required")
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
	case "USDC", "USDT", "EURC", "LUSD", "DAI", "ETH", "POL", "BTC", "ZEC", "XMR":
	default:
		return nil, fmt.Errorf("unsupported asset %q (use LUSD, DAI, ETH, POL, USDC, USDT, EURC, BTC, ZEC, or XMR)", token)
	}
	mode := strings.ToUpper(strings.TrimSpace(req.EVMMode))
	if mode == "" {
		switch token {
		case "BTC":
			mode = "BTC_HTLC"
		case "ZEC":
			mode = "ZEC_P2SH"
		case "XMR":
			mode = "XMR_ED25519"
		default:
			mode = "EPHEMERAL_CREATE2"
		}
	}
	chain := strings.TrimSpace(req.EVMChain)
	if chain == "" {
		switch token {
		case "BTC":
			chain = "Bitcoin"
		case "ZEC":
			chain = "Zcash"
		case "XMR":
			chain = "Monero"
		default:
			chain = "Base"
		}
	}
	dir := strings.TrimSpace(req.Direction)
	if dir == "" {
		dir = "QTP_TO_EVM"
	}

	if req.RefundBlocks > MaxRefundBlocks {
		return nil, fmt.Errorf("refund_blocks %d exceeds maximum %d", req.RefundBlocks, MaxRefundBlocks)
	}
	var punishHeight uint64
	refundHeight, carry := bits.Add64(currentHeight, req.RefundBlocks, 0)
	if carry != 0 {
		return nil, errors.New("refund_height overflow")
	}
	if mode == "XMR_ED25519" {
		if err := pqcrypto.Ed25519ValidatePoint(req.HashLock[:]); err != nil {
			return nil, fmt.Errorf("XMR_ED25519 requires valid 32-byte Ed25519 claim pubkey (P_A) in hash_lock: %w", err)
		}
		if req.XMRRefundPub.IsZero() {
			return nil, errors.New("XMR_ED25519 requires initiator's 32-byte Ed25519 refund pubkey (xmr_refund_pub / P_B)")
		}
		if err := pqcrypto.Ed25519ValidatePoint(req.XMRRefundPub[:]); err != nil {
			return nil, fmt.Errorf("invalid xmr_refund_pub Ed25519 point: %w", err)
		}
		pb := req.PunishBlocks
		if pb == 0 {
			pb = req.RefundBlocks
		}
		if pb < MinPunishGap {
			return nil, fmt.Errorf("punish_blocks must be >= %d", MinPunishGap)
		}
		if pb > MaxPunishBlocks {
			return nil, fmt.Errorf("punish_blocks %d exceeds maximum %d", pb, MaxPunishBlocks)
		}
		punishHeight, carry = bits.Add64(refundHeight, pb, 0)
		if carry != 0 {
			return nil, errors.New("punish_height overflow")
		}
	}

	digest := CreateDigest(req)
	if err := pqcrypto.VerifyMessage(req.InitiatorSig, pqcrypto.CtxSpendAuth, digest[:]); err != nil {
		return nil, fmt.Errorf("invalid ML-DSA-87 initiator signature: %w", err)
	}
	initiatorPK := pqcrypto.PubKeyHash(req.InitiatorSig)

	s := &Swap{
		Direction:        dir,
		InitiatorPKHash:  initiatorPK,
		RecipientPKHash:  req.RecipientPKHash,
		RecipientAddress: strings.TrimSpace(req.RecipientAddress),
		QTPAmountAtomic:  req.QTPAmountAtomic,
		QTPAmount:        monetary.FormatQTP(req.QTPAmountAtomic),
		HashLock:         req.HashLock,
		XMRRefundPub:     req.XMRRefundPub,
		EVMChain:         chain,
		EVMToken:         token,
		EVMAmount:        strings.TrimSpace(req.EVMAmount),
		EVMTokenContract: strings.TrimSpace(req.EVMTokenContract),
		EVMHTLCContract:  strings.TrimSpace(req.EVMHTLCContract),
		EVMMode:          mode,
		EVMSwapID:        strings.TrimSpace(req.EVMSwapID),
		CreatedHeight:    currentHeight,
		RefundHeight:     refundHeight,
		PunishHeight:     punishHeight,
		Nonce:            req.Nonce,
		Status:           StatusLocked,
	}
	prog := swapPredicate(s)
	swapID := pqcrypto.HashDomain("pqpay.swap.id.v1", initiatorPK[:], digest[:])
	s.ID = swapID
	s.PredicateHash = prog.Hash()

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.activeSwapCountLocked() >= MaxSwaps {
		return nil, errors.New("maximum active swaps limit reached")
	}
	if _, dup := r.swaps[swapID]; dup {
		return nil, errors.New("swap already exists (use a different nonce)")
	}
	if _, used := r.usedSwapIDs[swapID]; used {
		return nil, errors.New("swap already exists (previously settled; use a different nonce)")
	}
	r.pruneSettledLocked()
	r.swaps[swapID] = s
	r.usedSwapIDs[swapID] = struct{}{}
	cp := *s
	return &cp, nil
}

func isSwapOpen(status string) bool {
	return status == StatusEscrowLocked || status == StatusLocked
}

func (r *Registry) activeSwapCountLocked() int {
	n := 0
	for _, s := range r.swaps {
		if s != nil && isSwapOpen(s.Status) {
			n++
		}
	}
	return n
}

func (r *Registry) pruneSettledLocked() {
	if len(r.swaps) < MaxRetainedSettledSwaps {
		return
	}
	excess := len(r.swaps) - MaxRetainedSettledSwaps + 1
	var settled []*Swap
	for _, s := range r.swaps {
		if s != nil && !isSwapOpen(s.Status) {
			settled = append(settled, s)
		}
	}
	sort.Slice(settled, func(i, j int) bool {
		if settled[i].CreatedHeight != settled[j].CreatedHeight {
			return settled[i].CreatedHeight < settled[j].CreatedHeight
		}
		return settled[i].ID.Hex() < settled[j].ID.Hex()
	})
	for i := 0; i < len(settled) && i < excess; i++ {
		delete(r.swaps, settled[i].ID)
	}
}

// Claim executes the Claim branch inside pkg/contracts VM (OpSHA256 for EVM/BTC/ZEC,
// or OpEd25519PubCheck for Monero XMR), revealing the exact 32-byte secret / s_A on-chain!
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
		return nil, fmt.Errorf("swap is not open for claim (status=%s)", s.Status)
	}

	prog := swapPredicate(s)
	digest := ClaimDigest(s.ID, preimage)
	res, err := contracts.Execute(prog, &contracts.Witness{
		StackItems: [][]byte{{1}, preimage}, // Claim branch + 32-byte preimage / XMR s_A
		Signatures: []*pqcrypto.SignatureEnvelope{req.RecipientSig},
	}, contracts.EvalContext{
		BlockHeight: currentHeight,
		SigHash:     digest,
	})
	if err != nil || !res.Passed {
		return nil, fmt.Errorf("contracts VM rejected swap claim (wrong secret or signature): %v", err)
	}

	s.Status = StatusClaimed
	s.RevealedPreimage = "0x" + hex.EncodeToString(preimage)
	s.ClaimedHeight = currentHeight
	s.VMGasUsed = res.GasUsed
	cp := *s
	return &cp, nil
}

// Refund executes the timelocked Refund branch inside pkg/contracts VM once BlockHeight >= RefundHeight.
// For XMR_ED25519 swaps, initiator MUST reveal their Monero scalar s_B (refund_secret_hex) so the
// XMR holder can combine (s_A + s_B mod L) and recover 100% of their Monero!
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
		return nil, fmt.Errorf("swap is not open for refund (status=%s)", s.Status)
	}

	prog := swapPredicate(s)
	digest := RefundDigest(s.ID, s.RefundHeight)
	var stackItems [][]byte
	var revealedSB string
	if strings.EqualFold(s.EVMMode, "XMR_ED25519") {
		sbHex := strings.TrimPrefix(strings.TrimSpace(strings.ToLower(req.RefundSecretHex)), "0x")
		sb, err := hex.DecodeString(sbHex)
		if err != nil || len(sb) != 32 {
			return nil, errors.New("XMR_ED25519 refund requires initiator's 32-byte Monero secret share s_B (refund_secret_hex)")
		}
		stackItems = [][]byte{{0}, {1}, sb}
		revealedSB = "0x" + hex.EncodeToString(sb)
	} else {
		stackItems = [][]byte{{0}}
	}

	res, err := contracts.Execute(prog, &contracts.Witness{
		StackItems: stackItems,
		Signatures: []*pqcrypto.SignatureEnvelope{req.InitiatorSig},
	}, contracts.EvalContext{
		BlockHeight: currentHeight,
		SigHash:     digest,
	})
	if err != nil || !res.Passed {
		return nil, fmt.Errorf("contracts VM rejected swap refund (timelock #%d vs current #%d, secret, or bad sig): %v",
			s.RefundHeight, currentHeight, err)
	}

	s.Status = StatusRefunded
	s.RefundedHeight = currentHeight
	s.RevealedRefundSecret = revealedSB
	s.VMGasUsed = res.GasUsed
	cp := *s
	return &cp, nil
}

// Punish executes the XMR_ED25519 anti-griefing Punish branch inside pkg/contracts VM once
// BlockHeight >= PunishHeight if initiator refused to reveal s_B during the Refund window.
func (r *Registry) Punish(req *PunishSwapRequest, currentHeight uint64) (*Swap, error) {
	if req == nil || req.RecipientSig == nil || req.RecipientSig.Alg != pqcrypto.SigAlgMLDSA87 {
		return nil, errors.New("valid ML-DSA-87 recipient_sig required")
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.swaps[req.SwapID]
	if !ok {
		return nil, errors.New("swap not found")
	}
	if !strings.EqualFold(s.EVMMode, "XMR_ED25519") {
		return nil, errors.New("punish branch applies only to XMR_ED25519 split-key swaps")
	}
	if s.Status != StatusLocked {
		return nil, fmt.Errorf("swap is not open for punish (status=%s)", s.Status)
	}

	prog := swapPredicate(s)
	digest := PunishDigest(s.ID, s.PunishHeight)
	res, err := contracts.Execute(prog, &contracts.Witness{
		StackItems: [][]byte{{0}, {0}}, // Punish branch
		Signatures: []*pqcrypto.SignatureEnvelope{req.RecipientSig},
	}, contracts.EvalContext{
		BlockHeight: currentHeight,
		SigHash:     digest,
	})
	if err != nil || !res.Passed {
		return nil, fmt.Errorf("contracts VM rejected XMR punish (timelock #%d vs current #%d or bad sig): %v",
			s.PunishHeight, currentHeight, err)
	}

	s.Status = StatusPunished
	s.PunishedHeight = currentHeight
	s.VMGasUsed = res.GasUsed
	cp := *s
	return &cp, nil
}

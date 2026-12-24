package swap

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"strings"

	"pqpay/pkg/contracts"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
	"pqpay/pkg/zkpool"
)

// IsSwapStateOp reports whether kind is a consensus-replicated L1 swap escrow transition.
func IsSwapStateOp(kind zkpool.StateOpKind) bool {
	return kind >= zkpool.StateOpSwapLock && kind <= zkpool.StateOpSwapPunish
}

// ExtractFundingTx extracts an optional shielded FundingTx embedded inside StateOpSwapLock.
func ExtractFundingTx(op zkpool.StateOp) *zkpool.ZKTransaction {
	if op.Kind != zkpool.StateOpSwapLock {
		return nil
	}
	var req CreateSwapRequest
	if err := json.Unmarshal(op.Payload, &req); err != nil {
		return nil
	}
	return req.FundingTx
}

// ComputeSwapID computes the deterministic consensus swap identifier for req signed by initiatorPK.
func ComputeSwapID(initiatorPK pqcrypto.Hash, req *CreateSwapRequest) pqcrypto.Hash {
	if req == nil {
		return pqcrypto.Hash{}
	}
	d := CreateDigest(req)
	return pqcrypto.HashDomain("pqpay.swap.id.v1", initiatorPK[:], d[:])
}

// hashLockDigestBytes returns a Hash's 32-byte slice (helper for ComputeSwapID).
// ComputeEscrowBinding derives the deterministic swapID, 8x32-bit Split-Boundary Goldilocks
// HashLock commitment, and 73-byte escrow memo BEFORE knowing the mined block height H.
func ComputeEscrowBinding(
	initiatorPK pqcrypto.Hash,
	req *CreateSwapRequest,
) (swapID pqcrypto.Hash, hlPoseidon stark.Digest, memo []byte, err error) {
	if req == nil {
		return pqcrypto.Hash{}, stark.Digest{}, nil, errors.New("nil CreateSwapRequest")
	}
	recAddr, err := zkpool.ParseZKAddress(strings.TrimSpace(req.RecipientAddress))
	if err != nil {
		return pqcrypto.Hash{}, stark.Digest{}, nil, fmt.Errorf("valid qtpzk1 recipient_address required for L1 swap escrow: %w", err)
	}
	refAddr, err := zkpool.ParseZKAddress(strings.TrimSpace(req.RefundAddress))
	if err != nil {
		return pqcrypto.Hash{}, stark.Digest{}, nil, fmt.Errorf("valid qtpzk1 refund_address required for L1 swap escrow: %w", err)
	}
	_, _, mode, _, pb, err := normalizeCreateMeta(req)
	if err != nil {
		return pqcrypto.Hash{}, stark.Digest{}, nil, err
	}
	digest := CreateDigest(req)
	swapID = pqcrypto.HashDomain("pqpay.swap.id.v1", initiatorPK[:], digest[:])
	hlPoseidon = zkpool.HashLockToGoldilocksDigest(req.HashLock)
	bindHash := pqcrypto.HashDomain(
		"pqpay.swap.predicate_prebind.v1",
		[]byte(mode),
		req.HashLock[:],
		req.XMRRefundPub[:],
		req.RecipientPKHash[:],
		initiatorPK[:],
	)
	memo = zkpool.FormatSwapEscrowMemo(
		swapID,
		bindHash,
		hlPoseidon,
		recAddr.Encode(),
		refAddr.Encode(),
		req.QTPAmountAtomic,
		req.RefundBlocks,
		pb,
	)
	return swapID, hlPoseidon, memo, nil
}

func normalizeCreateMeta(req *CreateSwapRequest) (dir, chain, mode, token string, punishBlocks uint64, err error) {
	token = strings.ToUpper(strings.TrimSpace(req.EVMToken))
	if token == "" {
		token = "LUSD"
	}
	switch token {
	case "USDC", "USDT", "EURC", "LUSD", "DAI", "ETH", "POL", "BTC", "ZEC", "XMR":
	default:
		return "", "", "", "", 0, fmt.Errorf("unsupported asset %q (use LUSD, DAI, ETH, POL, USDC, USDT, EURC, BTC, ZEC, or XMR)", token)
	}
	mode = strings.ToUpper(strings.TrimSpace(req.EVMMode))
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
	chain = strings.TrimSpace(req.EVMChain)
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
	dir = strings.TrimSpace(req.Direction)
	if dir == "" {
		dir = "QTP_TO_EVM"
	}
	if mode == "XMR_ED25519" {
		pb := req.PunishBlocks
		if pb == 0 {
			pb = req.RefundBlocks
		}
		if pb < MinPunishGap {
			return "", "", "", "", 0, fmt.Errorf("punish_blocks must be >= %d", MinPunishGap)
		}
		punishBlocks = pb
	}
	return dir, chain, mode, token, punishBlocks, nil
}

// EncodeLockStateOp wraps a signed L1 escrow CreateSwapRequest (carrying FundingTx) into a StateOp.
func EncodeLockStateOp(req *CreateSwapRequest) (zkpool.StateOp, error) {
	if req == nil || req.FundingTx == nil {
		return zkpool.StateOp{}, errors.New("swap lock StateOp requires FundingTx")
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return zkpool.StateOp{}, err
	}
	return zkpool.StateOp{Kind: zkpool.StateOpSwapLock, Payload: raw}, nil
}

// EncodeClaimStateOp wraps a signed ClaimSwapRequest into a consensus StateOp.
func EncodeClaimStateOp(req *ClaimSwapRequest) (zkpool.StateOp, error) {
	if req == nil || req.RecipientSig == nil {
		return zkpool.StateOp{}, errors.New("swap claim StateOp requires signed ClaimSwapRequest")
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return zkpool.StateOp{}, err
	}
	return zkpool.StateOp{Kind: zkpool.StateOpSwapClaim, Payload: raw}, nil
}

// EncodeRefundStateOp wraps a signed RefundSwapRequest into a consensus StateOp.
func EncodeRefundStateOp(req *RefundSwapRequest) (zkpool.StateOp, error) {
	if req == nil || req.InitiatorSig == nil {
		return zkpool.StateOp{}, errors.New("swap refund StateOp requires signed RefundSwapRequest")
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return zkpool.StateOp{}, err
	}
	return zkpool.StateOp{Kind: zkpool.StateOpSwapRefund, Payload: raw}, nil
}

// EncodePunishStateOp wraps a signed PunishSwapRequest into a consensus StateOp.
func EncodePunishStateOp(req *PunishSwapRequest) (zkpool.StateOp, error) {
	if req == nil || req.RecipientSig == nil {
		return zkpool.StateOp{}, errors.New("swap punish StateOp requires signed PunishSwapRequest")
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return zkpool.StateOp{}, err
	}
	return zkpool.StateOp{Kind: zkpool.StateOpSwapPunish, Payload: raw}, nil
}

// ValidateStateOp performs read-only RPC/mempool admission validation for a swap escrow StateOp.
func (r *Registry) ValidateStateOp(op zkpool.StateOp, nextHeight uint64, pool *zkpool.ZKPool, strict bool) error {
	_, _, err := r.processStateOp(op, nextHeight, stark.Digest{}, nil, pool, strict, true, false)
	return err
}

// ApplyStateOp deterministically executes a committed swap escrow StateOp inside block `height`,
// returning any newly released shielded payout note (for Claim / Refund / Punish) with zero inflation.
func (r *Registry) ApplyStateOp(
	op zkpool.StateOp,
	height uint64,
	parentRoot stark.Digest,
	blockTxs []*zkpool.ZKTransaction,
	pool *zkpool.ZKPool,
	strict bool,
) (*Swap, *zkpool.ZKOutputRecord, error) {
	return r.processStateOp(op, height, parentRoot, blockTxs, pool, strict, false, true)
}

func (r *Registry) processStateOp(
	op zkpool.StateOp,
	height uint64,
	parentRoot stark.Digest,
	blockTxs []*zkpool.ZKTransaction,
	pool *zkpool.ZKPool,
	strict bool,
	allowMempool bool,
	mutate bool,
) (*Swap, *zkpool.ZKOutputRecord, error) {
	if err := op.ValidateBasic(); err != nil {
		return nil, nil, err
	}
	if pool == nil {
		return nil, nil, errors.New("ZKPool required to verify swap escrow StateOp")
	}
	switch op.Kind {
	case zkpool.StateOpSwapLock:
		var req CreateSwapRequest
		if err := json.Unmarshal(op.Payload, &req); err != nil {
			return nil, nil, fmt.Errorf("decode swap lock op: %w", err)
		}
		return r.applyEscrowLock(&req, height, blockTxs, pool, strict, allowMempool, mutate)

	case zkpool.StateOpSwapClaim:
		var req ClaimSwapRequest
		if err := json.Unmarshal(op.Payload, &req); err != nil {
			return nil, nil, fmt.Errorf("decode swap claim op: %w", err)
		}
		return r.applyEscrowClaim(&req, height, parentRoot, mutate)

	case zkpool.StateOpSwapRefund:
		var req RefundSwapRequest
		if err := json.Unmarshal(op.Payload, &req); err != nil {
			return nil, nil, fmt.Errorf("decode swap refund op: %w", err)
		}
		return r.applyEscrowRefund(&req, height, parentRoot, mutate)

	case zkpool.StateOpSwapPunish:
		var req PunishSwapRequest
		if err := json.Unmarshal(op.Payload, &req); err != nil {
			return nil, nil, fmt.Errorf("decode swap punish op: %w", err)
		}
		return r.applyEscrowPunish(&req, height, parentRoot, mutate)

	default:
		return nil, nil, fmt.Errorf("unsupported swap state op kind %d", op.Kind)
	}
}

func (r *Registry) applyEscrowLock(
	req *CreateSwapRequest,
	height uint64,
	blockTxs []*zkpool.ZKTransaction,
	pool *zkpool.ZKPool,
	strict bool,
	allowMempool bool,
	mutate bool,
) (*Swap, *zkpool.ZKOutputRecord, error) {
	if req == nil || req.InitiatorSig == nil || req.InitiatorSig.Alg != pqcrypto.SigAlgMLDSA87 {
		return nil, nil, errors.New("valid ML-DSA-87 initiator_sig required")
	}
	if req.FundingTx == nil {
		return nil, nil, errors.New("L1 escrow swap requires funding_tx locked to SwapEscrowAddress()")
	}
	if req.QTPAmountAtomic < MinEscrowSwapAtomic || req.QTPAmountAtomic > stark.MaxShieldedValue {
		return nil, nil, fmt.Errorf("qtp_amount_atomic out of allowed range [%d, MaxShieldedValue]", MinEscrowSwapAtomic)
	}
	if req.HashLock.IsZero() {
		return nil, nil, errors.New("32-byte hash_lock (or XMR Ed25519 claim pubkey) required")
	}
	if req.RecipientPKHash.IsZero() {
		return nil, nil, errors.New("recipient_pk_hash required")
	}
	if req.RefundBlocks < MinRefundBlocks {
		return nil, nil, fmt.Errorf("refund_blocks must be >= %d", MinRefundBlocks)
	}
	if err := ValidateDirectedTimelocks(req, 3, strict); err != nil {
		return nil, nil, err
	}
	dir, chain, mode, token, punishBlocks, err := normalizeCreateMeta(req)
	if err != nil {
		return nil, nil, err
	}
	if mode == "XMR_ED25519" {
		if err := pqcrypto.Ed25519ValidatePoint(req.HashLock[:]); err != nil {
			return nil, nil, fmt.Errorf("XMR_ED25519 requires valid 32-byte Ed25519 claim pubkey (P_A) in hash_lock: %w", err)
		}
		if req.XMRRefundPub.IsZero() {
			return nil, nil, errors.New("XMR_ED25519 requires xmr_refund_pub (P_B)")
		}
		if err := pqcrypto.Ed25519ValidatePoint(req.XMRRefundPub[:]); err != nil {
			return nil, nil, fmt.Errorf("invalid xmr_refund_pub Ed25519 point: %w", err)
		}
	}

	digest := CreateDigest(req)
	if err := pqcrypto.VerifyMessage(req.InitiatorSig, pqcrypto.CtxSpendAuth, digest[:]); err != nil {
		return nil, nil, fmt.Errorf("invalid ML-DSA-87 initiator signature: %w", err)
	}
	initiatorPK := pqcrypto.PubKeyHash(req.InitiatorSig)

	swapID, hlPoseidon, wantMemo, err := ComputeEscrowBinding(initiatorPK, req)
	if err != nil {
		return nil, nil, err
	}

	_, fundingTxHash, escrowCms, err := zkpool.VerifySwapFundingTxWithCommitments(pool, blockTxs, req.FundingTx, wantMemo, req.QTPAmountAtomic, allowMempool)
	if err != nil {
		return nil, nil, err
	}

	recAddr, _ := zkpool.ParseZKAddress(strings.TrimSpace(req.RecipientAddress))
	refAddr, _ := zkpool.ParseZKAddress(strings.TrimSpace(req.RefundAddress))
	if req.RefundBlocks > MaxRefundBlocks {
		return nil, nil, fmt.Errorf("refund_blocks %d exceeds maximum %d", req.RefundBlocks, MaxRefundBlocks)
	}
	refundHeight, carry := bits.Add64(height, req.RefundBlocks, 0)
	if carry != 0 {
		return nil, nil, errors.New("refund_height overflow")
	}
	var punishHeight uint64
	if mode == "XMR_ED25519" {
		if punishBlocks > MaxPunishBlocks {
			return nil, nil, fmt.Errorf("punish_blocks %d exceeds maximum %d", punishBlocks, MaxPunishBlocks)
		}
		punishHeight, carry = bits.Add64(refundHeight, punishBlocks, 0)
		if carry != 0 {
			return nil, nil, errors.New("punish_height overflow")
		}
	}
	s := &Swap{
		ID:                     swapID,
		Direction:              dir,
		InitiatorPKHash:        initiatorPK,
		RecipientPKHash:        req.RecipientPKHash,
		RecipientAddress:       recAddr.Encode(),
		RefundAddress:          refAddr.Encode(),
		QTPAmountAtomic:        req.QTPAmountAtomic,
		QTPAmount:              monetary.FormatQTP(req.QTPAmountAtomic),
		HashLock:               req.HashLock,
		HashLockPoseidon:       hlPoseidon,
		XMRRefundPub:           req.XMRRefundPub,
		EVMChain:               chain,
		EVMToken:               token,
		EVMAmount:              strings.TrimSpace(req.EVMAmount),
		EVMTokenContract:       strings.TrimSpace(req.EVMTokenContract),
		EVMHTLCContract:        strings.TrimSpace(req.EVMHTLCContract),
		EVMMode:                mode,
		EVMSwapID:              strings.TrimSpace(req.EVMSwapID),
		CreatedHeight:          height,
		RefundHeight:           refundHeight,
		PunishHeight:           punishHeight,
		CounterpartyTimeoutSec: req.CounterpartyTimeoutSec,
		SwapRole:               strings.ToUpper(strings.TrimSpace(req.SwapRole)),
		Nonce:                  req.Nonce,
		Status:                 StatusEscrowLocked,
		EscrowBacked:           true,
		FundingTxHash:          fundingTxHash,
	}
	s.PredicateHash = swapPredicate(s).Hash()

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.activeSwapCountLocked() >= MaxSwaps {
		return nil, nil, errors.New("maximum active swaps limit reached")
	}
	if _, dup := r.swaps[swapID]; dup {
		return nil, nil, errors.New("swap already exists (use a different nonce)")
	}
	if _, used := r.usedSwapIDs[swapID]; used {
		return nil, nil, errors.New("swap ID already consumed (replay rejected even after pruning)")
	}
	if _, used := r.usedFundingTxs[fundingTxHash]; used {
		return nil, nil, fmt.Errorf("swap funding_tx %s already bound to an existing swap (replay rejected)", fundingTxHash.Short())
	}
	for _, cm := range escrowCms {
		if _, used := r.usedEscrowCommitments[cm]; used {
			return nil, nil, fmt.Errorf("swap escrow commitment %s already bound to an existing swap (replay rejected)", cm.Short())
		}
	}
	if mutate {
		r.pruneSettledLocked()
		r.swaps[swapID] = s
		r.usedSwapIDs[swapID] = struct{}{}
		r.usedFundingTxs[fundingTxHash] = struct{}{}
		for _, cm := range escrowCms {
			r.usedEscrowCommitments[cm] = struct{}{}
		}
	}
	cp := *s
	return &cp, nil, nil
}

func (r *Registry) applyEscrowClaim(
	req *ClaimSwapRequest,
	height uint64,
	parentRoot stark.Digest,
	mutate bool,
) (*Swap, *zkpool.ZKOutputRecord, error) {
	if req == nil || req.RecipientSig == nil || req.RecipientSig.Alg != pqcrypto.SigAlgMLDSA87 {
		return nil, nil, errors.New("valid ML-DSA-87 recipient_sig required")
	}
	preHex := strings.TrimPrefix(strings.TrimSpace(strings.ToLower(req.PreimageHex)), "0x")
	preimage, err := hex.DecodeString(preHex)
	if err != nil || len(preimage) != 32 {
		return nil, nil, errors.New("preimage_hex must be 64 hex chars (32 bytes)")
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.swaps[req.SwapID]
	if !ok {
		return nil, nil, errors.New("swap not found")
	}
	if !s.EscrowBacked || s.FundingTxHash.IsZero() {
		return nil, nil, errors.New("swap is not escrow-backed")
	}
	if s.Status != StatusEscrowLocked {
		return nil, nil, fmt.Errorf("escrow swap is not open for claim (status=%s)", s.Status)
	}

	targetAddr, err := zkpool.ParseZKAddress(s.RecipientAddress)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid swap recipient_address: %w", err)
	}

	prog := swapPredicate(s)
	digest := ClaimDigest(s.ID, preimage)
	res, err := contracts.Execute(prog, &contracts.Witness{
		StackItems: [][]byte{{1}, preimage},
		Signatures: []*pqcrypto.SignatureEnvelope{req.RecipientSig},
	}, contracts.EvalContext{
		BlockHeight: height,
		SigHash:     digest,
	})
	if err != nil || !res.Passed {
		return nil, nil, fmt.Errorf("contracts VM rejected swap claim (wrong secret or signature): %v", err)
	}

	var releaseNote *zkpool.ZKOutputRecord
	if parentRoot != (stark.Digest{}) {
		releaseNote, err = zkpool.BuildSwapEscrowReleaseNote(
			height, parentRoot, s.ID, zkpool.SwapReleaseBranchClaim, targetAddr, s.QTPAmountAtomic,
		)
		if err != nil {
			return nil, nil, err
		}
	}

	if mutate {
		s.Status = StatusEscrowClaimed
		s.RevealedPreimage = "0x" + hex.EncodeToString(preimage)
		s.ClaimedHeight = height
		s.VMGasUsed = res.GasUsed
		if releaseNote != nil {
			s.ReleaseCommitment = releaseNote.Commitment
			s.ReleaseParentRoot = parentRoot
		}
	}
	cp := *s
	if !mutate {
		cp.Status = StatusEscrowClaimed
		cp.RevealedPreimage = "0x" + hex.EncodeToString(preimage)
		cp.ClaimedHeight = height
		cp.VMGasUsed = res.GasUsed
		if releaseNote != nil {
			cp.ReleaseCommitment = releaseNote.Commitment
			cp.ReleaseParentRoot = parentRoot
		}
	}
	return &cp, releaseNote, nil
}

func (r *Registry) applyEscrowRefund(
	req *RefundSwapRequest,
	height uint64,
	parentRoot stark.Digest,
	mutate bool,
) (*Swap, *zkpool.ZKOutputRecord, error) {
	if req == nil || req.InitiatorSig == nil || req.InitiatorSig.Alg != pqcrypto.SigAlgMLDSA87 {
		return nil, nil, errors.New("valid ML-DSA-87 initiator_sig required")
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.swaps[req.SwapID]
	if !ok {
		return nil, nil, errors.New("swap not found")
	}
	if !s.EscrowBacked || s.FundingTxHash.IsZero() {
		return nil, nil, errors.New("swap is not escrow-backed")
	}
	if s.Status != StatusEscrowLocked {
		return nil, nil, fmt.Errorf("escrow swap is not open for refund (status=%s)", s.Status)
	}
	refundAddr, err := zkpool.ParseZKAddress(s.RefundAddress)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid swap refund_address: %w", err)
	}

	prog := swapPredicate(s)
	digest := RefundDigest(s.ID, s.RefundHeight)
	var stackItems [][]byte
	var revealedSB string
	if strings.EqualFold(s.EVMMode, "XMR_ED25519") {
		sbHex := strings.TrimPrefix(strings.TrimSpace(strings.ToLower(req.RefundSecretHex)), "0x")
		sb, serr := hex.DecodeString(sbHex)
		if serr != nil || len(sb) != 32 {
			return nil, nil, errors.New("XMR_ED25519 refund requires initiator's 32-byte secret share s_B")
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
		BlockHeight: height,
		SigHash:     digest,
	})
	if err != nil || !res.Passed {
		return nil, nil, fmt.Errorf("contracts VM rejected escrow refund (timelock #%d vs current #%d, secret, or bad sig): %v",
			s.RefundHeight, height, err)
	}

	var releaseNote *zkpool.ZKOutputRecord
	if parentRoot != (stark.Digest{}) {
		releaseNote, err = zkpool.BuildSwapEscrowReleaseNote(
			height, parentRoot, s.ID, zkpool.SwapReleaseBranchRefund, refundAddr, s.QTPAmountAtomic,
		)
		if err != nil {
			return nil, nil, err
		}
	}

	if mutate {
		s.Status = StatusEscrowRefunded
		s.RefundedHeight = height
		s.RevealedRefundSecret = revealedSB
		s.VMGasUsed = res.GasUsed
		if releaseNote != nil {
			s.ReleaseCommitment = releaseNote.Commitment
			s.ReleaseParentRoot = parentRoot
		}
	}
	cp := *s
	if !mutate {
		cp.Status = StatusEscrowRefunded
		cp.RefundedHeight = height
		cp.RevealedRefundSecret = revealedSB
		cp.VMGasUsed = res.GasUsed
		if releaseNote != nil {
			cp.ReleaseCommitment = releaseNote.Commitment
			cp.ReleaseParentRoot = parentRoot
		}
	}
	return &cp, releaseNote, nil
}

func (r *Registry) applyEscrowPunish(
	req *PunishSwapRequest,
	height uint64,
	parentRoot stark.Digest,
	mutate bool,
) (*Swap, *zkpool.ZKOutputRecord, error) {
	if req == nil || req.RecipientSig == nil || req.RecipientSig.Alg != pqcrypto.SigAlgMLDSA87 {
		return nil, nil, errors.New("valid ML-DSA-87 recipient_sig required")
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.swaps[req.SwapID]
	if !ok {
		return nil, nil, errors.New("swap not found")
	}
	if !s.EscrowBacked || s.FundingTxHash.IsZero() {
		return nil, nil, errors.New("swap is not escrow-backed")
	}
	if !strings.EqualFold(s.EVMMode, "XMR_ED25519") {
		return nil, nil, errors.New("punish branch applies only to XMR_ED25519 split-key swaps")
	}
	if s.Status != StatusEscrowLocked {
		return nil, nil, fmt.Errorf("escrow swap is not open for punish (status=%s)", s.Status)
	}
	targetAddr, err := zkpool.ParseZKAddress(s.RecipientAddress)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid swap recipient_address: %w", err)
	}

	prog := swapPredicate(s)
	digest := PunishDigest(s.ID, s.PunishHeight)
	res, err := contracts.Execute(prog, &contracts.Witness{
		StackItems: [][]byte{{0}, {0}},
		Signatures: []*pqcrypto.SignatureEnvelope{req.RecipientSig},
	}, contracts.EvalContext{
		BlockHeight: height,
		SigHash:     digest,
	})
	if err != nil || !res.Passed {
		return nil, nil, fmt.Errorf("contracts VM rejected escrow punish (timelock #%d vs current #%d or bad sig): %v",
			s.PunishHeight, height, err)
	}

	var releaseNote *zkpool.ZKOutputRecord
	if parentRoot != (stark.Digest{}) {
		releaseNote, err = zkpool.BuildSwapEscrowReleaseNote(
			height, parentRoot, s.ID, zkpool.SwapReleaseBranchPunish, targetAddr, s.QTPAmountAtomic,
		)
		if err != nil {
			return nil, nil, err
		}
	}

	if mutate {
		s.Status = StatusEscrowPunished
		s.PunishedHeight = height
		s.VMGasUsed = res.GasUsed
		if releaseNote != nil {
			s.ReleaseCommitment = releaseNote.Commitment
			s.ReleaseParentRoot = parentRoot
		}
	}
	cp := *s
	if !mutate {
		cp.Status = StatusEscrowPunished
		cp.PunishedHeight = height
		cp.VMGasUsed = res.GasUsed
		if releaseNote != nil {
			cp.ReleaseCommitment = releaseNote.Commitment
			cp.ReleaseParentRoot = parentRoot
		}
	}
	return &cp, releaseNote, nil
}

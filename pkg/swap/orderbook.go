package swap

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
	"pqpay/pkg/zkpool"
)

const (
	OfferSideSellQTP = "SELL_QTP" // Maker supplies QTP, user pays CounterAsset (XMR/ZEC/ETH/LUSD/DAI/USDC/USDT/BTC)
	OfferSideBuyQTP  = "BUY_QTP"  // Maker buys QTP, Maker pays CounterAsset

	OfferStatusOpen     = "OPEN"
	OfferStatusFilled   = "FILLED"
	OfferStatusCanceled = "CANCELED"
	OfferStatusExpired  = "EXPIRED"

	FillStatusRequested = "REQUESTED"
	FillStatusLocked    = "SWAP_INTENT_LINKED"
	FillStatusCompleted = "COMPLETED"

	MaxOffers           = 512
	MaxOrderFills       = 2048
	MaxMakerLabelLen    = 48
	MaxCounterAddrLen   = 160
	MaxInvoiceIDLen     = 64
	DefaultOfferTTLBlks = 1440

	DefaultIntentQuoteTTLBlocks uint64 = 20  // ~60s exact-out quote lifetime at 3s blocks
	MaxSafeSpreadBps            uint64 = 150 // 1.50% spread warning threshold for payer UI

	CtxOfferPost   = "pqpay.swap.offer.post.v1"
	CtxOfferTake   = "pqpay.swap.offer.take.v1"
	CtxOfferCancel = "pqpay.swap.offer.cancel.v1"
	CtxOfferLink   = "pqpay.swap.offer.link.v1"
)

// SwapOffer is an ML-DSA-87 signed liquidity quote posted by an independent Market Maker
// (validator, OTC trader, or `pqpay swap maker` bot) on the decentralized P2P orderbook.
type SwapOffer struct {
	ID                    pqcrypto.Hash `json:"id"`
	Side                  string        `json:"side"` // SELL_QTP | BUY_QTP
	MakerPKHash           pqcrypto.Hash `json:"maker_pk_hash"`
	MakerAddress          string        `json:"maker_address"`
	MakerCounterpartyAddr string        `json:"maker_counterparty_addr,omitempty"`
	MakerLabel            string        `json:"maker_label,omitempty"`
	CounterAsset          string        `json:"counter_asset"` // XMR, ZEC, ETH, LUSD, DAI, USDC, USDT, BTC, POL
	CounterChain          string        `json:"counter_chain"`
	PricePerQTP           string        `json:"price_per_qtp"` // e.g. "0.0025" XMR per 1 QTP
	MinQTPAtomic          uint64        `json:"min_qtp_atomic"`
	MaxQTPAtomic          uint64        `json:"max_qtp_atomic"`
	AvailableQTPAtomic    uint64        `json:"available_qtp_atomic"`
	MinQTP                string        `json:"min_qtp"`
	MaxQTP                string        `json:"max_qtp"`
	AvailableQTP          string        `json:"available_qtp"`
	CreatedHeight         uint64        `json:"created_height"`
	ExpiresHeight         uint64        `json:"expires_height"`
	Nonce                 uint64        `json:"nonce"`
	Status                string        `json:"status"`
	FillCount             int           `json:"fill_count"`
}

func (o *SwapOffer) refreshFormatted() {
	o.MinQTP = monetary.FormatQTP(o.MinQTPAtomic)
	o.MaxQTP = monetary.FormatQTP(o.MaxQTPAtomic)
	o.AvailableQTP = monetary.FormatQTP(o.AvailableQTPAtomic)
}

// SwapOrderFill records a Taker's ML-DSA-87 signed fill request against a live SwapOffer,
// linking seamlessly to the on-chain HTLC / XMR-Ed25519 swap once locked.
type SwapOrderFill struct {
	ID                    pqcrypto.Hash `json:"id"`
	OfferID               pqcrypto.Hash `json:"offer_id"`
	Side                  string        `json:"side"`
	MakerPKHash           pqcrypto.Hash `json:"maker_pk_hash"`
	TakerPKHash           pqcrypto.Hash `json:"taker_pk_hash"`
	TakerAddress          string        `json:"taker_address"`
	TakerCounterpartyAddr string        `json:"taker_counterparty_addr,omitempty"`
	CounterAsset          string        `json:"counter_asset"`
	CounterChain          string        `json:"counter_chain"`
	PricePerQTP           string        `json:"price_per_qtp"`
	QTPAmountAtomic       uint64        `json:"qtp_amount_atomic"`
	QTPAmount             string        `json:"qtp_amount"`
	CounterAmount         string        `json:"counter_amount"`
	HashLock              pqcrypto.Hash `json:"hash_lock"`
	XMRRefundPub          pqcrypto.Hash `json:"xmr_refund_pub,omitempty"`
	SwapID                pqcrypto.Hash `json:"swap_id,omitempty"`
	CreatedHeight         uint64        `json:"created_height"`
	ExpiresHeight         uint64        `json:"expires_height,omitempty"`
	Nonce                 uint64        `json:"nonce"`
	Status                string        `json:"status"`
	ExactOut              bool          `json:"exact_out,omitempty"`
	ExactOutAmount        string        `json:"exact_out_amount,omitempty"`
	InvoiceID             string        `json:"invoice_id,omitempty"`
	RecipientCounterAddr  string        `json:"recipient_counter_addr,omitempty"`
	RefundAsset           string        `json:"refund_asset,omitempty"`
}

// PostOfferRequest is signed by a Maker's ML-DSA-87 SpendKey.
type PostOfferRequest struct {
	Side                  string                      `json:"side"`
	MakerAddress          string                      `json:"maker_address"`
	MakerCounterpartyAddr string                      `json:"maker_counterparty_addr,omitempty"`
	MakerLabel            string                      `json:"maker_label,omitempty"`
	CounterAsset          string                      `json:"counter_asset"`
	CounterChain          string                      `json:"counter_chain"`
	PricePerQTP           string                      `json:"price_per_qtp"`
	MinQTPAtomic          uint64                      `json:"min_qtp_atomic"`
	MaxQTPAtomic          uint64                      `json:"max_qtp_atomic"`
	AvailableQTPAtomic    uint64                      `json:"available_qtp_atomic"`
	TTLBlocks             uint64                      `json:"ttl_blocks"`
	Nonce                 uint64                      `json:"nonce"`
	MakerSig              *pqcrypto.SignatureEnvelope `json:"maker_sig"`
}

// TakeOfferRequest is signed by a Taker's ML-DSA-87 SpendKey to reserve liquidity and start a swap.
type TakeOfferRequest struct {
	OfferID               pqcrypto.Hash               `json:"offer_id"`
	TakerAddress          string                      `json:"taker_address"`
	TakerCounterpartyAddr string                      `json:"taker_counterparty_addr,omitempty"`
	QTPAmountAtomic       uint64                      `json:"qtp_amount_atomic"`
	HashLock              pqcrypto.Hash               `json:"hash_lock"`
	XMRRefundPub          pqcrypto.Hash               `json:"xmr_refund_pub,omitempty"`
	Nonce                 uint64                      `json:"nonce"`
	ExactOutAmount        string                      `json:"exact_out_amount,omitempty"`
	InvoiceID             string                      `json:"invoice_id,omitempty"`
	RecipientCounterAddr  string                      `json:"recipient_counter_addr,omitempty"`
	ExpiresHeight         uint64                      `json:"expires_height,omitempty"`
	RefundAsset           string                      `json:"refund_asset,omitempty"`
	TakerSig              *pqcrypto.SignatureEnvelope `json:"taker_sig"`
}

// LinkFillRequest is signed by the Maker's ML-DSA-87 SpendKey once the QTP swap is locked.
type LinkFillRequest struct {
	FillID   pqcrypto.Hash               `json:"fill_id"`
	SwapID   pqcrypto.Hash               `json:"swap_id"`
	MakerSig *pqcrypto.SignatureEnvelope `json:"maker_sig"`
}

// CancelOfferRequest is signed by the Maker's ML-DSA-87 SpendKey to withdraw an open quote.
type CancelOfferRequest struct {
	OfferID  pqcrypto.Hash               `json:"offer_id"`
	MakerSig *pqcrypto.SignatureEnvelope `json:"maker_sig"`
}

func isValidOfferAsset(asset string) bool {
	switch strings.ToUpper(strings.TrimSpace(asset)) {
	case "XMR", "ZEC", "ETH", "LUSD", "DAI", "USDC", "USDT", "EURC", "BTC", "POL":
		return true
	default:
		return false
	}
}

func defaultChainForAsset(asset string) string {
	switch strings.ToUpper(strings.TrimSpace(asset)) {
	case "XMR":
		return "Monero"
	case "ZEC":
		return "Zcash"
	case "BTC":
		return "Bitcoin"
	case "POL":
		return "Polygon"
	default:
		return "Base"
	}
}

// PostOfferDigest computes the canonical SHA3-256 digest signed with ML-DSA-87 to post an offer.
func PostOfferDigest(req *PostOfferRequest) pqcrypto.Hash {
	var buf [40]byte
	binary.LittleEndian.PutUint64(buf[0:8], req.MinQTPAtomic)
	binary.LittleEndian.PutUint64(buf[8:16], req.MaxQTPAtomic)
	binary.LittleEndian.PutUint64(buf[16:24], req.AvailableQTPAtomic)
	binary.LittleEndian.PutUint64(buf[24:32], req.TTLBlocks)
	binary.LittleEndian.PutUint64(buf[32:40], req.Nonce)
	return pqcrypto.HashDomain(CtxOfferPost,
		[]byte(strings.ToUpper(strings.TrimSpace(req.Side))),
		[]byte(strings.TrimSpace(req.MakerAddress)),
		[]byte(strings.TrimSpace(req.MakerCounterpartyAddr)),
		[]byte(strings.TrimSpace(req.MakerLabel)),
		[]byte(strings.ToUpper(strings.TrimSpace(req.CounterAsset))),
		[]byte(strings.TrimSpace(req.CounterChain)),
		[]byte(strings.TrimSpace(req.PricePerQTP)),
		buf[:],
	)
}

// TakeOfferDigest computes the canonical SHA3-256 digest signed with ML-DSA-87 to take an offer.
func TakeOfferDigest(req *TakeOfferRequest) pqcrypto.Hash {
	var buf [16]byte
	binary.LittleEndian.PutUint64(buf[0:8], req.QTPAmountAtomic)
	binary.LittleEndian.PutUint64(buf[8:16], req.Nonce)
	exactOutAmt := strings.TrimSpace(req.ExactOutAmount)
	invID := strings.TrimSpace(req.InvoiceID)
	recipAddr := strings.TrimSpace(req.RecipientCounterAddr)
	if exactOutAmt == "" && invID == "" && recipAddr == "" && req.ExpiresHeight == 0 {
		return pqcrypto.HashDomain(CtxOfferTake,
			req.OfferID[:],
			[]byte(strings.TrimSpace(req.TakerAddress)),
			[]byte(strings.TrimSpace(req.TakerCounterpartyAddr)),
			req.HashLock[:],
			req.XMRRefundPub[:],
			buf[:],
		)
	}
	var expBuf [8]byte
	binary.LittleEndian.PutUint64(expBuf[:], req.ExpiresHeight)
	return pqcrypto.HashDomain(CtxOfferTake,
		req.OfferID[:],
		[]byte(strings.TrimSpace(req.TakerAddress)),
		[]byte(strings.TrimSpace(req.TakerCounterpartyAddr)),
		req.HashLock[:],
		req.XMRRefundPub[:],
		buf[:],
		[]byte(exactOutAmt),
		[]byte(invID),
		[]byte(recipAddr),
		expBuf[:],
	)
}

// LinkFillDigest computes the canonical SHA3-256 digest signed by Maker to link a SwapID to a FillID.
func LinkFillDigest(fillID, swapID pqcrypto.Hash) pqcrypto.Hash {
	return pqcrypto.HashDomain(CtxOfferLink, fillID[:], swapID[:])
}

// CancelOfferDigest computes the canonical SHA3-256 digest signed by Maker to cancel an offer.
func CancelOfferDigest(offerID pqcrypto.Hash) pqcrypto.Hash {
	return pqcrypto.HashDomain(CtxOfferCancel, offerID[:])
}

// SignPostOffer signs a PostOfferRequest with the Maker's ML-DSA-87 SpendKey.
func SignPostOffer(id *pqcrypto.Identity, req *PostOfferRequest) (*PostOfferRequest, error) {
	if id == nil || req == nil {
		return nil, errors.New("identity and request required")
	}
	cp := *req
	cp.Side = strings.ToUpper(strings.TrimSpace(cp.Side))
	cp.CounterAsset = strings.ToUpper(strings.TrimSpace(cp.CounterAsset))
	cp.CounterChain = strings.TrimSpace(cp.CounterChain)
	if cp.CounterChain == "" {
		cp.CounterChain = defaultChainForAsset(cp.CounterAsset)
	}
	cp.MakerAddress = strings.TrimSpace(cp.MakerAddress)
	cp.MakerCounterpartyAddr = strings.TrimSpace(cp.MakerCounterpartyAddr)
	cp.MakerLabel = strings.TrimSpace(cp.MakerLabel)
	cp.PricePerQTP = strings.TrimSpace(cp.PricePerQTP)
	if cp.TTLBlocks == 0 {
		cp.TTLBlocks = DefaultOfferTTLBlks
	}
	d := PostOfferDigest(&cp)
	sig, err := pqcrypto.SignMessage(id.SpendKey, CtxOfferPost, d[:])
	if err != nil {
		return nil, err
	}
	cp.MakerSig = sig
	return &cp, nil
}

// SignTakeOffer signs a TakeOfferRequest with the Taker's ML-DSA-87 SpendKey.
func SignTakeOffer(id *pqcrypto.Identity, req *TakeOfferRequest) (*TakeOfferRequest, error) {
	if id == nil || req == nil {
		return nil, errors.New("identity and request required")
	}
	cp := *req
	cp.TakerAddress = strings.TrimSpace(cp.TakerAddress)
	cp.TakerCounterpartyAddr = strings.TrimSpace(cp.TakerCounterpartyAddr)
	cp.ExactOutAmount = strings.TrimSpace(cp.ExactOutAmount)
	cp.InvoiceID = strings.TrimSpace(cp.InvoiceID)
	cp.RecipientCounterAddr = strings.TrimSpace(cp.RecipientCounterAddr)
	cp.RefundAsset = strings.ToUpper(strings.TrimSpace(cp.RefundAsset))
	d := TakeOfferDigest(&cp)
	sig, err := pqcrypto.SignMessage(id.SpendKey, CtxOfferTake, d[:])
	if err != nil {
		return nil, err
	}
	cp.TakerSig = sig
	return &cp, nil
}

// SignLinkFill signs a LinkFillRequest with the Maker's ML-DSA-87 SpendKey.
func SignLinkFill(id *pqcrypto.Identity, fillID, swapID pqcrypto.Hash) (*LinkFillRequest, error) {
	if id == nil {
		return nil, errors.New("identity required")
	}
	d := LinkFillDigest(fillID, swapID)
	sig, err := pqcrypto.SignMessage(id.SpendKey, CtxOfferLink, d[:])
	if err != nil {
		return nil, err
	}
	return &LinkFillRequest{FillID: fillID, SwapID: swapID, MakerSig: sig}, nil
}

// SignCancelOffer signs a CancelOfferRequest with the Maker's ML-DSA-87 SpendKey.
func SignCancelOffer(id *pqcrypto.Identity, offerID pqcrypto.Hash) (*CancelOfferRequest, error) {
	if id == nil {
		return nil, errors.New("identity required")
	}
	d := CancelOfferDigest(offerID)
	sig, err := pqcrypto.SignMessage(id.SpendKey, CtxOfferCancel, d[:])
	if err != nil {
		return nil, err
	}
	return &CancelOfferRequest{OfferID: offerID, MakerSig: sig}, nil
}

func parsePositivePrice(s string) (float64, error) {
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return 0, fmt.Errorf("invalid positive price_per_qtp %q", s)
	}
	return v, nil
}

func formatCounterAmount(qtpAtomic uint64, price float64) string {
	qtp := float64(qtpAtomic) / float64(monetary.AtomicUnitsPerCoin)
	val := qtp * price
	s := strconv.FormatFloat(val, 'f', 8, 64)
	s = strings.TrimRight(s, "0")
	s = strings.TrimRight(s, ".")
	if s == "" {
		return "0"
	}
	return s
}

// PostOffer verifies a Maker's ML-DSA-87 signature and publishes a live liquidity quote.
func (r *Registry) PostOffer(req *PostOfferRequest, currentHeight uint64) (*SwapOffer, error) {
	if req == nil || req.MakerSig == nil || req.MakerSig.Alg != pqcrypto.SigAlgMLDSA87 {
		return nil, errors.New("valid ML-DSA-87 maker_sig required")
	}
	side := strings.ToUpper(strings.TrimSpace(req.Side))
	if side != OfferSideSellQTP && side != OfferSideBuyQTP {
		return nil, fmt.Errorf("side must be %s or %s", OfferSideSellQTP, OfferSideBuyQTP)
	}
	asset := strings.ToUpper(strings.TrimSpace(req.CounterAsset))
	if !isValidOfferAsset(asset) {
		return nil, fmt.Errorf("unsupported counter_asset %q", req.CounterAsset)
	}
	chain := strings.TrimSpace(req.CounterChain)
	if chain == "" {
		chain = defaultChainForAsset(asset)
	}
	makerAddr := strings.TrimSpace(req.MakerAddress)
	if _, err := zkpool.ParseZKAddress(makerAddr); err != nil {
		return nil, fmt.Errorf("invalid maker_address: %w", err)
	}
	if len(strings.TrimSpace(req.MakerLabel)) > MaxMakerLabelLen {
		return nil, fmt.Errorf("maker_label exceeds %d chars", MaxMakerLabelLen)
	}
	if len(strings.TrimSpace(req.MakerCounterpartyAddr)) > MaxCounterAddrLen {
		return nil, fmt.Errorf("maker_counterparty_addr exceeds %d chars", MaxCounterAddrLen)
	}
	if _, err := parsePositivePrice(req.PricePerQTP); err != nil {
		return nil, err
	}
	if req.MinQTPAtomic == 0 || req.MaxQTPAtomic < req.MinQTPAtomic || req.AvailableQTPAtomic < req.MinQTPAtomic {
		return nil, errors.New("require 0 < min_qtp <= max_qtp and available_qtp >= min_qtp")
	}
	d := PostOfferDigest(req)
	if err := pqcrypto.VerifyMessage(req.MakerSig, CtxOfferPost, d[:]); err != nil {
		return nil, fmt.Errorf("invalid ML-DSA-87 maker signature: %w", err)
	}
	makerPK := pqcrypto.PubKeyHash(req.MakerSig)
	ttl := req.TTLBlocks
	if ttl == 0 {
		ttl = DefaultOfferTTLBlks
	}
	if ttl > 100_000 {
		ttl = 100_000
	}
	offerID := pqcrypto.HashDomain("pqpay.swap.offer.id.v1", makerPK[:], d[:])

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.offers[offerID]; exists {
		return nil, errors.New("duplicate offer_id (increment nonce to post a new offer)")
	}
	if len(r.offers) >= MaxOffers {
		// Evict expired/canceled/filled offers before rejecting.
		for id, o := range r.offers {
			if o.Status != OfferStatusOpen || currentHeight >= o.ExpiresHeight {
				delete(r.offers, id)
			}
		}
		if len(r.offers) >= MaxOffers {
			return nil, errors.New("orderbook capacity reached")
		}
	}

	offer := &SwapOffer{
		ID:                    offerID,
		Side:                  side,
		MakerPKHash:           makerPK,
		MakerAddress:          makerAddr,
		MakerCounterpartyAddr: strings.TrimSpace(req.MakerCounterpartyAddr),
		MakerLabel:            strings.TrimSpace(req.MakerLabel),
		CounterAsset:          asset,
		CounterChain:          chain,
		PricePerQTP:           strings.TrimSpace(req.PricePerQTP),
		MinQTPAtomic:          req.MinQTPAtomic,
		MaxQTPAtomic:          req.MaxQTPAtomic,
		AvailableQTPAtomic:    req.AvailableQTPAtomic,
		CreatedHeight:         currentHeight,
		ExpiresHeight:         currentHeight + ttl,
		Nonce:                 req.Nonce,
		Status:                OfferStatusOpen,
	}
	offer.refreshFormatted()
	r.offers[offerID] = offer
	cp := *offer
	return &cp, nil
}

// TakeOffer verifies a Taker's ML-DSA-87 fill request, atomically reserves liquidity from the offer,
// and creates a SwapOrderFill ready for Maker HTLC/XMR settlement.
func (r *Registry) TakeOffer(req *TakeOfferRequest, currentHeight uint64) (*SwapOrderFill, *SwapOffer, error) {
	if req == nil || req.TakerSig == nil || req.TakerSig.Alg != pqcrypto.SigAlgMLDSA87 {
		return nil, nil, errors.New("valid ML-DSA-87 taker_sig required")
	}
	if req.OfferID.IsZero() {
		return nil, nil, errors.New("offer_id required")
	}
	if req.HashLock.IsZero() {
		return nil, nil, errors.New("hash_lock (or XMR claim pubkey) required")
	}
	takerAddr := strings.TrimSpace(req.TakerAddress)
	if _, err := zkpool.ParseZKAddress(takerAddr); err != nil {
		return nil, nil, fmt.Errorf("invalid taker_address: %w", err)
	}
	if len(strings.TrimSpace(req.TakerCounterpartyAddr)) > MaxCounterAddrLen {
		return nil, nil, fmt.Errorf("taker_counterparty_addr exceeds %d chars", MaxCounterAddrLen)
	}
	invID := strings.TrimSpace(req.InvoiceID)
	if len(invID) > MaxInvoiceIDLen {
		return nil, nil, fmt.Errorf("invoice_id exceeds %d chars", MaxInvoiceIDLen)
	}
	recipCounter := strings.TrimSpace(req.RecipientCounterAddr)
	if len(recipCounter) > MaxCounterAddrLen {
		return nil, nil, fmt.Errorf("recipient_counter_addr exceeds %d chars", MaxCounterAddrLen)
	}
	d := TakeOfferDigest(req)
	if err := pqcrypto.VerifyMessage(req.TakerSig, CtxOfferTake, d[:]); err != nil {
		return nil, nil, fmt.Errorf("invalid ML-DSA-87 taker signature: %w", err)
	}
	takerPK := pqcrypto.PubKeyHash(req.TakerSig)

	r.mu.Lock()
	defer r.mu.Unlock()
	if req.ExpiresHeight > 0 && currentHeight > req.ExpiresHeight {
		return nil, nil, errors.New("exact-out intent quote expired")
	}
	offer, ok := r.offers[req.OfferID]
	if !ok {
		return nil, nil, errors.New("offer not found")
	}
	if offer.Status != OfferStatusOpen {
		return nil, nil, fmt.Errorf("offer is %s (must be OPEN)", offer.Status)
	}
	if currentHeight >= offer.ExpiresHeight {
		offer.Status = OfferStatusExpired
		return nil, nil, errors.New("offer has expired")
	}
	if ra := strings.ToUpper(strings.TrimSpace(req.RefundAsset)); ra != "" && ra != offer.CounterAsset {
		return nil, nil, fmt.Errorf("refund_asset %s must match invoice settlement asset %s", ra, offer.CounterAsset)
	}
	if invID != "" {
		normInv := strings.ToLower(invID)
		normRecip := strings.ToLower(recipCounter)
		for _, existing := range r.fills {
			if strings.ToLower(existing.InvoiceID) != normInv {
				continue
			}
			if existing.OfferID == offer.ID || (normRecip != "" && strings.ToLower(existing.RecipientCounterAddr) == normRecip) {
				return nil, nil, errors.New("duplicate exact-out invoice_id already reserved")
			}
		}
	}
	if req.QTPAmountAtomic < offer.MinQTPAtomic || req.QTPAmountAtomic > offer.MaxQTPAtomic {
		return nil, nil, fmt.Errorf("qtp_amount %s outside offer limits [%s, %s]",
			monetary.FormatQTP(req.QTPAmountAtomic), offer.MinQTP, offer.MaxQTP)
	}
	if req.QTPAmountAtomic > offer.AvailableQTPAtomic {
		return nil, nil, fmt.Errorf("qtp_amount %s exceeds remaining available liquidity %s",
			monetary.FormatQTP(req.QTPAmountAtomic), offer.AvailableQTP)
	}
	if len(r.fills) >= MaxOrderFills {
		return nil, nil, errors.New("order fill registry at capacity")
	}

	price, err := parsePositivePrice(offer.PricePerQTP)
	if err != nil {
		return nil, nil, err
	}
	exactOutStr := strings.TrimSpace(req.ExactOutAmount)
	exactOut := false
	counterAmt := formatCounterAmount(req.QTPAmountAtomic, price)
	refundAsset := ""
	if exactOutStr != "" {
		if offer.Side != OfferSideBuyQTP {
			return nil, nil, errors.New("exact-out merchant settlement requires a BUY_QTP offer")
		}
		wantOut, err := parsePositivePrice(exactOutStr)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid exact_out_amount: %w", err)
		}
		actualOut := (float64(req.QTPAmountAtomic) / float64(monetary.AtomicUnitsPerCoin)) * price
		if actualOut+1e-9 < wantOut {
			return nil, nil, fmt.Errorf("exact-out underpayment: %s QTP * %s = %.6f < required %s %s",
				monetary.FormatQTP(req.QTPAmountAtomic), offer.PricePerQTP, actualOut, exactOutStr, offer.CounterAsset)
		}
		exactOut = true
		counterAmt = exactOutStr
		refundAsset = offer.CounterAsset
	} else if invID != "" || recipCounter != "" {
		refundAsset = offer.CounterAsset
	}
	fillID := pqcrypto.HashDomain("pqpay.swap.fill.id.v1", offer.ID[:], takerPK[:], d[:])
	if _, exists := r.fills[fillID]; exists {
		return nil, nil, errors.New("duplicate fill_id")
	}

	offer.AvailableQTPAtomic -= req.QTPAmountAtomic
	offer.FillCount++
	if offer.AvailableQTPAtomic < offer.MinQTPAtomic {
		offer.Status = OfferStatusFilled
	}
	offer.refreshFormatted()

	fill := &SwapOrderFill{
		ID:                    fillID,
		OfferID:               offer.ID,
		Side:                  offer.Side,
		MakerPKHash:           offer.MakerPKHash,
		TakerPKHash:           takerPK,
		TakerAddress:          takerAddr,
		TakerCounterpartyAddr: strings.TrimSpace(req.TakerCounterpartyAddr),
		CounterAsset:          offer.CounterAsset,
		CounterChain:          offer.CounterChain,
		PricePerQTP:           offer.PricePerQTP,
		QTPAmountAtomic:       req.QTPAmountAtomic,
		QTPAmount:             monetary.FormatQTP(req.QTPAmountAtomic),
		CounterAmount:         counterAmt,
		HashLock:              req.HashLock,
		XMRRefundPub:          req.XMRRefundPub,
		CreatedHeight:         currentHeight,
		ExpiresHeight:         req.ExpiresHeight,
		Nonce:                 req.Nonce,
		Status:                FillStatusRequested,
		ExactOut:              exactOut,
		ExactOutAmount:        exactOutStr,
		InvoiceID:             invID,
		RecipientCounterAddr:  recipCounter,
		RefundAsset:           refundAsset,
	}
	r.fills[fillID] = fill

	fillCp := *fill
	offerCp := *offer
	return &fillCp, &offerCp, nil
}

// LinkFillSwap allows the Maker (verified via ML-DSA-87) to attach the live on-chain SwapID
// to an incoming SwapOrderFill so the Taker immediately sees the locked QTP swap in their wallet.
func (r *Registry) LinkFillSwap(req *LinkFillRequest) (*SwapOrderFill, error) {
	if req == nil || req.MakerSig == nil || req.MakerSig.Alg != pqcrypto.SigAlgMLDSA87 {
		return nil, errors.New("valid ML-DSA-87 maker_sig required")
	}
	if req.FillID.IsZero() || req.SwapID.IsZero() {
		return nil, errors.New("fill_id and swap_id required")
	}
	d := LinkFillDigest(req.FillID, req.SwapID)
	if err := pqcrypto.VerifyMessage(req.MakerSig, CtxOfferLink, d[:]); err != nil {
		return nil, fmt.Errorf("invalid ML-DSA-87 maker link signature: %w", err)
	}
	signerPK := pqcrypto.PubKeyHash(req.MakerSig)

	r.mu.Lock()
	defer r.mu.Unlock()
	fill, ok := r.fills[req.FillID]
	if !ok {
		return nil, errors.New("order fill not found")
	}
	if signerPK != fill.MakerPKHash && signerPK != fill.TakerPKHash {
		return nil, errors.New("only the order maker or taker can link a swap_id")
	}
	sw, exists := r.swaps[req.SwapID]
	if !exists {
		return nil, errors.New("referenced swap_id does not exist")
	}
	if sw.QTPAmountAtomic != fill.QTPAmountAtomic || sw.HashLock != fill.HashLock {
		return nil, errors.New("swap_id amount or hash_lock does not match order fill")
	}
	fill.SwapID = req.SwapID
	if sw.Status == StatusClaimed || sw.Status == StatusEscrowClaimed {
		fill.Status = FillStatusCompleted
	} else {
		fill.Status = FillStatusLocked
	}
	cp := *fill
	return &cp, nil
}

// CancelOffer verifies the Maker's ML-DSA-87 signature and cancels an OPEN offer.
func (r *Registry) CancelOffer(req *CancelOfferRequest) (*SwapOffer, error) {
	if req == nil || req.MakerSig == nil || req.MakerSig.Alg != pqcrypto.SigAlgMLDSA87 {
		return nil, errors.New("valid ML-DSA-87 maker_sig required")
	}
	if req.OfferID.IsZero() {
		return nil, errors.New("offer_id required")
	}
	d := CancelOfferDigest(req.OfferID)
	if err := pqcrypto.VerifyMessage(req.MakerSig, CtxOfferCancel, d[:]); err != nil {
		return nil, fmt.Errorf("invalid ML-DSA-87 cancel signature: %w", err)
	}
	signerPK := pqcrypto.PubKeyHash(req.MakerSig)

	r.mu.Lock()
	defer r.mu.Unlock()
	offer, ok := r.offers[req.OfferID]
	if !ok {
		return nil, errors.New("offer not found")
	}
	if offer.MakerPKHash != signerPK {
		return nil, errors.New("only the original maker can cancel this offer")
	}
	offer.Status = OfferStatusCanceled
	cp := *offer
	return &cp, nil
}

// ListOffers returns orderbook offers filtered by optional counterAsset and side,
// automatically tagging expired quotes and sorting OPEN offers by best price first.
func (r *Registry) ListOffers(currentHeight uint64, assetFilter, sideFilter string) []*SwapOffer {
	assetFilter = strings.ToUpper(strings.TrimSpace(assetFilter))
	sideFilter = strings.ToUpper(strings.TrimSpace(sideFilter))

	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*SwapOffer, 0, len(r.offers))
	for _, o := range r.offers {
		if assetFilter != "" && o.CounterAsset != assetFilter {
			continue
		}
		if sideFilter != "" && o.Side != sideFilter {
			continue
		}
		cp := *o
		if cp.Status == OfferStatusOpen && currentHeight >= cp.ExpiresHeight {
			cp.Status = OfferStatusExpired
		}
		cp.refreshFormatted()
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Status != out[j].Status {
			if out[i].Status == OfferStatusOpen {
				return true
			}
			if out[j].Status == OfferStatusOpen {
				return false
			}
			return out[i].Status < out[j].Status
		}
		pi, _ := parsePositivePrice(out[i].PricePerQTP)
		pj, _ := parsePositivePrice(out[j].PricePerQTP)
		if out[i].Side == OfferSideSellQTP && out[j].Side == OfferSideSellQTP && pi != pj {
			return pi < pj // Cheapest QTP seller first for buyers!
		}
		if out[i].Side == OfferSideBuyQTP && out[j].Side == OfferSideBuyQTP && pi != pj {
			return pi > pj // Highest QTP bidder first for sellers!
		}
		return out[i].CreatedHeight > out[j].CreatedHeight
	})
	return out
}

// ListFills returns orderbook fills filtered by optional offerID and/or participantPKHash,
// dynamically reflecting COMPLETED status if the linked swap has been claimed.
func (r *Registry) ListFills(offerID, participantPK pqcrypto.Hash) []*SwapOrderFill {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*SwapOrderFill, 0, len(r.fills))
	for _, f := range r.fills {
		if !offerID.IsZero() && f.OfferID != offerID {
			continue
		}
		if !participantPK.IsZero() && f.MakerPKHash != participantPK && f.TakerPKHash != participantPK {
			continue
		}
		cp := *f
		if !cp.SwapID.IsZero() {
			if sw, ok := r.swaps[cp.SwapID]; ok && (sw.Status == StatusClaimed || sw.Status == StatusEscrowClaimed) {
				cp.Status = FillStatusCompleted
			}
		}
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

// ExactOutQuote summarizes a ceiling-rounded Exact-Out merchant settlement route over live
// non-custodial P2P BUY_QTP liquidity without short-change risk.
type ExactOutQuote struct {
	Asset                 string     `json:"asset"`
	ExactOutAmount        float64    `json:"exact_out_amount,omitempty"`
	BestOffer             *SwapOffer `json:"best_offer,omitempty"`
	EffectiveRate         float64    `json:"effective_rate"`
	NeededQTPAtomic       uint64     `json:"needed_qtp_atomic"`
	ExactFit              bool       `json:"exact_fit"`
	MinQTPWarning         bool       `json:"min_qtp_warning"`
	InsufficientLiquidity bool       `json:"insufficient_liquidity"`
	SpreadBps             uint64     `json:"spread_bps"`
	SpreadWarning         bool       `json:"spread_warning"`
	QuoteExpiresHeight    uint64     `json:"quote_expires_height"`
	QuoteTTLSeconds       uint64     `json:"quote_ttl_seconds"`
	RefundAsset           string     `json:"refund_asset"`
	RefundPolicy          string     `json:"refund_policy"`
	OpenOffersCount       int        `json:"open_offers_count"`
}

func ceilQTPAtomic(targetOut, ratePerQTP float64) uint64 {
	if !(targetOut > 0) || !(ratePerQTP > 0) || math.IsInf(targetOut, 0) || math.IsInf(ratePerQTP, 0) {
		return 0
	}
	raw := (targetOut / ratePerQTP) * float64(monetary.AtomicUnitsPerCoin)
	if math.IsNaN(raw) || math.IsInf(raw, 0) {
		return 0
	}
	ceiled := math.Ceil(raw - 1e-6)
	if ceiled < 1 {
		ceiled = 1
	}
	if ceiled >= float64(uint64(1)<<56) {
		return 0
	}
	n := uint64(ceiled)
	for step := 0; step < 16 && n < stark.MaxShieldedValue && (float64(n)/float64(monetary.AtomicUnitsPerCoin))*ratePerQTP+1e-9 < targetOut; step++ {
		n++
	}
	return n
}

// QuoteExactOut finds the best open BUY_QTP solver offer for `asset` capable of delivering `exactOutAmount`,
// preferring size-compatible liquidity and computing ceiling QTP input, 60s expiry, and spread warnings.
func (r *Registry) QuoteExactOut(currentHeight uint64, asset string, exactOutAmount float64, refRatePerQTP float64) *ExactOutQuote {
	normAsset := strings.ToUpper(strings.TrimSpace(asset))
	q := &ExactOutQuote{
		Asset:              normAsset,
		ExactOutAmount:     exactOutAmount,
		QuoteExpiresHeight: currentHeight + DefaultIntentQuoteTTLBlocks,
		QuoteTTLSeconds:    60,
		RefundAsset:        normAsset,
		RefundPolicy:       "REFUND_IN_INVOICE_ASSET",
	}

	type offerCand struct {
		offer *SwapOffer
		price float64
	}
	var allOpen []offerCand

	r.mu.RLock()
	for _, o := range r.offers {
		if o == nil || o.Status != OfferStatusOpen || o.Side != OfferSideBuyQTP || o.CounterAsset != normAsset {
			continue
		}
		if o.AvailableQTPAtomic == 0 || currentHeight >= o.ExpiresHeight {
			continue
		}
		p, err := parsePositivePrice(o.PricePerQTP)
		if err != nil {
			continue
		}
		allOpen = append(allOpen, offerCand{offer: o, price: p})
	}
	r.mu.RUnlock()

	q.OpenOffersCount = len(allOpen)
	if len(allOpen) == 0 {
		if refRatePerQTP > 0 {
			q.EffectiveRate = refRatePerQTP
			if exactOutAmount > 0 {
				q.NeededQTPAtomic = ceilQTPAtomic(exactOutAmount, refRatePerQTP)
			}
		}
		return q
	}

	sort.Slice(allOpen, func(i, j int) bool {
		if allOpen[i].price != allOpen[j].price {
			return allOpen[i].price > allOpen[j].price
		}
		if allOpen[i].offer.AvailableQTPAtomic != allOpen[j].offer.AvailableQTPAtomic {
			return allOpen[i].offer.AvailableQTPAtomic > allOpen[j].offer.AvailableQTPAtomic
		}
		return allOpen[i].offer.ID.Hex() < allOpen[j].offer.ID.Hex()
	})

	var chosen *offerCand
	var chosenNeed uint64
	if exactOutAmount > 0 {
		for i := range allOpen {
			c := &allOpen[i]
			need := ceilQTPAtomic(exactOutAmount, c.price)
			if need >= c.offer.MinQTPAtomic && need <= c.offer.MaxQTPAtomic && need <= c.offer.AvailableQTPAtomic {
				chosen = c
				chosenNeed = need
				q.ExactFit = true
				break
			}
		}
	}
	if chosen == nil {
		chosen = &allOpen[0]
		if exactOutAmount > 0 {
			chosenNeed = ceilQTPAtomic(exactOutAmount, chosen.price)
			q.MinQTPWarning = chosenNeed < chosen.offer.MinQTPAtomic
			q.InsufficientLiquidity = chosenNeed > chosen.offer.AvailableQTPAtomic
		}
	}

	cp := *chosen.offer
	cp.refreshFormatted()
	q.BestOffer = &cp
	q.EffectiveRate = chosen.price
	q.NeededQTPAtomic = chosenNeed

	ref := refRatePerQTP
	if ref <= 0 {
		ref = allOpen[0].price
	}
	if ref > 0 && q.EffectiveRate > 0 && ref > q.EffectiveRate {
		q.SpreadBps = uint64(math.Round(((ref - q.EffectiveRate) / ref) * 10_000.0))
		q.SpreadWarning = q.SpreadBps > MaxSafeSpreadBps
	}
	return q
}

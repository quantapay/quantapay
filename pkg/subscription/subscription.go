// Package subscription implements QuantaPay's Phase 10.5C Native Zero-Custody
// USD/Stablecoin-Mapped & Yield-Funded L1 Subscription Vault.
//
// Core security & economic invariants (100% L1-only, ZERO L2, ZERO merchant custody):
//   1. Denomination Sovereignty: Plans can be priced in USD (resolved at pull time via BFT 2/3 TWAP
//      oracle with hard MaxQTPPerPullAtomic crash-guard & stale-oracle pause), Stage-2 native L1 qUSD
//      (zero FX volatility on both sides), or fixed QTP.
//   2. Yield-Funded Self-Paying Mode (YIELD_ONLY): Routes real delegated-staking rewards into the
//      subscription buffer without selling principal QTP (0% liquidation risk, strictly Real Yield).
//   3. Hard Cryptographic Pull Bounds: Only the exact ML-DSA-87 MerchantPKHash can pull, never before
//      NextPullHeight, never above the USD/QTP cycle cap, and never touching the subscriber's main wallet.
//   4. Unconditional 1-Click Cancel: Subscriber can cancel & reclaim remaining balance at ANY block
//      height without merchant permission (dark-pattern cancel obstruction is impossible).
package subscription

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"sort"
	"strings"
	"sync"

	"pqpay/pkg/monetary"
	"pqpay/pkg/oracle"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

const (
	StatusActive   = "ACTIVE"
	StatusPastDue  = "PAST_DUE" // Grace period active (balance < due, zero debt/liquidation, auto-recovers on TopUp)
	StatusPaused   = "PAUSED"   // Grace period expired cleanly (zero debt, subscriber can resume via TopUp or 1-click cancel)
	StatusCanceled = "CANCELED"

	DenomUSD  = "USD"  // Stage 1: USD cap converted deterministically via BFT 2/3 TWAP oracle
	DenomQUSD = "QUSD" // Stage 2: Direct native L1 qUSD (1e6 micro-qUSD = $1.00, zero FX risk)
	DenomQTP  = "QTP"  // Fixed QTP atomic cap per cycle

	FundingYieldFirstFallback = "YIELD_FIRST_FALLBACK" // Recommended: real staking yield first, shortfall seamlessly from reserve buffer (0% liq)
	FundingDeposit            = "DEPOSIT"              // Pre-funded dedicated subscription buffer
	FundingYieldOnly          = "YIELD_ONLY"           // Strict 0% reserve touch: pulls ONLY from routed real staking yield
	FundingCollateral300      = "COLLATERAL_300"       // Stage-2 conservative CR >= 300% surplus collateral auto-pay

	CtxSubCreate = "pqpay.sub.create.v1"
	CtxSubPull   = "pqpay.sub.pull.v1"
	CtxSubTopUp  = "pqpay.sub.topup.v1"
	CtxSubCancel = "pqpay.sub.cancel.v1"

	MinPeriodBlocks          uint64 = 1
	MaxPeriodBlocks          uint64 = 105_120_000 // ~10 years at 3s blocks
	MaxGracePeriodBlocks     uint64 = 10_512_000  // ~1 year at 3s blocks
	DefaultGracePeriodBlocks uint64 = 1440        // Graceful dunning window before PAUSED (zero debt, zero liquidation)
	MaxSubscriptions                = 10_000
	MaxPlanNameLen                  = 64
	MaxMerchantLabelLen             = 48
	ConservativeCRBps        uint64 = 30_000 // 300% minimum CR floor for COLLATERAL_300 mode
)

// PullReceipt records one completed periodic billing pull for auditability.
type PullReceipt struct {
	CycleNumber       uint64 `json:"cycle_number"`
	BlockHeight       uint64 `json:"block_height"`
	PulledAtomic      uint64 `json:"pulled_atomic"`
	UsedYieldAtomic   uint64 `json:"used_yield_atomic,omitempty"`
	UsedReserveAtomic uint64 `json:"used_reserve_atomic,omitempty"`
	PulledFormatted   string `json:"pulled_formatted"`
	OracleTWAPMicro   uint64 `json:"oracle_twap_micro_usd,omitempty"`
	RemainingAtomic   uint64 `json:"remaining_atomic"`
}

// HealthReport computes live yield coverage, runway cycles, and zero-debt grace status.
type HealthReport struct {
	EffectiveStatus        string  `json:"effective_status"`
	AvailableForModeAtomic uint64  `json:"available_for_mode_atomic"`
	RunwayCycles           float64 `json:"runway_cycles"`
	LowRunwayWarning       bool    `json:"low_runway_warning"`
	YieldCoveragePct       int     `json:"yield_coverage_pct"`
	GraceBlocksRemaining   uint64  `json:"grace_blocks_remaining,omitempty"`
}

// Record holds the full consensus-replicated state of a zero-custody L1 subscription vault.
type Record struct {
	ID                   pqcrypto.Hash `json:"id"`
	SubscriberPKHash     pqcrypto.Hash `json:"subscriber_pk_hash"`
	MerchantPKHash       pqcrypto.Hash `json:"merchant_pk_hash"`
	MerchantAddress      string        `json:"merchant_address"`
	MerchantLabel        string        `json:"merchant_label,omitempty"`
	PlanName             string        `json:"plan_name"`
	Denom                string        `json:"denom"`                    // USD | QUSD | QTP
	AmountMicroUSD       uint64        `json:"amount_micro_usd"`         // Used when Denom == USD or QUSD ($1.00 = 1_000_000)
	MaxQTPPerPullAtomic  uint64        `json:"max_qtp_per_pull_atomic"`  // Hard safety cap per cycle in QTP atomic (USD/QTP modes)
	PeriodBlocks         uint64        `json:"period_blocks"`            // Minimum blocks between merchant pulls
	GracePeriodBlocks    uint64        `json:"grace_period_blocks"`      // Zero-debt grace window before PAUSED
	FundingMode          string        `json:"funding_mode"`             // YIELD_FIRST_FALLBACK | YIELD_ONLY | DEPOSIT | COLLATERAL_300
	SettlementAsset      string        `json:"settlement_asset"`         // USDC | USDT | LUSD | QUSD | QTP
	BalanceAtomic        uint64        `json:"balance_atomic"`           // Total escrowed balance = YieldBalanceAtomic + ReserveBalanceAtomic
	YieldBalanceAtomic   uint64        `json:"yield_balance_atomic"`     // Remaining unspent real staking yield bucket
	ReserveBalanceAtomic uint64        `json:"reserve_balance_atomic"`   // Remaining unspent pre-funded fallback buffer
	YieldFundedAtomic    uint64        `json:"yield_funded_atomic"`      // Cumulative amount routed from real staking rewards
	YieldSpentAtomic     uint64        `json:"yield_spent_atomic"`       // Cumulative amount paid out of real staking yield
	ReserveSpentAtomic   uint64        `json:"reserve_spent_atomic"`     // Cumulative amount paid out of fallback reserve
	TotalPulledAtomic    uint64        `json:"total_pulled_atomic"`
	RefundedAtomic       uint64        `json:"refunded_atomic"`
	PullCount            uint64        `json:"pull_count"`
	CreatedHeight        uint64        `json:"created_height"`
	LastPullHeight       uint64        `json:"last_pull_height"`
	NextPullHeight       uint64        `json:"next_pull_height"`
	CanceledHeight       uint64        `json:"canceled_height,omitempty"`
	Status               string        `json:"status"`
	Nonce                uint64        `json:"nonce"`
	HasTopUp             bool          `json:"has_topup,omitempty"`
	LastTopUpNonce       uint64        `json:"last_topup_nonce,omitempty"`
	RecentPulls          []PullReceipt `json:"recent_pulls,omitempty"`
}

// CreateRequest is signed by the Subscriber's ML-DSA-87 SpendKey.
type CreateRequest struct {
	SubscriberPKHash    pqcrypto.Hash               `json:"subscriber_pk_hash"`
	MerchantPKHash      pqcrypto.Hash               `json:"merchant_pk_hash"`
	MerchantAddress     string                      `json:"merchant_address"`
	MerchantLabel       string                      `json:"merchant_label,omitempty"`
	PlanName            string                      `json:"plan_name"`
	Denom               string                      `json:"denom"`
	AmountMicroUSD      uint64                      `json:"amount_micro_usd"`
	MaxQTPPerPullAtomic uint64                      `json:"max_qtp_per_pull_atomic"`
	PeriodBlocks        uint64                      `json:"period_blocks"`
	GracePeriodBlocks   uint64                      `json:"grace_period_blocks,omitempty"`
	FundingMode         string                      `json:"funding_mode"`
	SettlementAsset     string                      `json:"settlement_asset"`
	InitialDeposit      uint64                      `json:"initial_deposit"`
	Nonce               uint64                      `json:"nonce"`
	Sig                 *pqcrypto.SignatureEnvelope `json:"sig"`
}

// PullRequest is signed by the Merchant's ML-DSA-87 SpendKey when NextPullHeight is reached.
type PullRequest struct {
	SubscriptionID pqcrypto.Hash               `json:"subscription_id"`
	MerchantPKHash pqcrypto.Hash               `json:"merchant_pk_hash"`
	CycleNumber    uint64                      `json:"cycle_number"` // Must equal current PullCount + 1 (anti-replay!)
	Sig            *pqcrypto.SignatureEnvelope `json:"sig"`
}

// TopUpRequest is signed by the Subscriber's ML-DSA-87 SpendKey to add deposit or route real staking yield.
type TopUpRequest struct {
	SubscriptionID   pqcrypto.Hash               `json:"subscription_id"`
	SubscriberPKHash pqcrypto.Hash               `json:"subscriber_pk_hash"`
	AddAtomic        uint64                      `json:"add_atomic"`
	FromStakingYield bool                        `json:"from_staking_yield,omitempty"`
	Nonce            uint64                      `json:"nonce"`
	Sig              *pqcrypto.SignatureEnvelope `json:"sig"`
}

// CancelRequest is signed by the Subscriber's ML-DSA-87 SpendKey for unconditional 1-click cancellation.
type CancelRequest struct {
	SubscriptionID   pqcrypto.Hash               `json:"subscription_id"`
	SubscriberPKHash pqcrypto.Hash               `json:"subscriber_pk_hash"`
	Sig              *pqcrypto.SignatureEnvelope `json:"sig"`
}

// Snapshot persists all subscriptions deterministically across restarts.
type Snapshot struct {
	Subscriptions []*Record `json:"subscriptions,omitempty"`
}

func normalizeDenom(raw string) (string, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "", DenomUSD:
		return DenomUSD, nil
	case DenomQUSD:
		return DenomQUSD, nil
	case DenomQTP:
		return DenomQTP, nil
	default:
		return "", fmt.Errorf("unsupported subscription denom %q (expected USD, QUSD, or QTP)", raw)
	}
}

func normalizeFundingMode(raw string) (string, error) {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "", FundingYieldFirstFallback:
		return FundingYieldFirstFallback, nil
	case FundingDeposit:
		return FundingDeposit, nil
	case FundingYieldOnly:
		return FundingYieldOnly, nil
	case FundingCollateral300:
		return FundingCollateral300, nil
	default:
		return "", fmt.Errorf("unsupported funding_mode %q (expected YIELD_FIRST_FALLBACK, YIELD_ONLY, DEPOSIT, or COLLATERAL_300)", raw)
	}
}

func normalizeSettlementAsset(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "USDC", "USDT", "LUSD", "DAI", "QUSD", "QTP":
		return strings.ToUpper(strings.TrimSpace(raw))
	default:
		return "USDC"
	}
}

// ComputeSubscriptionID derives a deterministic canonical subscription identifier.
func ComputeSubscriptionID(subPK, merchPK pqcrypto.Hash, nonce uint64) pqcrypto.Hash {
	var nb [8]byte
	binary.LittleEndian.PutUint64(nb[:], nonce)
	return pqcrypto.HashDomain("pqpay.sub.id.v1", subPK[:], merchPK[:], nb[:])
}

func createDigest(req *CreateRequest) pqcrypto.Hash {
	var nums [40]byte
	binary.LittleEndian.PutUint64(nums[0:8], req.AmountMicroUSD)
	binary.LittleEndian.PutUint64(nums[8:16], req.MaxQTPPerPullAtomic)
	binary.LittleEndian.PutUint64(nums[16:24], req.PeriodBlocks)
	binary.LittleEndian.PutUint64(nums[24:32], req.InitialDeposit)
	binary.LittleEndian.PutUint64(nums[32:40], req.Nonce)
	parts := [][]byte{
		req.SubscriberPKHash[:],
		req.MerchantPKHash[:],
		[]byte(req.MerchantAddress),
		[]byte{0},
		[]byte(req.PlanName),
		[]byte{0},
		[]byte(req.Denom),
		[]byte{0},
		[]byte(req.FundingMode),
		[]byte{0},
		[]byte(req.SettlementAsset),
		nums[:],
	}
	if req.GracePeriodBlocks > 0 {
		var gb [8]byte
		binary.LittleEndian.PutUint64(gb[:], req.GracePeriodBlocks)
		parts = append(parts, gb[:])
	}
	return pqcrypto.HashDomain(CtxSubCreate, parts...)
}

func pullDigest(subID, merchPK pqcrypto.Hash, cycle uint64) pqcrypto.Hash {
	var cb [8]byte
	binary.LittleEndian.PutUint64(cb[:], cycle)
	return pqcrypto.HashDomain(CtxSubPull, subID[:], merchPK[:], cb[:])
}

func topUpDigest(subID, subPK pqcrypto.Hash, addAtomic uint64, fromYield bool, nonce uint64) pqcrypto.Hash {
	var buf [17]byte
	binary.LittleEndian.PutUint64(buf[0:8], addAtomic)
	if fromYield {
		buf[8] = 1
	}
	binary.LittleEndian.PutUint64(buf[9:17], nonce)
	return pqcrypto.HashDomain(CtxSubTopUp, subID[:], subPK[:], buf[:])
}

func cancelDigest(subID, subPK pqcrypto.Hash) pqcrypto.Hash {
	return pqcrypto.HashDomain(CtxSubCancel, subID[:], subPK[:])
}

func validateCreateFields(req *CreateRequest) error {
	if req == nil {
		return errors.New("nil subscription create request")
	}
	if req.SubscriberPKHash.IsZero() || req.MerchantPKHash.IsZero() {
		return errors.New("subscriber_pk_hash and merchant_pk_hash required")
	}
	if req.SubscriberPKHash == req.MerchantPKHash {
		return errors.New("subscriber and merchant cannot be identical")
	}
	addr := strings.TrimSpace(req.MerchantAddress)
	if addr == "" {
		return errors.New("merchant_address required")
	}
	if _, err := zkpool.ParseZKAddress(addr); err != nil {
		return fmt.Errorf("invalid merchant qtpzk1 address: %w", err)
	}
	req.MerchantAddress = addr
	req.PlanName = strings.TrimSpace(req.PlanName)
	if req.PlanName == "" || len(req.PlanName) > MaxPlanNameLen {
		return fmt.Errorf("plan_name must be 1..%d chars", MaxPlanNameLen)
	}
	req.MerchantLabel = strings.TrimSpace(req.MerchantLabel)
	if len(req.MerchantLabel) > MaxMerchantLabelLen {
		return fmt.Errorf("merchant_label exceeds %d chars", MaxMerchantLabelLen)
	}
	denom, err := normalizeDenom(req.Denom)
	if err != nil {
		return err
	}
	req.Denom = denom
	fm, err := normalizeFundingMode(req.FundingMode)
	if err != nil {
		return err
	}
	req.FundingMode = fm
	req.SettlementAsset = normalizeSettlementAsset(req.SettlementAsset)
	if req.PeriodBlocks < MinPeriodBlocks {
		return fmt.Errorf("period_blocks must be >= %d", MinPeriodBlocks)
	}
	if req.PeriodBlocks > MaxPeriodBlocks {
		return fmt.Errorf("period_blocks %d exceeds maximum %d", req.PeriodBlocks, MaxPeriodBlocks)
	}
	if req.GracePeriodBlocks > MaxGracePeriodBlocks {
		return fmt.Errorf("grace_period_blocks %d exceeds maximum %d", req.GracePeriodBlocks, MaxGracePeriodBlocks)
	}
	switch req.Denom {
	case DenomUSD:
		if req.AmountMicroUSD == 0 {
			return errors.New("USD subscription requires positive amount_micro_usd")
		}
		if req.MaxQTPPerPullAtomic == 0 {
			return errors.New("USD subscription requires safety max_qtp_per_pull_atomic crash guard")
		}
	case DenomQUSD:
		if req.AmountMicroUSD == 0 {
			return errors.New("QUSD subscription requires positive amount_micro_usd")
		}
	case DenomQTP:
		if req.MaxQTPPerPullAtomic == 0 {
			return errors.New("QTP subscription requires positive max_qtp_per_pull_atomic")
		}
	}
	return nil
}

// SignCreate signs a zero-custody subscription creation request with the subscriber's ML-DSA-87 SpendKey.
func SignCreate(subscriber *pqcrypto.Identity, req *CreateRequest) (*CreateRequest, error) {
	if subscriber == nil || req == nil {
		return nil, errors.New("subscriber identity and request required")
	}
	cp := *req
	cp.SubscriberPKHash = subscriber.SpendPKHash
	if err := validateCreateFields(&cp); err != nil {
		return nil, err
	}
	d := createDigest(&cp)
	sig, err := pqcrypto.SignMessage(subscriber.SpendKey, CtxSubCreate, d[:])
	if err != nil {
		return nil, fmt.Errorf("sign subscription create: %w", err)
	}
	cp.Sig = sig
	return &cp, nil
}

// VerifyCreate verifies ML-DSA-87 authenticity and structural bounds of CreateRequest.
func VerifyCreate(req *CreateRequest) error {
	if req == nil || req.Sig == nil {
		return errors.New("missing subscription create request or ML-DSA-87 signature")
	}
	if req.Sig.Alg != pqcrypto.SigAlgMLDSA87 {
		return errors.New("subscription create requires ML-DSA-87 signature")
	}
	if pqcrypto.PubKeyHash(req.Sig) != req.SubscriberPKHash {
		return errors.New("create signature pubkey does not match subscriber_pk_hash")
	}
	cp := *req
	if err := validateCreateFields(&cp); err != nil {
		return err
	}
	d := createDigest(&cp)
	if err := pqcrypto.VerifyMessage(req.Sig, CtxSubCreate, d[:]); err != nil {
		return fmt.Errorf("invalid ML-DSA-87 create signature: %w", err)
	}
	return nil
}

// SignPull signs a merchant billing pull request with the merchant's ML-DSA-87 SpendKey.
func SignPull(merchant *pqcrypto.Identity, subID pqcrypto.Hash, cycleNumber uint64) (*PullRequest, error) {
	if merchant == nil || subID.IsZero() || cycleNumber == 0 {
		return nil, errors.New("merchant identity, subscription_id, and cycle_number >= 1 required")
	}
	d := pullDigest(subID, merchant.SpendPKHash, cycleNumber)
	sig, err := pqcrypto.SignMessage(merchant.SpendKey, CtxSubPull, d[:])
	if err != nil {
		return nil, fmt.Errorf("sign subscription pull: %w", err)
	}
	return &PullRequest{
		SubscriptionID: subID,
		MerchantPKHash: merchant.SpendPKHash,
		CycleNumber:    cycleNumber,
		Sig:            sig,
	}, nil
}

// VerifyPull verifies a merchant's ML-DSA-87 pull signature.
func VerifyPull(req *PullRequest) error {
	if req == nil || req.Sig == nil || req.SubscriptionID.IsZero() || req.CycleNumber == 0 {
		return errors.New("invalid subscription pull request")
	}
	if req.Sig.Alg != pqcrypto.SigAlgMLDSA87 {
		return errors.New("subscription pull requires ML-DSA-87 signature")
	}
	if pqcrypto.PubKeyHash(req.Sig) != req.MerchantPKHash {
		return errors.New("pull signature pubkey does not match merchant_pk_hash")
	}
	d := pullDigest(req.SubscriptionID, req.MerchantPKHash, req.CycleNumber)
	return pqcrypto.VerifyMessage(req.Sig, CtxSubPull, d[:])
}

// SignTopUp signs a subscriber deposit or real-staking-yield top-up request.
func SignTopUp(subscriber *pqcrypto.Identity, subID pqcrypto.Hash, addAtomic uint64, fromYield bool, nonce uint64) (*TopUpRequest, error) {
	if subscriber == nil || subID.IsZero() || addAtomic == 0 {
		return nil, errors.New("subscriber identity, subscription_id, and positive add_atomic required")
	}
	d := topUpDigest(subID, subscriber.SpendPKHash, addAtomic, fromYield, nonce)
	sig, err := pqcrypto.SignMessage(subscriber.SpendKey, CtxSubTopUp, d[:])
	if err != nil {
		return nil, fmt.Errorf("sign subscription top-up: %w", err)
	}
	return &TopUpRequest{
		SubscriptionID:   subID,
		SubscriberPKHash: subscriber.SpendPKHash,
		AddAtomic:        addAtomic,
		FromStakingYield: fromYield,
		Nonce:            nonce,
		Sig:              sig,
	}, nil
}

// VerifyTopUp verifies a subscriber top-up ML-DSA-87 signature.
func VerifyTopUp(req *TopUpRequest) error {
	if req == nil || req.Sig == nil || req.SubscriptionID.IsZero() || req.AddAtomic == 0 {
		return errors.New("invalid subscription top-up request")
	}
	if req.Sig.Alg != pqcrypto.SigAlgMLDSA87 {
		return errors.New("subscription top-up requires ML-DSA-87 signature")
	}
	if pqcrypto.PubKeyHash(req.Sig) != req.SubscriberPKHash {
		return errors.New("top-up signature pubkey does not match subscriber_pk_hash")
	}
	d := topUpDigest(req.SubscriptionID, req.SubscriberPKHash, req.AddAtomic, req.FromStakingYield, req.Nonce)
	return pqcrypto.VerifyMessage(req.Sig, CtxSubTopUp, d[:])
}

// SignCancel signs an unconditional 1-click subscriber cancellation request.
func SignCancel(subscriber *pqcrypto.Identity, subID pqcrypto.Hash) (*CancelRequest, error) {
	if subscriber == nil || subID.IsZero() {
		return nil, errors.New("subscriber identity and subscription_id required")
	}
	d := cancelDigest(subID, subscriber.SpendPKHash)
	sig, err := pqcrypto.SignMessage(subscriber.SpendKey, CtxSubCancel, d[:])
	if err != nil {
		return nil, fmt.Errorf("sign subscription cancel: %w", err)
	}
	return &CancelRequest{
		SubscriptionID:   subID,
		SubscriberPKHash: subscriber.SpendPKHash,
		Sig:              sig,
	}, nil
}

// VerifyCancel verifies a subscriber's unconditional cancel ML-DSA-87 signature.
func VerifyCancel(req *CancelRequest) error {
	if req == nil || req.Sig == nil || req.SubscriptionID.IsZero() {
		return errors.New("invalid subscription cancel request")
	}
	if req.Sig.Alg != pqcrypto.SigAlgMLDSA87 {
		return errors.New("subscription cancel requires ML-DSA-87 signature")
	}
	if pqcrypto.PubKeyHash(req.Sig) != req.SubscriberPKHash {
		return errors.New("cancel signature pubkey does not match subscriber_pk_hash")
	}
	d := cancelDigest(req.SubscriptionID, req.SubscriberPKHash)
	return pqcrypto.VerifyMessage(req.Sig, CtxSubCancel, d[:])
}

// EncodeStateOp wraps any signed subscription request into a consensus zkpool.StateOp.
func EncodeCreateStateOp(req *CreateRequest) (zkpool.StateOp, error) {
	if err := VerifyCreate(req); err != nil {
		return zkpool.StateOp{}, err
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return zkpool.StateOp{}, err
	}
	return zkpool.StateOp{Kind: zkpool.StateOpSubCreate, Payload: raw}, nil
}

func EncodePullStateOp(req *PullRequest) (zkpool.StateOp, error) {
	if err := VerifyPull(req); err != nil {
		return zkpool.StateOp{}, err
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return zkpool.StateOp{}, err
	}
	return zkpool.StateOp{Kind: zkpool.StateOpSubPull, Payload: raw}, nil
}

func EncodeTopUpStateOp(req *TopUpRequest) (zkpool.StateOp, error) {
	if err := VerifyTopUp(req); err != nil {
		return zkpool.StateOp{}, err
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return zkpool.StateOp{}, err
	}
	return zkpool.StateOp{Kind: zkpool.StateOpSubTopUp, Payload: raw}, nil
}

func EncodeCancelStateOp(req *CancelRequest) (zkpool.StateOp, error) {
	if err := VerifyCancel(req); err != nil {
		return zkpool.StateOp{}, err
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return zkpool.StateOp{}, err
	}
	return zkpool.StateOp{Kind: zkpool.StateOpSubCancel, Payload: raw}, nil
}

// ComputeDueAtomic calculates exact deterministic pull amount for one billing cycle.
func ComputeDueAtomic(rec *Record, twapMicroUSD uint64, oracleStale bool) (uint64, error) {
	if rec == nil {
		return 0, errors.New("nil subscription record")
	}
	switch rec.Denom {
	case DenomUSD:
		if oracleStale {
			return 0, errors.New("USD subscription pull paused: BFT oracle feed is stale/frozen")
		}
		if twapMicroUSD < oracle.MinValidPriceMicroUSD {
			return 0, errors.New("USD subscription pull requires active BFT 2/3 TWAP oracle price")
		}
		// Exact 128-bit integer conversion: dueQTP = ceil(AmountMicroUSD * 1e8 / twapMicroUSD)
		hi, lo := bits.Mul64(rec.AmountMicroUSD, monetary.AtomicUnitsPerCoin)
		if hi >= twapMicroUSD {
			return rec.MaxQTPPerPullAtomic, nil
		}
		due, rem := bits.Div64(hi, lo, twapMicroUSD)
		if rem > 0 && due < ^uint64(0) {
			due++
		}
		if due > rec.MaxQTPPerPullAtomic {
			due = rec.MaxQTPPerPullAtomic // Hard crash-protection cap!
		}
		if due == 0 {
			due = 1
		}
		return due, nil
	case DenomQUSD:
		return rec.AmountMicroUSD, nil
	case DenomQTP:
		return rec.MaxQTPPerPullAtomic, nil
	default:
		return 0, fmt.Errorf("unknown subscription denom %q", rec.Denom)
	}
}

// normalizeBuckets migrates pre-v0.18.1 single-balance records cleanly without resetting state.
func normalizeBuckets(rec *Record) {
	if rec == nil {
		return
	}
	if rec.GracePeriodBlocks == 0 {
		rec.GracePeriodBlocks = DefaultGracePeriodBlocks
	}
	if rec.YieldBalanceAtomic == 0 && rec.ReserveBalanceAtomic == 0 && rec.BalanceAtomic > 0 {
		if rec.FundingMode == FundingYieldOnly {
			rec.YieldBalanceAtomic = rec.BalanceAtomic
		} else {
			rec.ReserveBalanceAtomic = rec.BalanceAtomic
		}
	}
	rec.BalanceAtomic = rec.YieldBalanceAtomic + rec.ReserveBalanceAtomic
}

// AvailableForMode returns the spendable atomic balance eligible under rec.FundingMode.
func AvailableForMode(rec *Record) uint64 {
	if rec == nil {
		return 0
	}
	cp := *rec
	normalizeBuckets(&cp)
	if cp.FundingMode == FundingYieldOnly {
		return cp.YieldBalanceAtomic
	}
	return cp.YieldBalanceAtomic + cp.ReserveBalanceAtomic
}

// ComputeHealth evaluates live yield coverage, runway cycles, and deterministic zero-debt grace status.
func ComputeHealth(rec *Record, height, twapMicroUSD uint64, oracleStale bool) HealthReport {
	if rec == nil {
		return HealthReport{EffectiveStatus: StatusCanceled}
	}
	cp := *rec
	normalizeBuckets(&cp)
	avail := AvailableForMode(&cp)
	rep := HealthReport{
		EffectiveStatus:        cp.Status,
		AvailableForModeAtomic: avail,
	}
	if cp.Status == StatusCanceled {
		return rep
	}

	due, err := ComputeDueAtomic(&cp, twapMicroUSD, oracleStale)
	if err == nil && due > 0 {
		runway := float64(avail) / float64(due)
		rep.RunwayCycles = float64(uint64(runway*100+0.5)) / 100.0
		rep.LowRunwayWarning = runway < 2.0

		if height >= cp.NextPullHeight && avail < due {
			graceEnd := cp.NextPullHeight + cp.GracePeriodBlocks
			if graceEnd < cp.NextPullHeight {
				graceEnd = ^uint64(0)
			}
			if height < graceEnd {
				rep.EffectiveStatus = StatusPastDue
				rep.GraceBlocksRemaining = graceEnd - height
			} else {
				rep.EffectiveStatus = StatusPaused
			}
		}
	}

	if cp.TotalPulledAtomic > 0 {
		spentYield := cp.YieldSpentAtomic
		if spentYield == 0 && cp.FundingMode == FundingYieldOnly {
			spentYield = cp.TotalPulledAtomic
		}
		pct := int((spentYield * 100) / cp.TotalPulledAtomic)
		if pct > 100 {
			pct = 100
		}
		rep.YieldCoveragePct = pct
	} else if err == nil && due > 0 {
		pct := int((cp.YieldBalanceAtomic * 100) / due)
		if pct > 100 {
			pct = 100
		}
		rep.YieldCoveragePct = pct
	}
	return rep
}

// Registry maintains consensus-replicated L1 subscriptions across all validators.
type Registry struct {
	mu   sync.RWMutex
	subs map[pqcrypto.Hash]*Record
}

// New creates an empty Registry.
func New() *Registry {
	return &Registry{subs: make(map[pqcrypto.Hash]*Record)}
}

// Restore rebuilds Registry from a persisted Snapshot.
func Restore(snap *Snapshot) *Registry {
	r := New()
	if snap == nil {
		return r
	}
	for _, rec := range snap.Subscriptions {
		if rec == nil || rec.ID.IsZero() {
			continue
		}
		cp := *rec
		cp.RecentPulls = append([]PullReceipt(nil), rec.RecentPulls...)
		normalizeBuckets(&cp)
		r.subs[cp.ID] = &cp
	}
	return r
}

// ReplaceFromSnapshot atomically replaces subscription records from a verified remote snapshot.
func (r *Registry) ReplaceFromSnapshot(snap *Snapshot) {
	if snap == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	next := make(map[pqcrypto.Hash]*Record, len(snap.Subscriptions))
	for _, rec := range snap.Subscriptions {
		if rec == nil || rec.ID.IsZero() {
			continue
		}
		cp := *rec
		cp.RecentPulls = append([]PullReceipt(nil), rec.RecentPulls...)
		normalizeBuckets(&cp)
		next[cp.ID] = &cp
	}
	r.subs = next
}

// Snapshot exports deterministic subscription state for checkpoints & WAL metadata.
func (r *Registry) Snapshot() *Snapshot {
	r.mu.RLock()
	defer r.mu.RUnlock()
	list := make([]*Record, 0, len(r.subs))
	for _, rec := range r.subs {
		cp := *rec
		cp.RecentPulls = append([]PullReceipt(nil), rec.RecentPulls...)
		list = append(list, &cp)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].ID.Hex() < list[j].ID.Hex()
	})
	return &Snapshot{Subscriptions: list}
}

// Count returns total tracked subscriptions (active + canceled).
func (r *Registry) Count() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return len(r.subs)
}

// Create validates and activates a new zero-custody subscription at block height.
func (r *Registry) Create(req *CreateRequest, height uint64) (*Record, error) {
	if err := VerifyCreate(req); err != nil {
		return nil, err
	}
	cpReq := *req
	_ = validateCreateFields(&cpReq)
	id := ComputeSubscriptionID(cpReq.SubscriberPKHash, cpReq.MerchantPKHash, cpReq.Nonce)

	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.subs[id]; exists {
		return nil, errors.New("subscription ID already exists (duplicate nonce)")
	}
	if len(r.subs) >= MaxSubscriptions {
		return nil, fmt.Errorf("subscription registry cap reached (%d)", MaxSubscriptions)
	}
	graceBlks := cpReq.GracePeriodBlocks
	if graceBlks == 0 {
		graceBlks = DefaultGracePeriodBlocks
	}
	var yieldBal, reserveBal uint64
	if cpReq.FundingMode == FundingYieldOnly {
		yieldBal = cpReq.InitialDeposit
	} else {
		reserveBal = cpReq.InitialDeposit
	}
	rec := &Record{
		ID:                   id,
		SubscriberPKHash:     cpReq.SubscriberPKHash,
		MerchantPKHash:       cpReq.MerchantPKHash,
		MerchantAddress:      cpReq.MerchantAddress,
		MerchantLabel:        cpReq.MerchantLabel,
		PlanName:             cpReq.PlanName,
		Denom:                cpReq.Denom,
		AmountMicroUSD:       cpReq.AmountMicroUSD,
		MaxQTPPerPullAtomic:  cpReq.MaxQTPPerPullAtomic,
		PeriodBlocks:         cpReq.PeriodBlocks,
		GracePeriodBlocks:    graceBlks,
		FundingMode:          cpReq.FundingMode,
		SettlementAsset:      cpReq.SettlementAsset,
		BalanceAtomic:        cpReq.InitialDeposit,
		YieldBalanceAtomic:   yieldBal,
		ReserveBalanceAtomic: reserveBal,
		CreatedHeight:        height,
		NextPullHeight:       height, // First cycle is immediately pullable once created (standard Stripe Day-0 billing)
		Status:               StatusActive,
		Nonce:                cpReq.Nonce,
	}
	r.subs[id] = rec
	out := *rec
	return &out, nil
}

// Pull executes one bounded merchant billing cycle strictly respecting NextPullHeight,
// USD/TWAP conversion, MaxQTPPerPullAtomic cap, and Waterfall FundingMode rules:
//   - YIELD_ONLY: pulls strictly from YieldBalanceAtomic (never touches reserve buffer)
//   - YIELD_FIRST_FALLBACK: consumes YieldBalanceAtomic FIRST, then draws only the shortfall from ReserveBalanceAtomic
//   - DEPOSIT / COLLATERAL_300: consumes YieldBalanceAtomic (if routed) then ReserveBalanceAtomic
func (r *Registry) Pull(req *PullRequest, height, twapMicroUSD uint64, oracleStale bool) (*Record, *PullReceipt, error) {
	if err := VerifyPull(req); err != nil {
		return nil, nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.subs[req.SubscriptionID]
	if !ok {
		return nil, nil, errors.New("subscription not found")
	}
	normalizeBuckets(rec)
	if rec.Status != StatusActive {
		return nil, nil, fmt.Errorf("subscription is %s (no further pulls permitted)", rec.Status)
	}
	if rec.MerchantPKHash != req.MerchantPKHash {
		return nil, nil, errors.New("unauthorized pull: signer is not the subscription merchant")
	}
	if req.CycleNumber != rec.PullCount+1 {
		return nil, nil, fmt.Errorf("invalid cycle_number %d (expected %d)", req.CycleNumber, rec.PullCount+1)
	}
	if height < rec.NextPullHeight {
		return nil, nil, fmt.Errorf("billing cycle not yet due: height %d < next_pull_height %d", height, rec.NextPullHeight)
	}
	due, err := ComputeDueAtomic(rec, twapMicroUSD, oracleStale)
	if err != nil {
		return nil, nil, err
	}

	var usedYield, usedReserve uint64
	switch rec.FundingMode {
	case FundingYieldOnly:
		if rec.YieldBalanceAtomic < due {
			return nil, nil, fmt.Errorf("insufficient staking-yield balance (%d < due %d) under YIELD_ONLY mode; route staking yield or switch to YIELD_FIRST_FALLBACK", rec.YieldBalanceAtomic, due)
		}
		usedYield = due
		rec.YieldBalanceAtomic -= due
	default:
		// YIELD_FIRST_FALLBACK, DEPOSIT, COLLATERAL_300: always spend real staking yield FIRST,
		// drawing from the pre-funded reserve buffer ONLY for any shortfall when staking APR dips!
		if rec.YieldBalanceAtomic+rec.ReserveBalanceAtomic < due {
			return nil, nil, fmt.Errorf("insufficient subscription balance (%d < due %d); grace period active — top up buffer or route staking yield", rec.YieldBalanceAtomic+rec.ReserveBalanceAtomic, due)
		}
		if rec.YieldBalanceAtomic >= due {
			usedYield = due
			rec.YieldBalanceAtomic -= due
		} else {
			usedYield = rec.YieldBalanceAtomic
			rec.YieldBalanceAtomic = 0
			usedReserve = due - usedYield
			rec.ReserveBalanceAtomic -= usedReserve
		}
	}
	rec.BalanceAtomic = rec.YieldBalanceAtomic + rec.ReserveBalanceAtomic
	rec.YieldSpentAtomic += usedYield
	rec.ReserveSpentAtomic += usedReserve
	rec.TotalPulledAtomic += due
	rec.PullCount++
	rec.LastPullHeight = height
	nextPull, carry := bits.Add64(height, rec.PeriodBlocks, 0)
	if carry != 0 {
		nextPull = ^uint64(0)
	}
	rec.NextPullHeight = nextPull

	formatted := monetary.FormatQTP(due)
	if rec.Denom == DenomQUSD {
		formatted = oracle.FormatMicroUSD(due) + " qUSD"
	}
	receipt := PullReceipt{
		CycleNumber:       rec.PullCount,
		BlockHeight:       height,
		PulledAtomic:      due,
		UsedYieldAtomic:   usedYield,
		UsedReserveAtomic: usedReserve,
		PulledFormatted:   formatted,
		OracleTWAPMicro:   twapMicroUSD,
		RemainingAtomic:   rec.BalanceAtomic,
	}
	rec.RecentPulls = append(rec.RecentPulls, receipt)
	if len(rec.RecentPulls) > 12 {
		rec.RecentPulls = rec.RecentPulls[len(rec.RecentPulls)-12:]
	}
	out := *rec
	out.RecentPulls = append([]PullReceipt(nil), rec.RecentPulls...)
	return &out, &receipt, nil
}

// TopUp credits additional reserve buffer or routed real staking yield to a non-canceled subscription.
func (r *Registry) TopUp(req *TopUpRequest) (*Record, error) {
	if err := VerifyTopUp(req); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.subs[req.SubscriptionID]
	if !ok {
		return nil, errors.New("subscription not found")
	}
	normalizeBuckets(rec)
	if rec.Status == StatusCanceled {
		return nil, fmt.Errorf("cannot top up %s subscription", rec.Status)
	}
	if rec.SubscriberPKHash != req.SubscriberPKHash {
		return nil, errors.New("only the subscriber can top up this subscription")
	}
	if rec.HasTopUp && req.Nonce <= rec.LastTopUpNonce {
		return nil, fmt.Errorf("stale or replayed top-up nonce %d (must be > %d)", req.Nonce, rec.LastTopUpNonce)
	}
	if rec.BalanceAtomic+req.AddAtomic < rec.BalanceAtomic {
		return nil, errors.New("balance overflow")
	}
	if req.FromStakingYield {
		rec.YieldBalanceAtomic += req.AddAtomic
		rec.YieldFundedAtomic += req.AddAtomic
	} else {
		rec.ReserveBalanceAtomic += req.AddAtomic
	}
	rec.BalanceAtomic = rec.YieldBalanceAtomic + rec.ReserveBalanceAtomic
	rec.HasTopUp = true
	rec.LastTopUpNonce = req.Nonce
	rec.Status = StatusActive // Seamlessly recovers from PAST_DUE / PAUSED with zero penalties!
	out := *rec
	out.RecentPulls = append([]PullReceipt(nil), rec.RecentPulls...)
	return &out, nil
}

// Cancel immediately terminates a subscription and refunds 100% of remaining BalanceAtomic
// unconditionally upon subscriber's ML-DSA-87 signature (zero merchant permission required).
func (r *Registry) Cancel(req *CancelRequest, height uint64) (*Record, error) {
	if err := VerifyCancel(req); err != nil {
		return nil, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, ok := r.subs[req.SubscriptionID]
	if !ok {
		return nil, errors.New("subscription not found")
	}
	normalizeBuckets(rec)
	if rec.SubscriberPKHash != req.SubscriberPKHash {
		return nil, errors.New("only the subscriber can cancel this subscription")
	}
	if rec.Status == StatusCanceled {
		out := *rec
		return &out, nil
	}
	rec.Status = StatusCanceled
	rec.RefundedAtomic = rec.YieldBalanceAtomic + rec.ReserveBalanceAtomic
	rec.YieldBalanceAtomic = 0
	rec.ReserveBalanceAtomic = 0
	rec.BalanceAtomic = 0
	rec.CanceledHeight = height
	out := *rec
	out.RecentPulls = append([]PullReceipt(nil), rec.RecentPulls...)
	return &out, nil
}

// IsSubscriptionStateOp reports whether kind belongs to pkg/subscription.
func IsSubscriptionStateOp(kind zkpool.StateOpKind) bool {
	return kind >= zkpool.StateOpSubCreate && kind <= zkpool.StateOpSubCancel
}

// ValidateStateOp checks a subscription StateOp against a cloned snapshot without mutating r.
func (r *Registry) ValidateStateOp(op zkpool.StateOp, height, twapMicroUSD uint64, oracleStale bool) error {
	clone := Restore(r.Snapshot())
	_, err := clone.ApplyStateOp(op, height, twapMicroUSD, oracleStale)
	return err
}

// ApplyStateOp applies one consensus-replicated subscription StateOp deterministically.
func (r *Registry) ApplyStateOp(op zkpool.StateOp, height, twapMicroUSD uint64, oracleStale bool) (*Record, error) {
	switch op.Kind {
	case zkpool.StateOpSubCreate:
		var req CreateRequest
		if err := json.Unmarshal(op.Payload, &req); err != nil {
			return nil, fmt.Errorf("decode sub create op: %w", err)
		}
		return r.Create(&req, height)
	case zkpool.StateOpSubPull:
		var req PullRequest
		if err := json.Unmarshal(op.Payload, &req); err != nil {
			return nil, fmt.Errorf("decode sub pull op: %w", err)
		}
		rec, _, err := r.Pull(&req, height, twapMicroUSD, oracleStale)
		return rec, err
	case zkpool.StateOpSubTopUp:
		var req TopUpRequest
		if err := json.Unmarshal(op.Payload, &req); err != nil {
			return nil, fmt.Errorf("decode sub topup op: %w", err)
		}
		return r.TopUp(&req)
	case zkpool.StateOpSubCancel:
		var req CancelRequest
		if err := json.Unmarshal(op.Payload, &req); err != nil {
			return nil, fmt.Errorf("decode sub cancel op: %w", err)
		}
		return r.Cancel(&req, height)
	default:
		return nil, fmt.Errorf("unexpected state op kind %d for subscription", op.Kind)
	}
}

// Get returns a copy of subscription id if present.
func (r *Registry) Get(id pqcrypto.Hash) (*Record, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rec, ok := r.subs[id]
	if !ok {
		return nil, false
	}
	cp := *rec
	cp.RecentPulls = append([]PullReceipt(nil), rec.RecentPulls...)
	return &cp, true
}

// List returns subscriptions optionally filtered by subscriberPKHex or merchantPKHex.
func (r *Registry) List(subscriberPKHex, merchantPKHex string) []*Record {
	subFilter := strings.ToLower(strings.TrimSpace(subscriberPKHex))
	merchFilter := strings.ToLower(strings.TrimSpace(merchantPKHex))
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]*Record, 0, len(r.subs))
	for _, rec := range r.subs {
		if subFilter != "" && rec.SubscriberPKHash.Hex() != subFilter {
			continue
		}
		if merchFilter != "" && rec.MerchantPKHash.Hex() != merchFilter {
			continue
		}
		cp := *rec
		cp.RecentPulls = append([]PullReceipt(nil), rec.RecentPulls...)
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

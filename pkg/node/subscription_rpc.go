package node

import (
	"encoding/json"
	"net/http"
	"strings"

	"pqpay/pkg/monetary"
	"pqpay/pkg/oracle"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/subscription"
)

type subscriptionView struct {
	*subscription.Record
	EffectiveStatus       string  `json:"effective_status"`
	AmountUSDFormatted    string  `json:"amount_usd_formatted,omitempty"`
	BalanceFormatted      string  `json:"balance_formatted"`
	YieldBalanceFormatted string  `json:"yield_balance_formatted"`
	ReserveFormatted      string  `json:"reserve_balance_formatted"`
	YieldFormatted        string  `json:"yield_formatted"`
	MaxQTPFormatted       string  `json:"max_qtp_formatted,omitempty"`
	NextDueAtomic         uint64  `json:"next_due_atomic,omitempty"`
	NextDueFormatted      string  `json:"next_due_formatted,omitempty"`
	NextDueErr            string  `json:"next_due_error,omitempty"`
	DueNow                bool    `json:"due_now"`
	BlocksUntilDue        uint64  `json:"blocks_until_due"`
	RunwayCycles          float64 `json:"runway_cycles"`
	LowRunwayWarning      bool    `json:"low_runway_warning"`
	YieldCoveragePct      int     `json:"yield_coverage_pct"`
	GraceBlocksRemaining  uint64  `json:"grace_blocks_remaining,omitempty"`
}

func formatSubAmount(denom string, atomic uint64) string {
	if denom == subscription.DenomQUSD {
		return oracle.FormatMicroUSD(atomic) + " qUSD"
	}
	return monetary.FormatQTP(atomic)
}

func (d *Daemon) buildSubView(rec *subscription.Record, height, twap uint64, stale bool) subscriptionView {
	health := subscription.ComputeHealth(rec, height, twap, stale)
	v := subscriptionView{
		Record:                rec,
		EffectiveStatus:       health.EffectiveStatus,
		BalanceFormatted:      formatSubAmount(rec.Denom, rec.BalanceAtomic),
		YieldBalanceFormatted: formatSubAmount(rec.Denom, rec.YieldBalanceAtomic),
		ReserveFormatted:      formatSubAmount(rec.Denom, rec.ReserveBalanceAtomic),
		YieldFormatted:        formatSubAmount(rec.Denom, rec.YieldFundedAtomic),
		RunwayCycles:          health.RunwayCycles,
		LowRunwayWarning:      health.LowRunwayWarning,
		YieldCoveragePct:      health.YieldCoveragePct,
		GraceBlocksRemaining:  health.GraceBlocksRemaining,
	}
	if rec.AmountMicroUSD > 0 {
		v.AmountUSDFormatted = oracle.FormatMicroUSD(rec.AmountMicroUSD)
	}
	if rec.MaxQTPPerPullAtomic > 0 {
		v.MaxQTPFormatted = monetary.FormatQTP(rec.MaxQTPPerPullAtomic)
	}
	if rec.Status == subscription.StatusActive {
		if height >= rec.NextPullHeight {
			v.DueNow = true
		} else {
			v.BlocksUntilDue = rec.NextPullHeight - height
		}
		due, err := subscription.ComputeDueAtomic(rec, twap, stale)
		if err != nil {
			v.NextDueErr = err.Error()
		} else {
			v.NextDueAtomic = due
			v.NextDueFormatted = formatSubAmount(rec.Denom, due)
		}
	}
	return v
}

func (d *Daemon) handleListSubscriptions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	if d.subscriptions == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "subscription manager unavailable"})
		return
	}
	q := r.URL.Query()
	height := d.pool.Height()
	twap, stale := d.oracleTWAPSnapshot()

	if rawID := strings.TrimSpace(q.Get("id")); rawID != "" {
		id, err := pqcrypto.ParseHash(rawID)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid subscription id: " + err.Error()})
			return
		}
		rec, ok := d.subscriptions.Get(id)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "subscription not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"height":                height,
			"oracle_twap_micro_usd": twap,
			"oracle_twap_usd":       oracle.FormatMicroUSD(twap),
			"oracle_stale_frozen":   stale,
			"subscription":          d.buildSubView(rec, height, twap, stale),
		})
		return
	}

	recs := d.subscriptions.List(q.Get("subscriber_pk_hash"), q.Get("merchant_pk_hash"))
	views := make([]subscriptionView, 0, len(recs))
	for _, rec := range recs {
		views = append(views, d.buildSubView(rec, height, twap, stale))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"height":                height,
		"count":                 len(views),
		"oracle_twap_micro_usd": twap,
		"oracle_twap_usd":       oracle.FormatMicroUSD(twap),
		"oracle_stale_frozen":   stale,
		"custody":               "ZERO_CUSTODY_L1_VAULT",
		"l2_required":           false,
		"subscriptions":         views,
	})
}

func (d *Daemon) handleCreateSubscription(w http.ResponseWriter, r *http.Request) {
	if d.rejectIfModuleFrozen(w, "subscription") {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req subscription.CreateRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 128<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	op, err := subscription.EncodeCreateStateOp(&req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	twap, stale := d.oracleTWAPSnapshot()
	if err := d.subscriptions.ValidateStateOp(op, d.pool.Height()+1, twap, stale); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	subID := subscription.ComputeSubscriptionID(req.SubscriberPKHash, req.MerchantPKHash, req.Nonce)
	if d.useConsensusStakingSync() {
		if !d.admitStateOp(op) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "state op mempool full or duplicate op rejected"})
			return
		}
		if d.net != nil {
			_ = d.net.BroadcastStateOp(op)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"accepted":        true,
			"consensus_sync":  true,
			"subscription_id": subID.Hex(),
			"status":          "PENDING_BFT_COMMIT",
		})
		return
	}
	rec, err := d.subscriptions.Create(&req, d.pool.Height())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"accepted":        true,
		"consensus_sync":  false,
		"subscription_id": rec.ID.Hex(),
		"subscription":    d.buildSubView(rec, d.pool.Height(), twap, stale),
	})
}

func (d *Daemon) handlePullSubscription(w http.ResponseWriter, r *http.Request) {
	if d.rejectIfModuleFrozen(w, "subscription") {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req subscription.PullRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	op, err := subscription.EncodePullStateOp(&req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	twap, stale := d.oracleTWAPSnapshot()
	if d.useConsensusStakingSync() {
		if err := d.subscriptions.ValidateStateOp(op, d.pool.Height()+1, twap, stale); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if !d.admitStateOp(op) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "state op mempool full or duplicate op rejected"})
			return
		}
		if d.net != nil {
			_ = d.net.BroadcastStateOp(op)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"accepted":        true,
			"consensus_sync":  true,
			"subscription_id": req.SubscriptionID.Hex(),
			"cycle_number":    req.CycleNumber,
			"status":          "PENDING_BFT_COMMIT",
		})
		return
	}
	rec, receipt, err := d.subscriptions.Pull(&req, d.pool.Height(), twap, stale)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"accepted":        true,
		"consensus_sync":  false,
		"subscription_id": rec.ID.Hex(),
		"receipt":         receipt,
		"subscription":    d.buildSubView(rec, d.pool.Height(), twap, stale),
	})
}

func (d *Daemon) handleTopUpSubscription(w http.ResponseWriter, r *http.Request) {
	if d.rejectIfModuleFrozen(w, "subscription") {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req subscription.TopUpRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	op, err := subscription.EncodeTopUpStateOp(&req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	twap, stale := d.oracleTWAPSnapshot()
	if err := d.subscriptions.ValidateStateOp(op, d.pool.Height()+1, twap, stale); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if d.useConsensusStakingSync() {
		if !d.admitStateOp(op) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "state op mempool full or duplicate op rejected"})
			return
		}
		if d.net != nil {
			_ = d.net.BroadcastStateOp(op)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"accepted":           true,
			"consensus_sync":     true,
			"subscription_id":    req.SubscriptionID.Hex(),
			"from_staking_yield": req.FromStakingYield,
			"status":             "PENDING_BFT_COMMIT",
		})
		return
	}
	rec, err := d.subscriptions.TopUp(&req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"accepted":        true,
		"consensus_sync":  false,
		"subscription_id": rec.ID.Hex(),
		"subscription":    d.buildSubView(rec, d.pool.Height(), twap, stale),
	})
}

func (d *Daemon) handleCancelSubscription(w http.ResponseWriter, r *http.Request) {
	if d.rejectIfModuleFrozen(w, "subscription") {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var req subscription.CancelRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	op, err := subscription.EncodeCancelStateOp(&req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	twap, stale := d.oracleTWAPSnapshot()
	if err := d.subscriptions.ValidateStateOp(op, d.pool.Height()+1, twap, stale); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if d.useConsensusStakingSync() {
		if !d.admitStateOp(op) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "state op mempool full or duplicate op rejected"})
			return
		}
		if d.net != nil {
			_ = d.net.BroadcastStateOp(op)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"accepted":        true,
			"consensus_sync":  true,
			"subscription_id": req.SubscriptionID.Hex(),
			"status":          "PENDING_BFT_COMMIT",
		})
		return
	}
	rec, err := d.subscriptions.Cancel(&req, d.pool.Height())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"accepted":        true,
		"consensus_sync":  false,
		"subscription_id": rec.ID.Hex(),
		"subscription":    d.buildSubView(rec, d.pool.Height(), twap, stale),
	})
}

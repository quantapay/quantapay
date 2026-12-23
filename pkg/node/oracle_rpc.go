package node

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"

	"pqpay/pkg/monetary"
	"pqpay/pkg/oracle"
	"pqpay/pkg/qusd"
	"pqpay/pkg/stark"
	"pqpay/pkg/swap"
)

func (d *Daemon) handleOracleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	rt := d.host.ActiveRuntime()
	st := d.oracle.Status(d.pool.Height(), rt.MinTxFee)
	effFee := d.EffectiveMinFee()
	writeJSON(w, http.StatusOK, map[string]any{
		"oracle":                   st,
		"effective_min_fee_atomic": effFee,
		"effective_min_fee_qtp":    monetary.FormatQTP(effFee),
		"governance_fee_ceiling":   rt.MinTxFee,
		"height":                   d.pool.Height(),
	})
}

func (d *Daemon) handleOracleVote(w http.ResponseWriter, r *http.Request) {
	if d.rejectIfModuleFrozen(w, "oracle") {
		return
	}
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	var vote oracle.PriceVote
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&vote); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON: " + err.Error()})
		return
	}
	if err := d.oracle.ValidateVote(&vote, d.pool.Height()+1, d.activeOracleWeights()); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if d.useConsensusStakingSync() {
		op, err := oracle.EncodeStateOp(&vote)
		if err != nil {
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
			"validator_id":    vote.ValidatorID.Hex(),
			"epoch":           vote.Epoch,
			"price_micro_usd": vote.PriceMicroUSD,
			"price_usd":       oracle.FormatMicroUSD(vote.PriceMicroUSD),
		})
		return
	}
	if err := d.oracle.ApplyVote(&vote, d.pool.Height()+1, d.activeOracleWeights()); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"accepted":        true,
		"consensus_sync":  false,
		"validator_id":    vote.ValidatorID.Hex(),
		"epoch":           vote.Epoch,
		"price_micro_usd": vote.PriceMicroUSD,
		"price_usd":       oracle.FormatMicroUSD(vote.PriceMicroUSD),
	})
}

// handleStableQuote powers Phase 10.5B Stage-1 L1-Only Non-Custodial Merchant Stablecoin Auto-Settlement:
// combines the live BFT 2/3 TWAP reference rate with active P2P HTLC BUY_QTP stablecoin solver offers
// (USDC / USDT / EURC / LUSD / DAI) so merchants can quote Exact-Out amounts non-custodially with zero short-change.
func (d *Daemon) handleStableQuote(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	q := r.URL.Query()
	asset := strings.ToUpper(strings.TrimSpace(q.Get("asset")))
	if asset == "" {
		asset = "USDC"
	}
	switch asset {
	case "USDC", "USDT", "EURC", "LUSD", "DAI":
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported stablecoin asset (supported: USDC, USDT, EURC, LUSD, DAI)"})
		return
	}

	var amountQTP float64
	var targetOut float64
	if raw := strings.TrimSpace(q.Get("amount_qtp")); raw != "" {
		v, err := strconv.ParseFloat(raw, 64)
		if err != nil || !(v > 0) || math.IsNaN(v) || math.IsInf(v, 0) || v > 21_000_000 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid amount_qtp"})
			return
		}
		amountQTP = v
	}
	for _, key := range []string{"exact_out", "amount_usd"} {
		if raw := strings.TrimSpace(q.Get(key)); raw != "" {
			v, err := strconv.ParseFloat(raw, 64)
			if err != nil || !(v > 0) || math.IsNaN(v) || math.IsInf(v, 0) || v > 1e12 {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid " + key})
				return
			}
			targetOut = v
			break
		}
	}

	h := d.pool.Height()
	twapMicro := d.oracle.TWAPPriceMicroUSD()
	twapUSD := float64(twapMicro) / float64(oracle.MicroUSDPerUSD)
	refRate := twapUSD
	if asset == "EURC" {
		// BFT TWAP oracle tracks QTP/USD; never confuse EUR invoices with USD oracle prices.
		refRate = 0
	}

	var intentQuote *swap.ExactOutQuote
	if d.swaps != nil {
		intentQuote = d.swaps.QuoteExactOut(h, asset, targetOut, refRate)
	} else {
		intentQuote = &swap.ExactOutQuote{
			Asset:              asset,
			ExactOutAmount:     targetOut,
			EffectiveRate:      refRate,
			QuoteExpiresHeight: h + swap.DefaultIntentQuoteTTLBlocks,
			QuoteTTLSeconds:    60,
			RefundAsset:        asset,
			RefundPolicy:       "REFUND_IN_INVOICE_ASSET",
		}
	}

	var bestOffer map[string]any
	effectiveRate := refRate
	rateSource := "UNINITIALIZED"
	if effectiveRate > 0 {
		rateSource = "BFT_2_3_TWAP_ORACLE"
	}
	if intentQuote.BestOffer != nil {
		b := intentQuote.BestOffer
		effectiveRate = intentQuote.EffectiveRate
		rateSource = "LIVE_P2P_HTLC_ORDERBOOK"
		bestOffer = map[string]any{
			"offer_id":                b.ID.Hex(),
			"maker_label":             b.MakerLabel,
			"counter_asset":           b.CounterAsset,
			"counter_chain":           b.CounterChain,
			"price_per_qtp":           b.PricePerQTP,
			"available_qtp_atomic":    b.AvailableQTPAtomic,
			"available_qtp":           b.AvailableQTP,
			"min_qtp_atomic":          b.MinQTPAtomic,
			"max_qtp_atomic":          b.MaxQTPAtomic,
			"maker_counterparty_addr": b.MakerCounterpartyAddr,
		}
	}

	var qtpAtomic uint64
	var estStable float64
	if targetOut > 0 && effectiveRate > 0 {
		if intentQuote.NeededQTPAtomic > 0 {
			qtpAtomic = intentQuote.NeededQTPAtomic
		} else {
			raw := (targetOut / effectiveRate) * float64(monetary.AtomicUnitsPerCoin)
			ceiled := math.Ceil(raw - 1e-6)
			if ceiled < 1 {
				ceiled = 1
			}
			if math.IsNaN(ceiled) || math.IsInf(ceiled, 0) || ceiled > float64(stark.MaxShieldedValue) {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "quoted QTP amount exceeds 56-bit shielded range"})
				return
			}
			qtpAtomic = uint64(ceiled)
		}
		estStable = targetOut
	} else if amountQTP > 0 {
		scaled := math.Round(amountQTP * float64(monetary.AtomicUnitsPerCoin))
		if math.IsNaN(scaled) || math.IsInf(scaled, 0) || scaled > float64(stark.MaxShieldedValue) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "amount_qtp exceeds 56-bit shielded range"})
			return
		}
		qtpAtomic = uint64(scaled)
		if effectiveRate > 0 {
			estStable = amountQTP * effectiveRate
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"asset":                       asset,
		"custody":                     "ZERO_CUSTODY_L1_HTLC",
		"l2_required":                 false,
		"bridge_vault_risk":           false,
		"rate_source":                 rateSource,
		"oracle_twap_micro_usd":       twapMicro,
		"oracle_twap_usd":             oracle.FormatMicroUSD(twapMicro),
		"oracle_stale_frozen":         d.oracle.IsStaleFrozen(),
		"effective_rate_usd":          fmt.Sprintf("%.6f", effectiveRate),
		"effective_rate":              fmt.Sprintf("%.6f", effectiveRate),
		"qtp_amount_atomic":           qtpAtomic,
		"qtp_amount_qtp":              monetary.FormatQTP(qtpAtomic),
		"estimated_stable_amount":     fmt.Sprintf("%.4f", estStable),
		"open_p2p_offers_count":       intentQuote.OpenOffersCount,
		"best_p2p_offer":              bestOffer,
		"exact_out":                   targetOut > 0,
		"exact_fit":                   intentQuote.ExactFit,
		"min_qtp_warning":             intentQuote.MinQTPWarning,
		"insufficient_liquidity":      intentQuote.InsufficientLiquidity,
		"spread_bps":                  intentQuote.SpreadBps,
		"spread_warning":              intentQuote.SpreadWarning,
		"max_safe_spread_bps":         swap.MaxSafeSpreadBps,
		"quote_expires_height":        intentQuote.QuoteExpiresHeight,
		"quote_ttl_seconds":           intentQuote.QuoteTTLSeconds,
		"refund_asset":                intentQuote.RefundAsset,
		"refund_policy":               intentQuote.RefundPolicy,
		"eu_mica_compliant":           asset == "EURC" || asset == "USDC",
		"recommended_rail":            "Base (Ethereum L2 external swap rail, QuantaPayEphemeralEscrow CREATE2, <$0.01 gas)",
		"stage2_qusd_architecture": map[string]any{
			"min_collateral_ratio_pct":   qusd.MinCollateralRatioBps / 100,
			"safe_mint_ratio_pct":        qusd.SafeMintRatioBps / 100,
			"redemption_fee_bps":         qusd.RedemptionFeeBps,
			"has_admin_or_freeze_key":    false,
			"transparent_vault_solvency": true,
		},
	})
}

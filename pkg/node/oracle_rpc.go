package node

import (
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"pqpay/pkg/monetary"
	"pqpay/pkg/oracle"
	"pqpay/pkg/qusd"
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
		if d.admitStateOp(op) && d.net != nil {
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
// combines the live BFT 2/3 TWAP reference rate with active P2P HTLC BUY_QTP stablecoin offers
// (USDC / USDT / LUSD / DAI) so merchants can price in USD and settle non-custodially with zero L2/bridge risk.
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
	case "USDC", "USDT", "LUSD", "DAI":
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "unsupported stablecoin asset (supported: USDC, USDT, LUSD, DAI)"})
		return
	}

	var amountQTP float64
	var amountUSD float64
	if raw := strings.TrimSpace(q.Get("amount_qtp")); raw != "" {
		v, err := strconv.ParseFloat(raw, 64)
		if err != nil || !(v > 0) || math.IsNaN(v) || math.IsInf(v, 0) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid amount_qtp"})
			return
		}
		amountQTP = v
	}
	if raw := strings.TrimSpace(q.Get("amount_usd")); raw != "" {
		v, err := strconv.ParseFloat(raw, 64)
		if err != nil || !(v > 0) || math.IsNaN(v) || math.IsInf(v, 0) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid amount_usd"})
			return
		}
		amountUSD = v
	}

	twapMicro := d.oracle.TWAPPriceMicroUSD()
	twapUSD := float64(twapMicro) / float64(oracle.MicroUSDPerUSD)

	// Scan live decentralized P2P orderbook for OPEN BUY_QTP offers paying the target stablecoin.
	type candidateOffer struct {
		offer *swap.SwapOffer
		price float64
	}
	var matches []candidateOffer
	if d.swaps != nil {
		for _, o := range d.swaps.ListOffers(d.pool.Height(), asset, swap.OfferSideBuyQTP) {
			if o == nil || o.Status != swap.OfferStatusOpen || o.AvailableQTPAtomic == 0 {
				continue
			}
			p, err := strconv.ParseFloat(strings.TrimSpace(o.PricePerQTP), 64)
			if err != nil || !(p > 0) {
				continue
			}
			matches = append(matches, candidateOffer{offer: o, price: p})
		}
	}
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].price != matches[j].price {
			return matches[i].price > matches[j].price // highest stablecoin bid per QTP first!
		}
		return matches[i].offer.AvailableQTPAtomic > matches[j].offer.AvailableQTPAtomic
	})

	var bestOffer map[string]any
	effectiveRate := twapUSD
	rateSource := "BFT_2_3_TWAP_ORACLE"
	if len(matches) > 0 {
		best := matches[0]
		effectiveRate = best.price
		rateSource = "LIVE_P2P_HTLC_ORDERBOOK"
		bestOffer = map[string]any{
			"offer_id":                best.offer.ID.Hex(),
			"maker_label":             best.offer.MakerLabel,
			"counter_asset":           best.offer.CounterAsset,
			"counter_chain":           best.offer.CounterChain,
			"price_per_qtp":           best.offer.PricePerQTP,
			"available_qtp_atomic":    best.offer.AvailableQTPAtomic,
			"available_qtp":           best.offer.AvailableQTP,
			"min_qtp_atomic":          best.offer.MinQTPAtomic,
			"max_qtp_atomic":          best.offer.MaxQTPAtomic,
			"maker_counterparty_addr": best.offer.MakerCounterpartyAddr,
		}
	} else if effectiveRate == 0 {
		rateSource = "UNINITIALIZED"
	}

	var qtpAtomic uint64
	var estStable float64
	if amountUSD > 0 && effectiveRate > 0 {
		amountQTP = amountUSD / effectiveRate
		qtpAtomic = uint64(math.Round(amountQTP * float64(monetary.AtomicUnitsPerCoin)))
		estStable = amountUSD
	} else if amountQTP > 0 {
		qtpAtomic = uint64(math.Round(amountQTP * float64(monetary.AtomicUnitsPerCoin)))
		if effectiveRate > 0 {
			estStable = amountQTP * effectiveRate
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"asset":                   asset,
		"custody":                 "ZERO_CUSTODY_L1_HTLC",
		"l2_required":             false,
		"bridge_vault_risk":       false,
		"rate_source":             rateSource,
		"oracle_twap_micro_usd":   twapMicro,
		"oracle_twap_usd":         oracle.FormatMicroUSD(twapMicro),
		"oracle_stale_frozen":     d.oracle.IsStaleFrozen(),
		"effective_rate_usd":      fmt.Sprintf("%.6f", effectiveRate),
		"qtp_amount_atomic":       qtpAtomic,
		"qtp_amount_qtp":          monetary.FormatQTP(qtpAtomic),
		"estimated_stable_amount": fmt.Sprintf("%.4f", estStable),
		"open_p2p_offers_count":   len(matches),
		"best_p2p_offer":          bestOffer,
		"stage2_qusd_architecture": map[string]any{
			"min_collateral_ratio_pct":  qusd.MinCollateralRatioBps / 100,
			"safe_mint_ratio_pct":       qusd.SafeMintRatioBps / 100,
			"redemption_fee_bps":        qusd.RedemptionFeeBps,
			"has_admin_or_freeze_key":   false,
			"transparent_vault_solvency": true,
		},
	})
}

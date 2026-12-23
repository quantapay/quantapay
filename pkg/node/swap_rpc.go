package node

import (
	"encoding/json"
	"net/http"
	"strings"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/swap"
	"pqpay/pkg/zkpool"
)

func (d *Daemon) requireExperimentalSwaps(w http.ResponseWriter) bool {
	if d.cfg.EnableExperimentalSwaps {
		return true
	}
	writeJSON(w, http.StatusNotImplemented, map[string]any{
		"error":         "experimental QTP swap coordination endpoints are disabled by default (no on-chain QTP escrow attached; opt in on non-mainnet nodes with --enable-experimental-swaps)",
		"escrow_backed": false,
	})
	return false
}

func (d *Daemon) handleListSwaps(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	if d.swaps == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "swap manager unavailable"})
		return
	}
	list := d.swaps.List()
	escrowCount := 0
	for _, s := range list {
		if s != nil && s.EscrowBacked {
			escrowCount++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"height":                     d.pool.Height(),
		"count":                      len(list),
		"escrow_backed_count":        escrowCount,
		"native_l1_escrow_supported": true,
		"swap_escrow_address":        zkpool.SwapEscrowAddress().Encode(),
		"experimental_swaps_enabled": d.cfg.EnableExperimentalSwaps,
		"escrow_backed":              escrowCount > 0,
		"swaps":                      list,
	})
}

func (d *Daemon) handleCreateSwap(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 512<<10)
	var req swap.CreateSwapRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid CreateSwapRequest JSON"})
		return
	}
	if req.FundingTx != nil {
		op, err := swap.EncodeLockStateOp(&req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := d.isStateOpAllowedAtHeight(op, d.pool.Height()+1); err != nil {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
			return
		}
		if err := d.swaps.ValidateStateOp(op, d.pool.Height()+1, d.pool, d.pool.StrictChainID()); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if !d.admitStateOp(op) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "swap lock rejected (state op pool full, duplicate, or invalid funding tx)"})
			return
		}
		if d.net != nil {
			_ = d.net.BroadcastStateOp(op)
		}
		initiatorPK := pqcrypto.PubKeyHash(req.InitiatorSig)
		swapID, hlPoseidon, _, _ := swap.ComputeEscrowBinding(initiatorPK, &req)
		writeJSON(w, http.StatusOK, map[string]any{
			"status":             "escrow_lock_submitted",
			"escrow_backed":      true,
			"swap_id":            swapID.Hex(),
			"hash_lock_poseidon": hlPoseidon.Hex(),
			"escrow_address":     zkpool.SwapEscrowAddress().Encode(),
		})
		return
	}
	if !d.requireExperimentalSwaps(w) {
		return
	}
	s, err := d.swaps.Create(&req, d.pool.Height())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "coordination_recorded_unescrowed",
		"escrow_backed": false,
		"warning":       "EXPERIMENTAL COORDINATION ONLY — no on-chain QTP is locked or transferred",
		"swap":          s,
	})
}

func (d *Daemon) handleClaimSwap(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	var req swap.ClaimSwapRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ClaimSwapRequest JSON"})
		return
	}
	if existing, ok := d.swaps.Get(req.SwapID); ok && existing.EscrowBacked {
		op, err := swap.EncodeClaimStateOp(&req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := d.swaps.ValidateStateOp(op, d.pool.Height()+1, d.pool, d.pool.StrictChainID()); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if !d.admitStateOp(op) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "swap claim rejected (state op pool full or duplicate)"})
			return
		}
		if d.net != nil {
			_ = d.net.BroadcastStateOp(op)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":        "escrow_claim_submitted",
			"escrow_backed": true,
			"swap_id":       req.SwapID.Hex(),
		})
		return
	}
	if !d.requireExperimentalSwaps(w) {
		return
	}
	s, err := d.swaps.Claim(&req, d.pool.Height())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":            "preimage_revealed_unescrowed",
		"escrow_backed":     false,
		"revealed_preimage": s.RevealedPreimage,
		"vm_gas":            s.VMGasUsed,
		"swap":              s,
	})
}

func (d *Daemon) handleRefundSwap(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	var req swap.RefundSwapRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid RefundSwapRequest JSON"})
		return
	}
	if existing, ok := d.swaps.Get(req.SwapID); ok && existing.EscrowBacked {
		op, err := swap.EncodeRefundStateOp(&req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := d.swaps.ValidateStateOp(op, d.pool.Height()+1, d.pool, d.pool.StrictChainID()); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if !d.admitStateOp(op) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "swap refund rejected (state op pool full or duplicate)"})
			return
		}
		if d.net != nil {
			_ = d.net.BroadcastStateOp(op)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":        "escrow_refund_submitted",
			"escrow_backed": true,
			"swap_id":       req.SwapID.Hex(),
		})
		return
	}
	if !d.requireExperimentalSwaps(w) {
		return
	}
	s, err := d.swaps.Refund(&req, d.pool.Height())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":                 "refund_recorded_unescrowed",
		"escrow_backed":          false,
		"revealed_refund_secret": s.RevealedRefundSecret,
		"vm_gas":                 s.VMGasUsed,
		"swap":                   s,
	})
}

func (d *Daemon) handlePunishSwap(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	var req swap.PunishSwapRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid PunishSwapRequest JSON"})
		return
	}
	if existing, ok := d.swaps.Get(req.SwapID); ok && existing.EscrowBacked {
		op, err := swap.EncodePunishStateOp(&req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := d.isStateOpAllowedAtHeight(op, d.pool.Height()+1); err != nil {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": err.Error()})
			return
		}
		if err := d.swaps.ValidateStateOp(op, d.pool.Height()+1, d.pool, d.pool.StrictChainID()); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if !d.admitStateOp(op) {
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "swap punish rejected (state op pool full or duplicate)"})
			return
		}
		if d.net != nil {
			_ = d.net.BroadcastStateOp(op)
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":        "escrow_punish_submitted",
			"escrow_backed": true,
			"swap_id":       req.SwapID.Hex(),
		})
		return
	}
	if !d.requireExperimentalSwaps(w) {
		return
	}
	s, err := d.swaps.Punish(&req, d.pool.Height())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":        "punish_recorded_unescrowed",
		"escrow_backed": false,
		"vm_gas":        s.VMGasUsed,
		"swap":          s,
	})
}

func (d *Daemon) handleListSwapOffers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	if d.swaps == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "swap manager unavailable"})
		return
	}
	q := r.URL.Query()
	asset := strings.TrimSpace(q.Get("asset"))
	side := strings.TrimSpace(q.Get("side"))
	var offerID, participant pqcrypto.Hash
	if s := strings.TrimSpace(q.Get("offer_id")); s != "" {
		if h, err := pqcrypto.ParseHash(strings.TrimPrefix(s, "0x")); err == nil {
			offerID = h
		}
	}
	if s := strings.TrimSpace(q.Get("participant")); s != "" {
		if h, err := pqcrypto.ParseHash(strings.TrimPrefix(s, "0x")); err == nil {
			participant = h
		}
	}
	h := d.pool.Height()
	offers := d.swaps.ListOffers(h, asset, side)
	fills := d.swaps.ListFills(offerID, participant)
	writeJSON(w, http.StatusOK, map[string]any{
		"height":      h,
		"offer_count": len(offers),
		"fill_count":  len(fills),
		"offers":      offers,
		"fills":       fills,
	})
}

func (d *Daemon) handlePostSwapOffer(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	var req swap.PostOfferRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid PostOfferRequest JSON"})
		return
	}
	offer, err := d.swaps.PostOffer(&req, d.pool.Height())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "offer_posted",
		"offer":  offer,
	})
}

func (d *Daemon) handleTakeSwapOffer(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	var req swap.TakeOfferRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid TakeOfferRequest JSON"})
		return
	}
	fill, offer, err := d.swaps.TakeOffer(&req, d.pool.Height())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "offer_taken",
		"fill":   fill,
		"offer":  offer,
	})
}

func (d *Daemon) handleLinkSwapFill(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	var req swap.LinkFillRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid LinkFillRequest JSON"})
		return
	}
	fill, err := d.swaps.LinkFillSwap(&req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "fill_linked",
		"fill":   fill,
	})
}

func (d *Daemon) handleCancelSwapOffer(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	var req swap.CancelOfferRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid CancelOfferRequest JSON"})
		return
	}
	offer, err := d.swaps.CancelOffer(&req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "offer_canceled",
		"offer":  offer,
	})
}

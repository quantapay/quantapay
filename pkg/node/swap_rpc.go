package node

import (
	"encoding/json"
	"net/http"

	"pqpay/pkg/swap"
)

func (d *Daemon) handleListSwaps(w http.ResponseWriter, r *http.Request) {
	list := d.swaps.List()
	writeJSON(w, http.StatusOK, map[string]any{
		"height": d.pool.Height(),
		"count":  len(list),
		"swaps":  list,
	})
}

func (d *Daemon) handleCreateSwap(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	var req swap.CreateSwapRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid CreateSwapRequest JSON"})
		return
	}
	s, err := d.swaps.Create(&req, d.pool.Height())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "swap_locked",
		"swap":   s,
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
	s, err := d.swaps.Claim(&req, d.pool.Height())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":            "swap_claimed",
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
	s, err := d.swaps.Refund(&req, d.pool.Height())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":                 "swap_refunded",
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
	s, err := d.swaps.Punish(&req, d.pool.Height())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "swap_punished",
		"vm_gas": s.VMGasUsed,
		"swap":   s,
	})
}

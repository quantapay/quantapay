package node

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"pqpay/pkg/directory"
)

// handleDirectoryRegister registers a 69-char SHA3-verified qtp1s... short pointer and
// optional ML-DSA-87 owned @handle across consensus (BFT StateOps in multi-node mesh,
// or immediate persisted state in single-node mode).
func (d *Daemon) handleDirectoryRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	if d.directory == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "directory service unavailable"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 512<<10)
	var req directory.RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request"})
		return
	}
	ptr, _, normHandle, _, err := directory.VerifyRegisterRequest(&req)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if err := d.directory.ValidateRegisterWithPool(&req, d.pool.Height()+1, d.pool); err != nil {
		writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
		return
	}

	if d.useConsensusStakingSync() {
		op, err := directory.EncodeStateOp(&req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if req.FeeTx != nil {
			_ = d.SubmitRawZKTransaction(req.FeeTx)
		}
		if !d.admitStateOp(op) {
			// Still allow idempotent re-submission if already in pool or committed.
			if rec, ok := d.directory.Resolve(ptr); ok {
				writeJSON(w, http.StatusOK, map[string]any{
					"status":               "registered",
					"consensus_replicated": true,
					"pointer":              rec.Pointer,
					"handle":               rec.Handle,
					"record":               rec,
				})
				return
			}
		}
		if d.net != nil {
			_ = d.net.BroadcastStateOp(op)
		}
		d.wakeBFT()
		writeJSON(w, http.StatusOK, map[string]any{
			"status":               "directory_register_queued",
			"consensus_replicated": true,
			"op_id":                op.OpID().Hex(),
			"pointer":              ptr,
			"handle":               normHandle,
		})
		return
	}

	if req.FeeTx != nil {
		if err := d.SubmitRawZKTransaction(req.FeeTx); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
	}
	rec, err := d.directory.ApplyRegisterWithPool(&req, d.pool.Height(), d.pool)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":               "registered",
		"consensus_replicated": false,
		"pointer":              rec.Pointer,
		"handle":               rec.Handle,
		"record":               rec,
	})
}

// handleDirectoryResolve resolves a 69-char qtp1s... short pointer OR @handle into its
// full ML-KEM-1024 qtpzk1... stealth address plus ML-DSA-87 ownership proof.
func (d *Daemon) handleDirectoryResolve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	if d.directory == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "directory service unavailable"})
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if q == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "q query parameter required (qtp1s... or @handle)"})
		return
	}
	if len(q) > 128 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "q query parameter exceeds max 128 bytes"})
		return
	}
	rec, ok := d.directory.Resolve(q)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{
			"found": false,
			"query": q,
			"error": "short pointer or @handle not found in directory",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"found":             true,
		"pointer":           rec.Pointer,
		"handle":            rec.Handle,
		"label":             rec.Label,
		"address":           rec.Address,
		"spend_pk_hash":     rec.SpendPKHash.Hex(),
		"registered_height": rec.RegisteredHeight,
		"updated_height":    rec.UpdatedHeight,
		"expires_height":    rec.ExpiresHeight,
		"fee_paid_atomic":   rec.FeePaidAtomic,
		"sig":               rec.Sig,
	})
}

// handleDirectoryList returns registered @handles and short pointer counts.
func (d *Daemon) handleDirectoryList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	if d.directory == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "directory service unavailable"})
		return
	}
	limit := 100
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil && v > 0 {
			if v > 500 {
				v = 500
			}
			limit = v
		}
	}
	ptrs, handles := d.directory.Count()
	writeJSON(w, http.StatusOK, map[string]any{
		"total_pointers": ptrs,
		"total_handles":  handles,
		"policy":         d.directory.Policy(),
		"disk_kv":        d.directory.DiskStats(),
		"entries":        d.directory.List(limit),
	})
}

func dirDiskStats(r *directory.Registry) directory.DiskStats {
	if r == nil {
		return directory.DiskStats{}
	}
	return r.DiskStats()
}

func dirHandleFeesEnabled(r *directory.Registry) bool {
	if r == nil {
		return false
	}
	return r.Policy().EnforceHandleFees
}

func dirPtrCount(r *directory.Registry) int {
	if r == nil {
		return 0
	}
	p, _ := r.Count()
	return p
}

func dirHandleCount(r *directory.Registry) int {
	if r == nil {
		return 0
	}
	_, h := r.Count()
	return h
}

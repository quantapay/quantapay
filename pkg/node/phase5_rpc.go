package node

import (
	"encoding/json"
	"net/http"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/staking"
	"pqpay/pkg/vault"
)

func (d *Daemon) handleListVaults(w http.ResponseWriter, r *http.Request) {
	list := d.vaults.List()
	writeJSON(w, http.StatusOK, map[string]any{
		"height": d.pool.Height(),
		"count":  len(list),
		"vaults": list,
	})
}

func (d *Daemon) handleCreateVault(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	var req vault.CreateVaultRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid CreateVaultRequest JSON"})
		return
	}
	v, err := d.vaults.CreateVault(&req, d.pool.Height())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "vault_created",
		"vault":  v,
	})
}

func (d *Daemon) handleApproveVaultRecovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	var req vault.ApproveRecoveryRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ApproveRecoveryRequest JSON"})
		return
	}
	v, err := d.vaults.ApproveRecovery(&req, d.pool.Height())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "recovery_approved",
		"vault":  v,
	})
}

func (d *Daemon) handleCancelVaultRecovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	var req vault.CancelRecoveryRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid CancelRecoveryRequest JSON"})
		return
	}
	v, err := d.vaults.CancelRecovery(&req, d.pool.Height())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "recovery_canceled_by_owner",
		"vault":  v,
	})
}

func (d *Daemon) handleExecuteVaultRecovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req struct {
		VaultID pqcrypto.Hash `json:"vault_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid vault_id JSON"})
		return
	}
	v, gas, err := d.vaults.ExecuteRecovery(req.VaultID, d.pool.Height())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "recovery_executed",
		"vm_gas":     gas,
		"vault":      v,
	})
}

func (d *Daemon) handleListValidators(w http.ResponseWriter, r *http.Request) {
	h := d.pool.Height()
	pol := d.staking.Policy()
	list := d.staking.List()
	active := d.staking.ActiveRoster()
	writeJSON(w, http.StatusOK, map[string]any{
		"height":              h,
		"epoch_blocks":        pol.EpochBlocks,
		"next_epoch_height":   d.staking.NextEpochBoundary(h),
		"min_stake_atomic":    pol.MinStakeAtomic,
		"min_stake_qtp":       monetary.FormatQTP(pol.MinStakeAtomic),
		"unbond_delay_blocks": pol.UnbondDelayBlocks,
		"active_count":        len(active),
		"validators":          list,
	})
}

func (d *Daemon) handleRegisterValidator(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	var req staking.RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid RegisterRequest JSON"})
		return
	}
	rec, err := d.staking.Register(&req, d.pool.Height())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":    "validator_registered",
		"validator": rec,
	})
}

func (d *Daemon) handleUnbondValidator(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	var req staking.UnbondRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid UnbondRequest JSON"})
		return
	}
	rec, err := d.staking.Unbond(&req, d.pool.Height())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if d.bft.enabled() {
		d.bft.UpdateRoster(d.staking.ActiveRoster())
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":    "validator_unbonding",
		"validator": rec,
	})
}

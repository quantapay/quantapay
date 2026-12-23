package node

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"pqpay/pkg/buildinfo"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/staking"
	"pqpay/pkg/vault"
	"pqpay/pkg/zkpool"
)

func (d *Daemon) handleListVaults(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	if d.vaults == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "vault manager unavailable"})
		return
	}
	list := d.vaults.List()
	writeJSON(w, http.StatusOK, map[string]any{
		"height": d.pool.Height(),
		"count":  len(list),
		"vaults": list,
	})
}

func (d *Daemon) handleCreateVault(w http.ResponseWriter, r *http.Request) {
	if d.rejectIfModuleFrozen(w, "vault") {
		return
	}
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
	if d.rejectIfModuleFrozen(w, "vault") {
		return
	}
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
	if d.rejectIfModuleFrozen(w, "vault") {
		return
	}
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
	if d.rejectIfModuleFrozen(w, "vault") {
		return
	}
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
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	if d.staking == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "staking registry unavailable"})
		return
	}
	h := d.pool.Height()
	pol := d.staking.Policy()
	list := d.staking.List()
	active := d.staking.ActiveRoster()
	totalStake := d.staking.TotalActiveStake()
	totalVoting := d.staking.TotalVotingWeight()
	satActive, satThreshold, satCapBps, minSatVals := d.staking.SaturationInfo()
	effMinStake := pol.EffectiveMinStakeAtomic(h)
	writeJSON(w, http.StatusOK, map[string]any{
		"height":                        h,
		"node_version":                  buildinfo.Version,
		"epoch_blocks":                  pol.EpochBlocks,
		"next_epoch_height":             d.staking.NextEpochBoundary(h),
		"min_stake_atomic":              effMinStake,
		"min_stake_qtp":                 monetary.FormatQTP(effMinStake),
		"min_stake_bootstrap_atomic":    pol.MinStakeBootstrapAtomic,
		"min_stake_ceiling_atomic":      pol.MinStakeAtomic,
		"min_stake_ceiling_qtp":         monetary.FormatQTP(pol.MinStakeAtomic),
		"min_stake_ramp_blocks":         pol.MinStakeRampBlocks,
		"min_delegation_atomic":         staking.MinDelegationAtomic(),
		"min_delegation_qtp":            monetary.FormatQTP(staking.MinDelegationAtomic()),
		"unbond_delay_blocks":           pol.UnbondDelayBlocks,
		"max_activations_per_epoch":     pol.MaxActivationsPerEpoch,
		"bootstrap_guard_blocks":        pol.BootstrapGuardBlocks,
		"require_on_chain_bond":         pol.RequireOnChainBond,
		"genesis_auto_bond_bps":         pol.GenesisAutoBondBps,
		"genesis_auto_bond_target_qtp":  monetary.FormatQTP(pol.GenesisAutoBondTargetAtomic),
		"max_validators":                staking.MaxValidators,
		"max_delegation_multiplier":     pol.MaxDelegationMultiplier,
		"saturation_cap_bps":            satCapBps,
		"min_validators_for_saturation": minSatVals,
		"saturation_active":             satActive,
		"saturation_threshold_atomic":   satThreshold,
		"saturation_threshold_qtp":      monetary.FormatQTP(satThreshold),
		"staking_escrow_address":        zkpool.StakingEscrowAddress().Encode(),
		"total_active_stake_atomic":     totalStake,
		"total_active_stake_qtp":        monetary.FormatQTP(totalStake),
		"total_voting_weight_atomic":    totalVoting,
		"total_voting_weight_qtp":       monetary.FormatQTP(totalVoting),
		"quorum_stake_qtp":              monetary.FormatQTP(zkpool.WeightedQuorumThresholdFor(totalVoting, d.pool.StrictChainID())),
		"delegation_count":              d.staking.DelegationCount(),
		"delegation_kv":                 d.staking.DiskStats(),
		"active_count":                  len(active),
		"fleet_upgrade":                 d.FleetUpgradeStatus(),
		"validators":                    list,
	})
}

func (d *Daemon) useConsensusStakingSync() bool {
	return (d.bft != nil && d.bft.enabled()) || (d.net != nil && d.net.PeerCount() > 0)
}

func (d *Daemon) submitConsensusStakingOp(op zkpool.StateOp, bondTx *zkpool.ZKTransaction) (pqcrypto.Hash, error) {
	if err := d.staking.ValidateStateOp(op, d.pool.Height()+1, d.pool); err != nil {
		return pqcrypto.Hash{}, err
	}
	if !d.admitStateOp(op) {
		return pqcrypto.Hash{}, errors.New("staking state op rejected by mempool (duplicate, frozen, or full)")
	}
	if bondTx != nil && !d.pool.IsZKTransactionCommitted(bondTx) {
		if err := d.SubmitRawZKTransaction(bondTx); err != nil {
			oid := op.OpID()
			d.mu.Lock()
			delete(d.stateOpPool, oid)
			d.mu.Unlock()
			return pqcrypto.Hash{}, fmt.Errorf("bond_tx admission failed: %w", err)
		}
	}
	if d.net != nil {
		_ = d.net.BroadcastStateOp(op)
	}
	d.wakeBFT()
	return op.OpID(), nil
}

func (d *Daemon) handleRegisterValidator(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	// Allow up to 512 KiB so an optional full Goldilocks zk-STARK BondTx fits cleanly.
	r.Body = http.MaxBytesReader(w, r.Body, 512<<10)
	var req staking.RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid RegisterRequest JSON"})
		return
	}
	if d.useConsensusStakingSync() {
		op, err := staking.EncodeRegisterOp(&req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		opID, err := d.submitConsensusStakingOp(op, req.BondTx)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":               "validator_registered",
			"consensus_replicated": true,
			"op_id":                opID.Hex(),
		})
		return
	}
	// Validate against an overlay and admit req.BondTx BEFORE mutating d.staking so a failed
	// bond transaction never leaves the in-memory staking registry out of sync.
	if _, err := d.staking.NewOverlay().RegisterWithPool(&req, d.pool.Height(), d.pool); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if req.BondTx != nil && !d.pool.IsZKTransactionCommitted(req.BondTx) {
		if err := d.SubmitRawZKTransaction(req.BondTx); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bond_tx admission failed: " + err.Error()})
			return
		}
	}
	rec, err := d.staking.RegisterWithPool(&req, d.pool.Height(), d.pool)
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
	if d.useConsensusStakingSync() {
		op, err := staking.EncodeUnbondOp(&req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		opID, err := d.submitConsensusStakingOp(op, nil)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":               "validator_unbonding",
			"consensus_replicated": true,
			"op_id":                opID.Hex(),
		})
		return
	}
	rec, err := d.staking.Unbond(&req, d.pool.Height())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if d.bft.enabled() {
		d.bft.UpdateWeightedRoster(d.staking.ActiveWeights())
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":    "validator_unbonding",
		"validator": rec,
	})
}

func (d *Daemon) handleListDelegations(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	if d.staking == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "staking registry unavailable"})
		return
	}
	var filter pqcrypto.Hash
	if q := strings.TrimSpace(r.URL.Query().Get("delegator")); q != "" {
		h, err := pqcrypto.ParseHash(strings.TrimPrefix(q, "0x"))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid delegator pk hash"})
			return
		}
		filter = h
	}
	list := d.staking.ListDelegations(filter)
	writeJSON(w, http.StatusOK, map[string]any{
		"height":                d.pool.Height(),
		"min_delegation_atomic": staking.MinDelegationAtomic(),
		"min_delegation_qtp":    monetary.FormatQTP(staking.MinDelegationAtomic()),
		"require_on_chain_bond": d.staking.Policy().RequireOnChainBond,
		"count":                 len(list),
		"delegations":           list,
	})
}

func (d *Daemon) handleDelegate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 512<<10)
	var req staking.DelegateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid DelegateRequest JSON"})
		return
	}
	if d.useConsensusStakingSync() {
		op, err := staking.EncodeDelegateOp(&req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		opID, err := d.submitConsensusStakingOp(op, req.BondTx)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":               "delegated",
			"consensus_replicated": true,
			"op_id":                opID.Hex(),
		})
		return
	}
	// Validate against an overlay and admit req.BondTx BEFORE mutating d.staking.
	if _, err := d.staking.NewOverlay().DelegateWithPool(&req, d.pool.Height(), d.pool); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if req.BondTx != nil && !d.pool.IsZKTransactionCommitted(req.BondTx) {
		if err := d.SubmitRawZKTransaction(req.BondTx); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "delegation bond_tx admission failed: " + err.Error()})
			return
		}
	}
	rec, err := d.staking.DelegateWithPool(&req, d.pool.Height(), d.pool)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if d.bft.enabled() {
		d.bft.UpdateWeightedRoster(d.staking.ActiveWeights())
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "delegated",
		"delegation": rec,
	})
}

func (d *Daemon) handleUndelegate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	var req staking.UndelegateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid UndelegateRequest JSON"})
		return
	}
	if d.useConsensusStakingSync() {
		op, err := staking.EncodeUndelegateOp(&req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		opID, err := d.submitConsensusStakingOp(op, nil)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":               "delegation_unbonding",
			"consensus_replicated": true,
			"op_id":                opID.Hex(),
		})
		return
	}
	rec, err := d.staking.Undelegate(&req, d.pool.Height())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if d.bft.enabled() {
		d.bft.UpdateWeightedRoster(d.staking.ActiveWeights())
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "delegation_unbonding",
		"delegation": rec,
	})
}

func (d *Daemon) handleClaimStakingRewards(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128<<10)
	var req staking.ClaimRewardsRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ClaimRewardsRequest JSON"})
		return
	}
	if d.useConsensusStakingSync() {
		op, err := staking.EncodeClaimOp(&req)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		opID, err := d.submitConsensusStakingOp(op, nil)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"status":               "rewards_claimed",
			"consensus_replicated": true,
			"op_id":                opID.Hex(),
		})
		return
	}
	claimed, rec, err := d.staking.ClaimRewards(&req, d.pool.Height())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	d.persistLocked()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "rewards_claimed",
		"claimed_atomic": claimed,
		"claimed_qtp":    monetary.FormatQTP(claimed),
		"delegation":     rec,
	})
}

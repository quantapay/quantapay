package staking

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"sort"
	"strings"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

const (
	rewardScaleE12 uint64 = 1_000_000_000_000
	MaxDelegations        = 16384
)

// DelegationRecord tracks a normal user's stake delegated under an ACTIVE validator,
// accruing O(1) pro-rata block rewards (minus validator commission) and sharing slashing risk.
type DelegationRecord struct {
	ID                   pqcrypto.Hash `json:"id"`
	DelegatorPKHash      pqcrypto.Hash `json:"delegator_pk_hash"`
	RewardAddress        string        `json:"reward_address"`
	ValidatorID          pqcrypto.Hash `json:"validator_id"`
	ValidatorMoniker     string        `json:"validator_moniker,omitempty"`
	AmountAtomic         uint64        `json:"amount_atomic"`
	AmountQTP            string        `json:"amount_qtp"`
	BondTxHash           pqcrypto.Hash `json:"bond_tx_hash,omitempty"`
	BondVerified         bool          `json:"bond_verified"`
	RewardDebtE12        uint64        `json:"reward_debt_e12,omitempty"`
	PendingRewardsAtomic uint64        `json:"pending_rewards_atomic"`
	PendingRewardsQTP    string        `json:"pending_rewards_qtp"`
	TotalClaimedAtomic   uint64        `json:"total_claimed_atomic"`
	TotalClaimedQTP      string        `json:"total_claimed_qtp"`
	Status               string        `json:"status"` // ACTIVE | UNBONDING
	DelegatedHeight      uint64        `json:"delegated_height"`
	UnbondCompleteHeight uint64        `json:"unbond_complete_height,omitempty"`
	SlashedCount         uint64        `json:"slashed_count,omitempty"`
	HasClaimed           bool          `json:"has_claimed,omitempty"`
	LastClaimNonce       uint64        `json:"last_claim_nonce,omitempty"`
	HasDelegated         bool          `json:"has_delegated,omitempty"`
	LastDelegateNonce    uint64        `json:"last_delegate_nonce,omitempty"`
}

func (d *DelegationRecord) refreshFormatted() {
	d.AmountQTP = monetary.FormatQTP(d.AmountAtomic)
	d.PendingRewardsQTP = monetary.FormatQTP(d.PendingRewardsAtomic)
	d.TotalClaimedQTP = monetary.FormatQTP(d.TotalClaimedAtomic)
}

// DelegateRequest is signed by the user's ML-DSA-87 SpendKey to delegate QTP under a validator.
type DelegateRequest struct {
	ValidatorID   pqcrypto.Hash               `json:"validator_id"`
	RewardAddress string                      `json:"reward_address"`
	AmountAtomic  uint64                      `json:"amount_atomic"`
	Nonce         uint64                      `json:"nonce"`
	DelegatorSig  *pqcrypto.SignatureEnvelope `json:"delegator_sig"`
	BondTx        *zkpool.ZKTransaction       `json:"bond_tx,omitempty"`
}

// UndelegateRequest is signed by the delegator's ML-DSA-87 SpendKey to begin unbonding.
type UndelegateRequest struct {
	ValidatorID  pqcrypto.Hash               `json:"validator_id"`
	Height       uint64                      `json:"height"`
	DelegatorSig *pqcrypto.SignatureEnvelope `json:"delegator_sig"`
}

// ClaimRewardsRequest is signed by the delegator's ML-DSA-87 SpendKey to claim accrued yield.
type ClaimRewardsRequest struct {
	ValidatorID  pqcrypto.Hash               `json:"validator_id"`
	Nonce        uint64                      `json:"nonce"`
	DelegatorSig *pqcrypto.SignatureEnvelope `json:"delegator_sig"`
}

// DelegationID derives the canonical unique ID for a (delegator, validator) delegation position.
func DelegationID(delegatorPKHash, validatorID pqcrypto.Hash) pqcrypto.Hash {
	return pqcrypto.HashDomain("pqpay.stake.delegation.id.v1", delegatorPKHash[:], validatorID[:])
}

// DelegateDigest computes the canonical SHA3-256 digest signed with ML-DSA-87 to delegate.
func DelegateDigest(validatorID pqcrypto.Hash, rewardAddr string, amountAtomic, nonce uint64) pqcrypto.Hash {
	var buf [16]byte
	binary.LittleEndian.PutUint64(buf[0:8], amountAtomic)
	binary.LittleEndian.PutUint64(buf[8:16], nonce)
	return pqcrypto.HashDomain(CtxStakeDelegate, validatorID[:], []byte(strings.TrimSpace(rewardAddr)), buf[:])
}

// UndelegateDigest computes the canonical SHA3-256 digest signed with ML-DSA-87 to undelegate.
func UndelegateDigest(validatorID pqcrypto.Hash, height uint64) pqcrypto.Hash {
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], height)
	return pqcrypto.HashDomain(CtxStakeUndeleg, validatorID[:], buf[:])
}

// ClaimRewardsDigest computes the canonical SHA3-256 digest signed with ML-DSA-87 to claim rewards.
func ClaimRewardsDigest(validatorID pqcrypto.Hash, nonce uint64) pqcrypto.Hash {
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], nonce)
	return pqcrypto.HashDomain(CtxStakeClaim, validatorID[:], buf[:])
}

// SignDelegate builds an ML-DSA-87 signed delegation request for an everyday user wallet.
func SignDelegate(id *pqcrypto.Identity, validatorID pqcrypto.Hash, rewardAddr string, amountAtomic, nonce uint64) (*DelegateRequest, error) {
	if id == nil {
		return nil, errors.New("nil identity")
	}
	digest := DelegateDigest(validatorID, rewardAddr, amountAtomic, nonce)
	sig, err := pqcrypto.SignMessage(id.SpendKey, CtxStakeDelegate, digest[:])
	if err != nil {
		return nil, err
	}
	return &DelegateRequest{
		ValidatorID:   validatorID,
		RewardAddress: strings.TrimSpace(rewardAddr),
		AmountAtomic:  amountAtomic,
		Nonce:         nonce,
		DelegatorSig:  sig,
	}, nil
}

// SignUndelegate builds an ML-DSA-87 signed undelegation request.
func SignUndelegate(id *pqcrypto.Identity, validatorID pqcrypto.Hash, height uint64) (*UndelegateRequest, error) {
	if id == nil {
		return nil, errors.New("nil identity")
	}
	digest := UndelegateDigest(validatorID, height)
	sig, err := pqcrypto.SignMessage(id.SpendKey, CtxStakeUndeleg, digest[:])
	if err != nil {
		return nil, err
	}
	return &UndelegateRequest{
		ValidatorID:  validatorID,
		Height:       height,
		DelegatorSig: sig,
	}, nil
}

// SignClaimRewards builds an ML-DSA-87 signed reward claim request.
func SignClaimRewards(id *pqcrypto.Identity, validatorID pqcrypto.Hash, nonce uint64) (*ClaimRewardsRequest, error) {
	if id == nil {
		return nil, errors.New("nil identity")
	}
	digest := ClaimRewardsDigest(validatorID, nonce)
	sig, err := pqcrypto.SignMessage(id.SpendKey, CtxStakeClaim, digest[:])
	if err != nil {
		return nil, err
	}
	return &ClaimRewardsRequest{
		ValidatorID:  validatorID,
		Nonce:        nonce,
		DelegatorSig: sig,
	}, nil
}

func mulDivU64(a, b, denom uint64) uint64 {
	if denom == 0 || a == 0 || b == 0 {
		return 0
	}
	hi, lo := bits.Mul64(a, b)
	if hi >= denom {
		return ^uint64(0)
	}
	q, _ := bits.Div64(hi, lo, denom)
	return q
}

func (r *Registry) livePendingLocked(d *DelegationRecord, v *ValidatorRecord) uint64 {
	if d == nil {
		return 0
	}
	pending := d.PendingRewardsAtomic
	if v != nil && d.Status == StatusActive && d.AmountAtomic > 0 && v.AccRewardPerStakeE12 > d.RewardDebtE12 {
		delta := v.AccRewardPerStakeE12 - d.RewardDebtE12
		earned := mulDivU64(d.AmountAtomic, delta, rewardScaleE12)
		if pending+earned >= pending {
			pending += earned
		}
	}
	return pending
}

func (r *Registry) settleDelegationLocked(d *DelegationRecord, v *ValidatorRecord) {
	if d == nil || v == nil {
		return
	}
	d.PendingRewardsAtomic = r.livePendingLocked(d, v)
	d.RewardDebtE12 = v.AccRewardPerStakeE12
	d.refreshFormatted()
}

func (r *Registry) recomputeValidatorDelegationTotalsLocked() {
	for _, v := range r.validators {
		v.DelegatedStakeAtomic = 0
		v.DelegatorCount = 0
	}
	for _, d := range r.delegations {
		if d.Status != StatusActive || d.AmountAtomic == 0 {
			continue
		}
		if v, ok := r.validators[d.ValidatorID]; ok {
			v.DelegatedStakeAtomic += d.AmountAtomic
			v.DelegatorCount++
		}
	}
	for _, v := range r.validators {
		v.refreshFormatted()
	}
}

// MaxDelegationForValidator returns the maximum allowed delegated stake (atomic units) for a
// validator with the given self-bond and multiplier cap (0 = unlimited).
func MaxDelegationForValidator(selfBondAtomic, multiplier uint64) uint64 {
	if multiplier == 0 || selfBondAtomic == 0 {
		return 0
	}
	hi, lo := bits.Mul64(selfBondAtomic, multiplier)
	if hi != 0 {
		return ^uint64(0)
	}
	return lo
}

// MinDelegationAtomic returns the minimum QTP delegation (10 QTP) so everyday holders can participate.
func MinDelegationAtomic() uint64 {
	return DefaultMinDelegationQTP * monetary.AtomicUnitsPerCoin
}

// Delegate verifies an ML-DSA-87 delegation without a pool (fails if RequireOnChainBond is enabled).
func (r *Registry) Delegate(req *DelegateRequest, currentHeight uint64) (*DelegationRecord, error) {
	return r.DelegateWithPool(req, currentHeight, nil)
}

// DelegateWithPool verifies the delegator's ML-DSA-87 signature, validates the target ACTIVE validator,
// enforces real zk-STARK bond locking when RequireOnChainBond is true (or BondTx is provided),
// prevents bond replay, and updates the validator's effective BFT voting weight.
func (r *Registry) DelegateWithPool(req *DelegateRequest, currentHeight uint64, pool *zkpool.ZKPool) (*DelegationRecord, error) {
	return r.delegateWithPoolMode(req, currentHeight, pool, false)
}

func (r *Registry) delegateWithPoolMode(req *DelegateRequest, currentHeight uint64, pool *zkpool.ZKPool, allowCommittedBond bool) (*DelegationRecord, error) {
	if req == nil || req.DelegatorSig == nil || req.DelegatorSig.Alg != pqcrypto.SigAlgMLDSA87 {
		return nil, errors.New("valid ML-DSA-87 delegator_sig required")
	}
	if req.ValidatorID.IsZero() {
		return nil, errors.New("validator_id required")
	}
	rewardAddr := strings.TrimSpace(req.RewardAddress)
	if rewardAddr == "" {
		return nil, errors.New("reward_address (qtpzk1...) required")
	}
	if _, err := zkpool.ParseZKAddress(rewardAddr); err != nil {
		return nil, fmt.Errorf("invalid reward_address: %w", err)
	}
	digest := DelegateDigest(req.ValidatorID, rewardAddr, req.AmountAtomic, req.Nonce)
	if err := pqcrypto.VerifyMessage(req.DelegatorSig, CtxStakeDelegate, digest[:]); err != nil {
		return nil, fmt.Errorf("invalid ML-DSA-87 delegation signature: %w", err)
	}
	delPKHash := pqcrypto.PubKeyHash(req.DelegatorSig)

	r.mu.RLock()
	requireBond := r.policy.RequireOnChainBond
	r.mu.RUnlock()

	minDel := MinDelegationAtomic()
	effectiveAmt := req.AmountAtomic
	var bondHash pqcrypto.Hash
	bondVerified := false

	if requireBond || req.BondTx != nil {
		if req.BondTx == nil {
			return nil, errors.New("on-chain zk-STARK bond_tx locking real QTP into protocol staking escrow is required by active staking policy")
		}
		if pool == nil {
			return nil, errors.New("ZKPool required to verify on-chain delegation bond_tx")
		}
		bonded, bh, err := verifyDelegationBond(pool, req.BondTx, req.ValidatorID, delPKHash, minDel, allowCommittedBond)
		if err != nil {
			return nil, fmt.Errorf("on-chain delegation bond verification failed: %w", err)
		}
		if req.AmountAtomic > 0 && bonded < req.AmountAtomic {
			return nil, fmt.Errorf("bond_tx locked %s, less than declared delegation %s",
				monetary.FormatQTP(bonded), monetary.FormatQTP(req.AmountAtomic))
		}
		effectiveAmt = bonded
		bondHash = bh
		bondVerified = true
	}

	if effectiveAmt < minDel {
		return nil, fmt.Errorf("delegation %s below minimum required %s",
			monetary.FormatQTP(effectiveAmt), monetary.FormatQTP(minDel))
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	v, ok := r.validators[req.ValidatorID]
	if !ok {
		return nil, errors.New("target validator not found")
	}
	if v.Status != StatusActive {
		return nil, fmt.Errorf("target validator is %s (must be ACTIVE to accept delegations)", v.Status)
	}
	if bondVerified && r.hasUsedBondLocked(bondHash) {
		return nil, errors.New("bond_tx has already been consumed by a prior bond or delegation")
	}
	if mult := r.policy.MaxDelegationMultiplier; mult > 0 {
		maxDel := MaxDelegationForValidator(v.StakeAtomic, mult)
		newTotalDel := v.DelegatedStakeAtomic + effectiveAmt
		if newTotalDel < v.DelegatedStakeAtomic || newTotalDel > maxDel {
			var remaining uint64
			if maxDel > v.DelegatedStakeAtomic {
				remaining = maxDel - v.DelegatedStakeAtomic
			}
			return nil, fmt.Errorf(
				"delegation %s would exceed validator %s delegation cap (%dx self-bond = %s max, %s remaining)",
				monetary.FormatQTP(effectiveAmt), v.Moniker, mult, monetary.FormatQTP(maxDel), monetary.FormatQTP(remaining),
			)
		}
	}
	delID := DelegationID(delPKHash, req.ValidatorID)
	existing, exists := r.getDelegationLocked(delID)
	if !exists && r.disk == nil && r.parent == nil && len(r.delegations) >= MaxDelegations {
		return nil, errors.New("delegation registry at capacity")
	}

	var rec *DelegationRecord
	prevActive := false
	if exists {
		if existing.HasDelegated && req.Nonce <= existing.LastDelegateNonce {
			return nil, fmt.Errorf("stale or replayed delegate nonce %d (must be > %d)", req.Nonce, existing.LastDelegateNonce)
		}
		if existing.Status == StatusUnbonding {
			return nil, errors.New("existing delegation to this validator is UNBONDING; wait for unbonding cooldown to finish before re-delegating")
		}
		prevActive = existing.Status == StatusActive
		r.settleDelegationLocked(existing, v)
		existing.AmountAtomic += effectiveAmt
		existing.RewardAddress = rewardAddr
		existing.ValidatorMoniker = v.Moniker
		if bondVerified {
			existing.BondTxHash = bondHash
			existing.BondVerified = true
		}
		existing.DelegatedHeight = currentHeight
		existing.HasDelegated = true
		existing.LastDelegateNonce = req.Nonce
		existing.refreshFormatted()
		rec = existing
	} else {
		rec = &DelegationRecord{
			ID:                delID,
			DelegatorPKHash:   delPKHash,
			RewardAddress:     rewardAddr,
			ValidatorID:       req.ValidatorID,
			ValidatorMoniker:  v.Moniker,
			AmountAtomic:      effectiveAmt,
			BondTxHash:        bondHash,
			BondVerified:      bondVerified,
			RewardDebtE12:     v.AccRewardPerStakeE12,
			Status:            StatusActive,
			DelegatedHeight:   currentHeight,
			HasDelegated:      true,
			LastDelegateNonce: req.Nonce,
		}
		rec.refreshFormatted()
	}

	if err := r.putDelegationLocked(rec); err != nil {
		return nil, fmt.Errorf("persist delegation: %w", err)
	}
	if bondVerified {
		if err := r.recordUsedBondLocked(bondHash); err != nil {
			return nil, fmt.Errorf("persist used delegation bond: %w", err)
		}
	}
	v.DelegatedStakeAtomic += effectiveAmt
	if !prevActive {
		v.DelegatorCount++
	}
	v.refreshFormatted()
	cp := *rec
	return &cp, nil
}

// Undelegate verifies an ML-DSA-87 undelegation signature, settles pending rewards,
// immediately removes the delegated weight from the validator, and starts the unbonding cooldown.
func (r *Registry) Undelegate(req *UndelegateRequest, currentHeight uint64) (*DelegationRecord, error) {
	if req == nil || req.DelegatorSig == nil || req.DelegatorSig.Alg != pqcrypto.SigAlgMLDSA87 {
		return nil, errors.New("valid ML-DSA-87 delegator_sig required")
	}
	if req.ValidatorID.IsZero() {
		return nil, errors.New("validator_id required")
	}
	digest := UndelegateDigest(req.ValidatorID, req.Height)
	if err := pqcrypto.VerifyMessage(req.DelegatorSig, CtxStakeUndeleg, digest[:]); err != nil {
		return nil, fmt.Errorf("invalid ML-DSA-87 undelegate signature: %w", err)
	}
	delPKHash := pqcrypto.PubKeyHash(req.DelegatorSig)
	delID := DelegationID(delPKHash, req.ValidatorID)

	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.getDelegationLocked(delID)
	if !ok {
		return nil, errors.New("delegation not found")
	}
	if d.Status != StatusActive {
		return nil, fmt.Errorf("delegation is already %s", d.Status)
	}
	v, hasVal := r.validators[d.ValidatorID]
	if hasVal {
		r.settleDelegationLocked(d, v)
	}
	oldAmt := d.AmountAtomic
	d.Status = StatusUnbonding
	d.UnbondCompleteHeight = currentHeight + r.policy.UnbondDelayBlocks
	d.refreshFormatted()
	if err := r.putDelegationLocked(d); err != nil {
		return nil, fmt.Errorf("persist undelegation: %w", err)
	}
	if hasVal {
		if v.DelegatedStakeAtomic >= oldAmt {
			v.DelegatedStakeAtomic -= oldAmt
		} else {
			v.DelegatedStakeAtomic = 0
		}
		if v.DelegatorCount > 0 {
			v.DelegatorCount--
		}
		v.refreshFormatted()
	}
	cp := *d
	return &cp, nil
}

// ClaimRewards settles live accrued block rewards for the signed delegator and marks them claimed.
func (r *Registry) ClaimRewards(req *ClaimRewardsRequest, currentHeight uint64) (uint64, *DelegationRecord, error) {
	if req == nil || req.DelegatorSig == nil || req.DelegatorSig.Alg != pqcrypto.SigAlgMLDSA87 {
		return 0, nil, errors.New("valid ML-DSA-87 delegator_sig required")
	}
	if req.ValidatorID.IsZero() {
		return 0, nil, errors.New("validator_id required")
	}
	digest := ClaimRewardsDigest(req.ValidatorID, req.Nonce)
	if err := pqcrypto.VerifyMessage(req.DelegatorSig, CtxStakeClaim, digest[:]); err != nil {
		return 0, nil, fmt.Errorf("invalid ML-DSA-87 claim signature: %w", err)
	}
	delPKHash := pqcrypto.PubKeyHash(req.DelegatorSig)
	delID := DelegationID(delPKHash, req.ValidatorID)

	r.mu.Lock()
	defer r.mu.Unlock()
	d, ok := r.getDelegationLocked(delID)
	if !ok {
		return 0, nil, errors.New("delegation not found")
	}
	if d.HasClaimed && req.Nonce <= d.LastClaimNonce {
		return 0, nil, fmt.Errorf("stale or replayed claim nonce %d (must be > %d)", req.Nonce, d.LastClaimNonce)
	}
	if v, ok := r.validators[d.ValidatorID]; ok {
		r.settleDelegationLocked(d, v)
	}
	claimed := d.PendingRewardsAtomic
	if claimed == 0 {
		return 0, nil, errors.New("no pending staking rewards to claim yet")
	}
	d.PendingRewardsAtomic = 0
	d.TotalClaimedAtomic += claimed
	d.HasClaimed = true
	d.LastClaimNonce = req.Nonce
	d.refreshFormatted()
	if err := r.putDelegationLocked(d); err != nil {
		return 0, nil, fmt.Errorf("persist claimed rewards: %w", err)
	}
	cp := *d
	_ = currentHeight
	return claimed, &cp, nil
}

// AccrueBlockReward distributes a finalized block's validator payout across participating
// ACTIVE validators (from QuorumCert signers, or all active validators in single-node mode)
// in O(1) time per validator using the 128-bit AccRewardPerStakeE12 accumulator.
func (r *Registry) AccrueBlockReward(signerValidatorIDs []pqcrypto.Hash, rewardAtomic uint64) {
	if rewardAtomic == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	isEligible := func(v *ValidatorRecord) bool {
		if v == nil || v.Status != StatusActive {
			return false
		}
		return v.EffectiveStake() > 0 || (v.Genesis && r.policy.GenesisAutoBondBps > 0)
	}
	var eligible []*ValidatorRecord
	if len(signerValidatorIDs) > 0 {
		seen := make(map[pqcrypto.Hash]bool, len(signerValidatorIDs))
		for _, id := range signerValidatorIDs {
			if seen[id] {
				continue
			}
			seen[id] = true
			if v, ok := r.validators[id]; ok && isEligible(v) {
				eligible = append(eligible, v)
			}
		}
	}
	if len(eligible) == 0 {
		for _, v := range r.validators {
			if isEligible(v) {
				eligible = append(eligible, v)
			}
		}
	}
	if len(eligible) == 0 {
		return
	}

	cappedWeights, _, satActive := r.cappedActiveWeightsLocked()
	var totalEligibleWeight uint64
	for _, v := range eligible {
		w := v.EffectiveStake()
		if w == 0 {
			w = 1
		}
		if satActive {
			if cw, ok := cappedWeights[v.ValidatorID]; ok {
				w = cw
			}
		}
		if totalEligibleWeight+w < totalEligibleWeight {
			totalEligibleWeight = ^uint64(0)
		} else {
			totalEligibleWeight += w
		}
	}
	if totalEligibleWeight == 0 {
		return
	}

	for _, v := range eligible {
		eff := v.EffectiveStake()
		w := eff
		if w == 0 {
			w = 1
		}
		if satActive {
			if cw, ok := cappedWeights[v.ValidatorID]; ok {
				w = cw
			}
		}
		valShare := mulDivU64(rewardAtomic, w, totalEligibleWeight)
		if valShare == 0 {
			continue
		}
		if eff == 0 {
			v.CommissionEarnedAtomic += valShare
			v.refreshFormatted()
			continue
		}
		commission := mulDivU64(valShare, uint64(v.CommissionBps), 10_000)
		v.CommissionEarnedAtomic += commission
		net := valShare - commission
		deltaE12 := mulDivU64(net, rewardScaleE12, eff)
		v.AccRewardPerStakeE12 += deltaE12
		v.refreshFormatted()
	}
}

// ListDelegations returns all delegations (or filtered to a specific delegatorPKHash if non-zero),
// populated with real-time accrued pending rewards.
func (r *Registry) ListDelegations(delegatorFilter pqcrypto.Hash) []*DelegationRecord {
	r.mu.RLock()
	defer r.mu.RUnlock()
	rawList := r.collectDelegationsByDelegatorLocked(delegatorFilter)
	out := make([]*DelegationRecord, 0, len(rawList))
	for _, cp := range rawList {
		if v, ok := r.validators[cp.ValidatorID]; ok {
			cp.ValidatorMoniker = v.Moniker
			cp.PendingRewardsAtomic = r.livePendingLocked(cp, v)
		}
		cp.refreshFormatted()
		out = append(out, cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Status != out[j].Status {
			return out[i].Status == StatusActive
		}
		return out[i].ID.Hex() < out[j].ID.Hex()
	})
	return out
}

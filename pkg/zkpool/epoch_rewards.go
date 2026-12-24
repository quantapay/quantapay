package zkpool

import (
	"crypto/mlkem"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"
	"sort"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
)

// PendingValidatorReward stores one validator's accrued, unminted epoch coinbase rewards
// in deterministic slice form for PoolSnapshot binary/JSON persistence.
type PendingValidatorReward struct {
	ValidatorID     pqcrypto.Hash `json:"validator_id"`
	PendingAtomic   uint64        `json:"pending_atomic"`
	LastPayoutEpoch uint64        `json:"last_payout_epoch,omitempty"`
}

// EpochRewardStats exposes live protocol-level epoch-batched reward state for /api/status & monitoring.
type EpochRewardStats struct {
	Enabled                bool   `json:"enabled"`
	ActiveAtCurrentHeight  bool   `json:"active_at_current_height"`
	EpochBlocks            uint64 `json:"epoch_blocks"`
	ActivationHeight       uint64 `json:"activation_height"`
	CurrentRewardEpoch     uint64 `json:"current_reward_epoch"`
	NextFounderPayoutBlock uint64 `json:"next_founder_payout_block"`
	PendingValidatorsCount int    `json:"pending_validators_count"`
	PendingValidatorAtomic uint64 `json:"pending_validator_atomic"`
	PendingValidatorQTP    string `json:"pending_validator_qtp"`
	PendingFounderAtomic   uint64 `json:"pending_founder_atomic"`
	PendingFounderQTP      string `json:"pending_founder_qtp"`
}

// DeterministicValidatorBlinding derives two canonical Goldilocks field elements from
// (height, parentRoot, proposerPKHash). This lets every peer cryptographically verify in O(1)
// that an epoch-batched ValOutput commits to the EXACT accrued reward amount (making hidden
// validator coinbase inflation mathematically impossible!) while preserving 100% spend privacy
// under the validator's secret SpendKey nullifier.
func DeterministicValidatorBlinding(height uint64, parentRoot stark.Digest, proposerPKHash pqcrypto.Hash) [2]stark.Elem {
	pr := parentRoot.Bytes()
	var out [2]stark.Elem
	var ctr uint32
	for slot := 0; slot < 2; {
		h := sha3.New256()
		h.Write([]byte("pqpay.validator.coinbase.blinding.v1"))
		var buf [12]byte
		binary.LittleEndian.PutUint64(buf[0:8], height)
		binary.LittleEndian.PutUint32(buf[8:12], ctr)
		h.Write(buf[:])
		h.Write(pr[:])
		h.Write(proposerPKHash[:])
		var sum [32]byte
		h.Sum(sum[:0])
		v := binary.LittleEndian.Uint64(sum[0:8])
		ctr++
		if v < stark.ModP {
			out[slot] = stark.Elem(v)
			slot++
		}
	}
	return out
}

// coinbasePlan captures the exact deterministic shielded coinbase outputs and accrual state
// transitions for a single block height (supporting both legacy per-block and Phase 9.5 epoch-batched modes).
type coinbasePlan struct {
	batchingActive bool
	payoutEpoch    uint64

	// Validator coinbase plan
	flushVal      bool
	valMintAmount uint64 // Exact atomic value to seal into ValOutput (0 if accrued only)
	nextValPend   uint64 // Remaining unminted validator accrual after this block

	// Founder coinbase plan
	flushFnd      bool
	fndMintAmount uint64 // Exact atomic value to seal into FounderOutput (0 if accrued only)
	nextFndPend   uint64 // Remaining unminted founder accrual after this block
}

// planCoinbaseLocked computes the exact deterministic coinbase mint vs. accrual plan for nextHeight
// WITHOUT mutating pool state.
func (p *ZKPool) planCoinbaseLocked(nextHeight uint64, proposerID pqcrypto.Hash, valBlockPay, fndBlockPay uint64) (coinbasePlan, error) {
	if !p.policy.RewardBatchingActive(nextHeight) {
		return coinbasePlan{
			batchingActive: false,
			flushVal:       valBlockPay > 0,
			valMintAmount:  valBlockPay,
			nextValPend:    p.pendingValRewards[proposerID],
			flushFnd:       fndBlockPay > 0 && p.founderAddr != nil,
			fndMintAmount:  fndBlockPay,
			nextFndPend:    p.pendingFounderReward,
		}, nil
	}

	payoutEpoch := p.policy.RewardPayoutEpoch(nextHeight)
	isBoundary := p.policy.IsRewardEpochBoundary(nextHeight)

	// Accumulate validator reward for this proposer.
	prevVal := p.pendingValRewards[proposerID]
	accVal, carry := bits.Add64(prevVal, valBlockPay, 0)
	if carry != 0 {
		return coinbasePlan{}, errors.New("pending validator reward overflow")
	}
	lastPaid := p.lastValPayoutEpoch[proposerID]
	flushVal := payoutEpoch > lastPaid && accVal > 0
	var valMint, nextValPend uint64
	if flushVal {
		valMint = accVal
		nextValPend = 0
	} else {
		nextValPend = accVal
	}

	// Accumulate Epoch-0 founder subsidy globally until the exact epoch boundary block
	// AND after any configured FounderVestingStartHeight cliff.
	accFnd, carry := bits.Add64(p.pendingFounderReward, fndBlockPay, 0)
	if carry != 0 {
		return coinbasePlan{}, errors.New("pending founder reward overflow")
	}
	vested := p.policy.FounderVestingStartHeight == 0 || nextHeight >= p.policy.FounderVestingStartHeight
	flushFnd := isBoundary && vested && accFnd > 0 && p.founderAddr != nil
	var fndMint, nextFndPend uint64
	if flushFnd {
		fndMint = accFnd
		nextFndPend = 0
	} else {
		nextFndPend = accFnd
	}

	return coinbasePlan{
		batchingActive: true,
		payoutEpoch:    payoutEpoch,
		flushVal:       flushVal,
		valMintAmount:  valMint,
		nextValPend:    nextValPend,
		flushFnd:       flushFnd,
		fndMintAmount:  fndMint,
		nextFndPend:    nextFndPend,
	}, nil
}

// commitCoinbaseAccrualLocked applies the planned accrual/flush mutations to pool state.
func (p *ZKPool) commitCoinbaseAccrualLocked(proposerID pqcrypto.Hash, plan coinbasePlan) {
	if !plan.batchingActive {
		return
	}
	if p.pendingValRewards == nil {
		p.pendingValRewards = make(map[pqcrypto.Hash]uint64)
	}
	if p.lastValPayoutEpoch == nil {
		p.lastValPayoutEpoch = make(map[pqcrypto.Hash]uint64)
	}
	if plan.flushVal {
		delete(p.pendingValRewards, proposerID)
		p.lastValPayoutEpoch[proposerID] = plan.payoutEpoch
	} else if plan.nextValPend > 0 {
		p.pendingValRewards[proposerID] = plan.nextValPend
	}
	p.pendingFounderReward = plan.nextFndPend
}

// verifyCoinbaseOutputsLocked strictly enforces both legacy per-block and Phase 9.5 epoch-batched
// Validator & Founder coinbase outputs, including O(1) cryptographic Poseidon commitment checks
// preventing any hidden coinbase inflation or premature/skipped payouts.
func (p *ZKPool) verifyCoinbaseOutputsLocked(b *ZKBlock) (coinbasePlan, error) {
	_, expectedFndSub := p.policy.BlockSubsidySplit(b.Height, p.totalMinted, p.founderMinted)
	if p.founderAddr == nil {
		expectedFndSub = 0
	}
	plan, err := p.planCoinbaseLocked(b.Height, b.ProposerPKHash, b.ValidatorPay, expectedFndSub)
	if err != nil {
		return coinbasePlan{}, err
	}

	if !plan.batchingActive {
		// Legacy per-block mode: disallow epoch-batched header fields and run exact legacy checks.
		if b.ValPayoutMinted != 0 || b.FounderPayoutMinted != 0 || b.ValPayoutOwnerPK != (stark.Digest{}) {
			return coinbasePlan{}, errors.New("consensus violation: epoch payout fields forbidden before reward batch activation")
		}
		if b.ValidatorPay == 0 && b.ValOutput != nil {
			return coinbasePlan{}, errors.New("consensus violation: unexpected validator output when validator payout is 0")
		}
		if err := p.verifyFounderOutputLocked(b); err != nil {
			return coinbasePlan{}, err
		}
		return plan, nil
	}

	// --- Phase 9.5 Epoch-Batched Mode ---
	// 1. Enforce exact Epoch-0 per-block founder accrual accounting.
	if p.founderAddr == nil {
		if b.FounderPay != 0 || b.FounderOutput != nil || b.FounderPayoutMinted != 0 {
			return coinbasePlan{}, errors.New("consensus violation: unexpected founder payout without canonical founder address")
		}
	} else {
		if b.FounderPay != expectedFndSub {
			return coinbasePlan{}, fmt.Errorf("consensus violation: founder accrual %d != required Epoch-0 subsidy %d", b.FounderPay, expectedFndSub)
		}
		if !plan.flushFnd {
			if b.FounderOutput != nil || b.FounderPayoutMinted != 0 {
				return coinbasePlan{}, fmt.Errorf("consensus violation: premature founder output at non-boundary height %d", b.Height)
			}
		} else {
			if b.FounderOutput == nil {
				return coinbasePlan{}, fmt.Errorf("consensus violation: missing mandatory epoch-boundary founder output at height %d", b.Height)
			}
			if b.FounderPayoutMinted != plan.fndMintAmount {
				return coinbasePlan{}, fmt.Errorf("consensus violation: founder epoch payout %d != accrued %d", b.FounderPayoutMinted, plan.fndMintAmount)
			}
			enc := b.FounderOutput.Encrypted
			if enc == nil || enc.KEMAlg != pqcrypto.KEMAlgMLKEM1024 || len(enc.KEMCiphertext) != mlkem.CiphertextSize1024 || len(enc.Ciphertext) < 26 {
				return coinbasePlan{}, errors.New("consensus violation: malformed ML-KEM-1024 encrypted epoch founder note")
			}
			wantBlinding := DeterministicFounderBlinding(b.Height, b.ParentRoot)
			wantCM := stark.PoseidonNoteCommitment(stark.NewElem(plan.fndMintAmount), stark.Zero, wantBlinding, p.founderAddr.OwnerPK)
			if b.FounderOutput.Commitment != wantCM {
				return coinbasePlan{}, errors.New("consensus violation: epoch founder output commitment does not match canonical Founder address & accrued amount")
			}
		}
	}

	// 2. Enforce exact Validator epoch accrual & anti-inflation Poseidon commitment proof!
	if !plan.flushVal {
		if b.ValOutput != nil || b.ValPayoutMinted != 0 || b.ValPayoutOwnerPK != (stark.Digest{}) {
			return coinbasePlan{}, fmt.Errorf("consensus violation: premature validator coinbase output at height %d (accruing for epoch %d)", b.Height, plan.payoutEpoch)
		}
	} else {
		if b.ValOutput == nil {
			return coinbasePlan{}, fmt.Errorf("consensus violation: missing mandatory epoch validator payout at height %d", b.Height)
		}
		if b.ValPayoutMinted != plan.valMintAmount {
			return coinbasePlan{}, fmt.Errorf("consensus violation: validator epoch payout %d != accrued %d", b.ValPayoutMinted, plan.valMintAmount)
		}
		if b.ValPayoutOwnerPK == (stark.Digest{}) {
			return coinbasePlan{}, errors.New("consensus violation: missing ValPayoutOwnerPK for epoch validator payout verification")
		}
		enc := b.ValOutput.Encrypted
		if enc == nil || enc.KEMAlg != pqcrypto.KEMAlgMLKEM1024 || len(enc.KEMCiphertext) != mlkem.CiphertextSize1024 || len(enc.Ciphertext) < 26 {
			return coinbasePlan{}, errors.New("consensus violation: malformed ML-KEM-1024 encrypted epoch validator note")
		}
		wantBlinding := DeterministicValidatorBlinding(b.Height, b.ParentRoot, b.ProposerPKHash)
		wantCM := stark.PoseidonNoteCommitment(stark.NewElem(plan.valMintAmount), stark.Zero, wantBlinding, b.ValPayoutOwnerPK)
		if b.ValOutput.Commitment != wantCM {
			return coinbasePlan{}, errors.New("consensus violation: epoch validator output commitment mismatch (inflation/tampering rejected)")
		}
	}

	return plan, nil
}

// snapshotPendingValRewardsLocked exports pending validator accruals in deterministic sorted order.
func (p *ZKPool) snapshotPendingValRewardsLocked() []PendingValidatorReward {
	ids := make(map[pqcrypto.Hash]struct{}, len(p.pendingValRewards)+len(p.lastValPayoutEpoch))
	for id, v := range p.pendingValRewards {
		if v > 0 {
			ids[id] = struct{}{}
		}
	}
	for id, ep := range p.lastValPayoutEpoch {
		if ep > 0 {
			ids[id] = struct{}{}
		}
	}
	if len(ids) == 0 {
		return nil
	}
	out := make([]PendingValidatorReward, 0, len(ids))
	for id := range ids {
		out = append(out, PendingValidatorReward{
			ValidatorID:     id,
			PendingAtomic:   p.pendingValRewards[id],
			LastPayoutEpoch: p.lastValPayoutEpoch[id],
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ValidatorID.Hex() < out[j].ValidatorID.Hex()
	})
	return out
}

func hashPendingRewardsState(pendingFounder uint64, entries []PendingValidatorReward) pqcrypto.Hash {
	buf := make([]byte, 0, 12+len(entries)*48)
	var hdr [12]byte
	binary.LittleEndian.PutUint64(hdr[0:8], pendingFounder)
	binary.LittleEndian.PutUint32(hdr[8:12], uint32(len(entries)))
	buf = append(buf, hdr[:]...)
	for _, e := range entries {
		var rec [48]byte
		copy(rec[0:32], e.ValidatorID[:])
		binary.LittleEndian.PutUint64(rec[32:40], e.PendingAtomic)
		binary.LittleEndian.PutUint64(rec[40:48], e.LastPayoutEpoch)
		buf = append(buf, rec[:]...)
	}
	return pqcrypto.HashDomain("pqpay.pending_rewards_root.v1", buf)
}

func (p *ZKPool) pendingRewardsRootLocked() pqcrypto.Hash {
	return hashPendingRewardsState(p.pendingFounderReward, p.snapshotPendingValRewardsLocked())
}

func (p *ZKPool) pendingRewardsRootAfterPlanLocked(proposerID pqcrypto.Hash, plan coinbasePlan) pqcrypto.Hash {
	if !plan.batchingActive {
		return p.pendingRewardsRootLocked()
	}
	ids := make(map[pqcrypto.Hash]struct{}, len(p.pendingValRewards)+len(p.lastValPayoutEpoch)+1)
	for id, v := range p.pendingValRewards {
		if v > 0 {
			ids[id] = struct{}{}
		}
	}
	for id, ep := range p.lastValPayoutEpoch {
		if ep > 0 {
			ids[id] = struct{}{}
		}
	}
	if plan.flushVal || plan.nextValPend > 0 {
		ids[proposerID] = struct{}{}
	} else {
		delete(ids, proposerID)
	}
	out := make([]PendingValidatorReward, 0, len(ids))
	for id := range ids {
		pend := p.pendingValRewards[id]
		lastEp := p.lastValPayoutEpoch[id]
		if id == proposerID {
			if plan.flushVal {
				pend = 0
				lastEp = plan.payoutEpoch
			} else {
				pend = plan.nextValPend
			}
		}
		if pend == 0 && lastEp == 0 {
			continue
		}
		out = append(out, PendingValidatorReward{
			ValidatorID:     id,
			PendingAtomic:   pend,
			LastPayoutEpoch: lastEp,
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ValidatorID.Hex() < out[j].ValidatorID.Hex()
	})
	return hashPendingRewardsState(plan.nextFndPend, out)
}

// EpochRewardStats returns live epoch-batched coinbase accrual & schedule telemetry.
func (p *ZKPool) EpochRewardStats() EpochRewardStats {
	p.mu.RLock()
	defer p.mu.RUnlock()

	var totalPendVal uint64
	pendCount := 0
	for _, v := range p.pendingValRewards {
		if v > 0 {
			totalPendVal += v
			pendCount++
		}
	}
	act := p.policy.EffectiveRewardBatchActivationHeight()
	nextFnd := p.policy.NextRewardEpochBoundary(p.height)
	if p.policy.FounderVestingStartHeight > 0 && p.height < p.policy.FounderVestingStartHeight {
		nextFnd = p.policy.NextRewardEpochBoundary(p.policy.FounderVestingStartHeight - 1)
	}
	return EpochRewardStats{
		Enabled:                p.policy.RewardBatchEpochBlocks > 1,
		ActiveAtCurrentHeight:  p.policy.RewardBatchingActive(p.height),
		EpochBlocks:            p.policy.RewardBatchEpochBlocks,
		ActivationHeight:       act,
		CurrentRewardEpoch:     p.policy.RewardPayoutEpoch(p.height),
		NextFounderPayoutBlock: nextFnd,
		PendingValidatorsCount: pendCount,
		PendingValidatorAtomic: totalPendVal,
		PendingValidatorQTP:    monetary.FormatQTP(totalPendVal),
		PendingFounderAtomic:   p.pendingFounderReward,
		PendingFounderQTP:      monetary.FormatQTP(p.pendingFounderReward),
	}
}

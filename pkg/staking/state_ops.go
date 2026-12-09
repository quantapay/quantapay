package staking

import (
	"encoding/json"
	"errors"
	"fmt"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

// EncodeRegisterOp wraps a signed RegisterRequest into a consensus-replicated StateOp.
func EncodeRegisterOp(req *RegisterRequest) (zkpool.StateOp, error) {
	if req == nil {
		return zkpool.StateOp{}, errors.New("nil RegisterRequest")
	}
	b, err := json.Marshal(req)
	if err != nil {
		return zkpool.StateOp{}, err
	}
	return zkpool.StateOp{Kind: zkpool.StateOpStakeRegister, Payload: b}, nil
}

// EncodeUnbondOp wraps a signed UnbondRequest into a consensus-replicated StateOp.
func EncodeUnbondOp(req *UnbondRequest) (zkpool.StateOp, error) {
	if req == nil {
		return zkpool.StateOp{}, errors.New("nil UnbondRequest")
	}
	b, err := json.Marshal(req)
	if err != nil {
		return zkpool.StateOp{}, err
	}
	return zkpool.StateOp{Kind: zkpool.StateOpStakeUnbond, Payload: b}, nil
}

// EncodeDelegateOp wraps a signed DelegateRequest into a consensus-replicated StateOp.
func EncodeDelegateOp(req *DelegateRequest) (zkpool.StateOp, error) {
	if req == nil {
		return zkpool.StateOp{}, errors.New("nil DelegateRequest")
	}
	b, err := json.Marshal(req)
	if err != nil {
		return zkpool.StateOp{}, err
	}
	return zkpool.StateOp{Kind: zkpool.StateOpStakeDelegate, Payload: b}, nil
}

// EncodeUndelegateOp wraps a signed UndelegateRequest into a consensus-replicated StateOp.
func EncodeUndelegateOp(req *UndelegateRequest) (zkpool.StateOp, error) {
	if req == nil {
		return zkpool.StateOp{}, errors.New("nil UndelegateRequest")
	}
	b, err := json.Marshal(req)
	if err != nil {
		return zkpool.StateOp{}, err
	}
	return zkpool.StateOp{Kind: zkpool.StateOpStakeUndelegate, Payload: b}, nil
}

// EncodeClaimOp wraps a signed ClaimRewardsRequest into a consensus-replicated StateOp.
func EncodeClaimOp(req *ClaimRewardsRequest) (zkpool.StateOp, error) {
	if req == nil {
		return zkpool.StateOp{}, errors.New("nil ClaimRewardsRequest")
	}
	b, err := json.Marshal(req)
	if err != nil {
		return zkpool.StateOp{}, err
	}
	return zkpool.StateOp{Kind: zkpool.StateOpStakeClaim, Payload: b}, nil
}

// ExtractBondTx returns any embedded shielded BondTx inside a Register/Delegate StateOp so
// nodes can automatically admit & gossip the companion zk-STARK bond tx.
func ExtractBondTx(op zkpool.StateOp) *zkpool.ZKTransaction {
	switch op.Kind {
	case zkpool.StateOpStakeRegister:
		var req RegisterRequest
		if json.Unmarshal(op.Payload, &req) == nil {
			return req.BondTx
		}
	case zkpool.StateOpStakeDelegate:
		var req DelegateRequest
		if json.Unmarshal(op.Payload, &req) == nil {
			return req.BondTx
		}
	}
	return nil
}

// ValidateStateOp dry-runs an incoming StateOp against an isolated snapshot clone of the registry
// so BFT nodes can verify ML-DSA signatures and staking constraints BEFORE prevoting on a block
// without mutating live staking state!
func (r *Registry) ValidateStateOp(op zkpool.StateOp, height uint64, pool *zkpool.ZKPool) error {
	if err := op.ValidateBasic(); err != nil {
		return err
	}
	snap := r.Snapshot()
	clone := Restore(snap.Policy, nil, snap)
	_, err := clone.applyStateOpInternal(op, height, pool, true)
	return err
}

// ApplyStateOp deterministically executes a consensus-committed staking StateOp at exact blockHeight.
// Returns (rosterChanged, err) so BFT nodes immediately refresh stake-weighted rosters in lockstep.
func (r *Registry) ApplyStateOp(op zkpool.StateOp, blockHeight uint64, pool *zkpool.ZKPool) (bool, error) {
	if err := op.ValidateBasic(); err != nil {
		return false, err
	}
	return r.applyStateOpInternal(op, blockHeight, pool, true)
}

func (r *Registry) applyStateOpInternal(op zkpool.StateOp, height uint64, pool *zkpool.ZKPool, allowCommittedBond bool) (bool, error) {
	switch op.Kind {
	case zkpool.StateOpStakeRegister:
		var req RegisterRequest
		if err := json.Unmarshal(op.Payload, &req); err != nil {
			return false, fmt.Errorf("decode RegisterRequest op: %w", err)
		}
		_, err := r.registerWithPoolMode(&req, height, pool, allowCommittedBond)
		return false, err

	case zkpool.StateOpStakeUnbond:
		var req UnbondRequest
		if err := json.Unmarshal(op.Payload, &req); err != nil {
			return false, fmt.Errorf("decode UnbondRequest op: %w", err)
		}
		_, err := r.Unbond(&req, height)
		return err == nil, err

	case zkpool.StateOpStakeDelegate:
		var req DelegateRequest
		if err := json.Unmarshal(op.Payload, &req); err != nil {
			return false, fmt.Errorf("decode DelegateRequest op: %w", err)
		}
		_, err := r.delegateWithPoolMode(&req, height, pool, allowCommittedBond)
		return err == nil, err

	case zkpool.StateOpStakeUndelegate:
		var req UndelegateRequest
		if err := json.Unmarshal(op.Payload, &req); err != nil {
			return false, fmt.Errorf("decode UndelegateRequest op: %w", err)
		}
		_, err := r.Undelegate(&req, height)
		return err == nil, err

	case zkpool.StateOpStakeClaim:
		var req ClaimRewardsRequest
		if err := json.Unmarshal(op.Payload, &req); err != nil {
			return false, fmt.Errorf("decode ClaimRewardsRequest op: %w", err)
		}
		_, _, err := r.ClaimRewards(&req, height)
		return false, err

	default:
		return false, fmt.Errorf("unsupported staking StateOp kind %d", op.Kind)
	}
}

// VerifyStateOpBondHelper selects pending vs committed bond verification cleanly.
func verifyValidatorBond(pool *zkpool.ZKPool, tx *zkpool.ZKTransaction, valID pqcrypto.Hash, minStake uint64, allowCommitted bool) (uint64, pqcrypto.Hash, error) {
	if allowCommitted {
		return zkpool.VerifyStakingBondTxCommitted(pool, tx, valID, minStake)
	}
	return zkpool.VerifyStakingBondTx(pool, tx, valID, minStake)
}

func verifyDelegationBond(pool *zkpool.ZKPool, tx *zkpool.ZKTransaction, valID, delID pqcrypto.Hash, minAmt uint64, allowCommitted bool) (uint64, pqcrypto.Hash, error) {
	if allowCommitted {
		return zkpool.VerifyDelegationBondTxCommitted(pool, tx, valID, delID, minAmt)
	}
	return zkpool.VerifyDelegationBondTx(pool, tx, valID, delID, minAmt)
}

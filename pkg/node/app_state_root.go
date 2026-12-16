package node

import (
	"encoding/json"

	"pqpay/pkg/directory"
	"pqpay/pkg/monetary"
	"pqpay/pkg/oracle"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/staking"
	"pqpay/pkg/subscription"
)

type consensusValidatorCore struct {
	ValidatorID          pqcrypto.Hash `json:"validator_id"`
	Moniker              string        `json:"moniker"`
	RewardAddress        string        `json:"reward_address,omitempty"`
	StakeAtomic          uint64        `json:"stake_atomic"`
	BondTxHash           pqcrypto.Hash `json:"bond_tx_hash,omitempty"`
	BondVerified         bool          `json:"bond_verified"`
	Status               string        `json:"status"`
	Genesis              bool          `json:"genesis"`
	RegisteredHeight     uint64        `json:"registered_height"`
	ActivationHeight     uint64        `json:"activation_height"`
	UnbondCompleteHeight uint64        `json:"unbond_complete_height,omitempty"`
	SlashedCount         uint64        `json:"slashed_count"`
}

type consensusDelegationCore struct {
	ID                   pqcrypto.Hash `json:"id"`
	DelegatorPKHash      pqcrypto.Hash `json:"delegator_pk_hash"`
	RewardAddress        string        `json:"reward_address"`
	ValidatorID          pqcrypto.Hash `json:"validator_id"`
	AmountAtomic         uint64        `json:"amount_atomic"`
	BondTxHash           pqcrypto.Hash `json:"bond_tx_hash,omitempty"`
	BondVerified         bool          `json:"bond_verified"`
	Status               string        `json:"status"`
	DelegatedHeight      uint64        `json:"delegated_height"`
	UnbondCompleteHeight uint64        `json:"unbond_complete_height,omitempty"`
	SlashedCount         uint64        `json:"slashed_count,omitempty"`
}

type consensusStakingCore struct {
	Policy      staking.Policy            `json:"policy"`
	Validators  []consensusValidatorCore  `json:"validators,omitempty"`
	UsedBonds   []pqcrypto.Hash           `json:"used_bonds,omitempty"`
	Delegations []consensusDelegationCore `json:"delegations,omitempty"`
}

type consensusRuntimeCore struct {
	Version            uint32          `json:"version"`
	MinTxFee           uint64          `json:"min_tx_fee"`
	MaxBlockGas        uint64          `json:"max_block_gas"`
	ZeroKnowledgeMode  bool            `json:"zero_knowledge_mode"`
	Policy             monetary.Policy `json:"policy"`
	ActiveSTARKVersion uint32          `json:"active_stark_version"`
}

// ComputeAppStateRoot deterministically hashes all consensus-relevant auxiliary application
// state (staking core, directory, oracle, subscriptions, and runtime core) using zero Go
// map iteration and excluding local-only reward claim counters so honest replicas match bit-for-bit.
func (d *Daemon) ComputeAppStateRoot() pqcrypto.Hash {
	if d == nil {
		return pqcrypto.Hash{}
	}

	var stakeBytes, dirBytes, oracleBytes, subBytes, rtBytes []byte

	if d.staking != nil {
		ss := d.staking.Snapshot()
		if ss != nil {
			core := consensusStakingCore{
				Policy:    ss.Policy,
				UsedBonds: ss.UsedBonds,
			}
			if len(ss.Validators) > 0 {
				core.Validators = make([]consensusValidatorCore, 0, len(ss.Validators))
				for _, v := range ss.Validators {
					if v == nil {
						continue
					}
					core.Validators = append(core.Validators, consensusValidatorCore{
						ValidatorID:          v.ValidatorID,
						Moniker:              v.Moniker,
						RewardAddress:        v.RewardAddress,
						StakeAtomic:          v.StakeAtomic,
						BondTxHash:           v.BondTxHash,
						BondVerified:         v.BondVerified,
						Status:               v.Status,
						Genesis:              v.Genesis,
						RegisteredHeight:     v.RegisteredHeight,
						ActivationHeight:     v.ActivationHeight,
						UnbondCompleteHeight: v.UnbondCompleteHeight,
						SlashedCount:         v.SlashedCount,
					})
				}
			}
			if len(ss.Delegations) > 0 {
				core.Delegations = make([]consensusDelegationCore, 0, len(ss.Delegations))
				for _, del := range ss.Delegations {
					if del == nil {
						continue
					}
					core.Delegations = append(core.Delegations, consensusDelegationCore{
						ID:                   del.ID,
						DelegatorPKHash:      del.DelegatorPKHash,
						RewardAddress:        del.RewardAddress,
						ValidatorID:          del.ValidatorID,
						AmountAtomic:         del.AmountAtomic,
						BondTxHash:           del.BondTxHash,
						BondVerified:         del.BondVerified,
						Status:               del.Status,
						DelegatedHeight:      del.DelegatedHeight,
						UnbondCompleteHeight: del.UnbondCompleteHeight,
						SlashedCount:         del.SlashedCount,
					})
				}
			}
			stakeBytes, _ = json.Marshal(&core)
		}
	}

	if d.directory != nil {
		if ds := d.directory.Snapshot(); ds != nil {
			dirBytes, _ = json.Marshal(ds)
		}
	} else {
		dirBytes, _ = json.Marshal(&directory.Snapshot{})
	}

	if d.oracle != nil {
		if osnap := d.oracle.Snapshot(); osnap != nil {
			oracleBytes, _ = json.Marshal(osnap)
		}
	} else {
		oracleBytes, _ = json.Marshal(&oracle.Snapshot{})
	}

	if d.subscriptions != nil {
		if ssnap := d.subscriptions.Snapshot(); ssnap != nil {
			subBytes, _ = json.Marshal(ssnap)
		}
	} else {
		subBytes, _ = json.Marshal(&subscription.Snapshot{})
	}

	if d.host != nil {
		if rt := d.host.ActiveRuntime(); rt != nil {
			rc := consensusRuntimeCore{
				Version:            rt.Version,
				MinTxFee:           rt.MinTxFee,
				MaxBlockGas:        rt.MaxBlockGas,
				ZeroKnowledgeMode:  rt.ZeroKnowledgeMode,
				Policy:             rt.Policy,
				ActiveSTARKVersion: rt.Crypto.ActiveSTARKVersion,
			}
			rtBytes, _ = json.Marshal(&rc)
		}
	}

	return pqcrypto.HashDomain("pqpay.app_state_root.v1", stakeBytes, dirBytes, oracleBytes, subBytes, rtBytes)
}

package zkpool

import (
	"errors"
	"fmt"

	"pqpay/pkg/pqcrypto"
)

const (
	// MaxStateOpsPerBlock bounds consensus-replicated staking/registry mutations per block.
	MaxStateOpsPerBlock = 32
	// MaxStateOpPayloadBytes bounds each signed StateOp payload (fits ML-DSA sig + optional 253 KB STARK BondTx).
	MaxStateOpPayloadBytes = 512 << 10
)

// StateOpKind identifies an ML-DSA-signed, consensus-replicated state mutation carried inside ZKBlock.StateOps.
type StateOpKind uint8

const (
	StateOpStakeRegister     StateOpKind = 1
	StateOpStakeUnbond       StateOpKind = 2
	StateOpStakeDelegate     StateOpKind = 3
	StateOpStakeUndelegate   StateOpKind = 4
	StateOpStakeClaim        StateOpKind = 5
	StateOpDirectoryRegister StateOpKind = 6
	StateOpOraclePriceVote   StateOpKind = 7
	StateOpSubCreate         StateOpKind = 8
	StateOpSubPull           StateOpKind = 9
	StateOpSubTopUp          StateOpKind = 10
	StateOpSubCancel         StateOpKind = 11
	StateOpSwapLock          StateOpKind = 12
	StateOpSwapClaim         StateOpKind = 13
	StateOpSwapRefund              StateOpKind = 14
	StateOpSwapPunish              StateOpKind = 15
	StateOpStakeSlashEquivocation  StateOpKind = 16
)

// StateOp wraps a signed protocol state transition (e.g., validator registration or delegation)
// so every BFT validator and full node applies the exact same mutation at the exact same block height.
type StateOp struct {
	Kind    StateOpKind `json:"kind"`
	Payload []byte      `json:"payload"`
}

// OpID returns the canonical SHA3-256 identifier for deduplication and block header commitment.
func (op StateOp) OpID() pqcrypto.Hash {
	return pqcrypto.HashDomain("pqpay.stateop.v1", []byte{byte(op.Kind)}, op.Payload)
}

// ValidateBasic checks structural bounds before deserialization.
func (op StateOp) ValidateBasic() error {
	if op.Kind < StateOpStakeRegister || op.Kind > StateOpStakeSlashEquivocation {
		return fmt.Errorf("unknown state op kind: %d", op.Kind)
	}
	if len(op.Payload) == 0 {
		return errors.New("empty state op payload")
	}
	if len(op.Payload) > MaxStateOpPayloadBytes {
		return fmt.Errorf("state op payload %d exceeds limit %d", len(op.Payload), MaxStateOpPayloadBytes)
	}
	return nil
}

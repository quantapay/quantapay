package zkpool

import "strings"

// MainnetMVMActivationHeight freezes non-core peripheral L1 modules at Mainnet Genesis
// until Day 90 (90 * 28,800 blocks @ 3s), concentrating initial audit and operational
// surface on shielded payments (ShieldedAIR), HotStuff BFT, staking, and non-XMR HTLC swaps.
const MainnetMVMActivationHeight uint64 = 2_592_000

// MVMSchedule configures per-module activation block heights (0 = active from Genesis).
type MVMSchedule struct {
	OracleActivationHeight       uint64 `json:"oracle_activation_height"`
	SubscriptionActivationHeight uint64 `json:"subscription_activation_height"`
	GovernanceActivationHeight   uint64 `json:"governance_activation_height"`
	DirectoryActivationHeight    uint64 `json:"directory_activation_height"`
	XMRSwapActivationHeight      uint64 `json:"xmr_swap_activation_height"`
	QUSDActivationHeight         uint64 `json:"qusd_activation_height"`
	ContractsActivationHeight    uint64 `json:"contracts_activation_height"`
	VaultActivationHeight        uint64 `json:"vault_activation_height"`
}

// DefaultMainnetMVMSchedule freezes all peripheral L1 modules until MainnetMVMActivationHeight (Day 90).
func DefaultMainnetMVMSchedule() MVMSchedule {
	return MVMSchedule{
		OracleActivationHeight:       MainnetMVMActivationHeight,
		SubscriptionActivationHeight: MainnetMVMActivationHeight,
		GovernanceActivationHeight:   MainnetMVMActivationHeight,
		DirectoryActivationHeight:    MainnetMVMActivationHeight,
		XMRSwapActivationHeight:      MainnetMVMActivationHeight,
		QUSDActivationHeight:         MainnetMVMActivationHeight,
		ContractsActivationHeight:    MainnetMVMActivationHeight,
		VaultActivationHeight:        MainnetMVMActivationHeight,
	}
}

// DefaultTestnetMVMSchedule keeps all modules active from height 0 for testnet/devnet iteration.
func DefaultTestnetMVMSchedule() MVMSchedule {
	return MVMSchedule{}
}

// MVMScheduleForChain returns the canonical MVM module activation schedule for chainID.
func MVMScheduleForChain(chainID string) MVMSchedule {
	if strings.TrimSpace(chainID) == MainnetChainID {
		return DefaultMainnetMVMSchedule()
	}
	return DefaultTestnetMVMSchedule()
}

// ActivationHeight returns the configured activation height for a named peripheral module (0 = always enabled).
func (s MVMSchedule) ActivationHeight(module string) uint64 {
	switch strings.ToLower(strings.TrimSpace(module)) {
	case "oracle":
		return s.OracleActivationHeight
	case "subscription":
		return s.SubscriptionActivationHeight
	case "governance":
		return s.GovernanceActivationHeight
	case "directory":
		return s.DirectoryActivationHeight
	case "xmr_swap":
		return s.XMRSwapActivationHeight
	case "qusd":
		return s.QUSDActivationHeight
	case "contracts":
		return s.ContractsActivationHeight
	case "vault":
		return s.VaultActivationHeight
	default:
		return 0
	}
}

// IsModuleEnabled reports whether the named module is active at block height h.
func (s MVMSchedule) IsModuleEnabled(module string, height uint64) bool {
	act := s.ActivationHeight(module)
	return act == 0 || height >= act
}

// IsStateOpEnabled reports whether a StateOpKind is permitted at block height h.
// Core validator staking (StateOpStake*) and non-XMR HTLC swap ops remain enabled at Genesis;
// XMR asset locks are additionally checked by inspecting the StateOpSwapLock payload.
func (s MVMSchedule) IsStateOpEnabled(kind StateOpKind, height uint64) bool {
	switch kind {
	case StateOpStakeRegister, StateOpStakeUnbond, StateOpStakeDelegate, StateOpStakeUndelegate, StateOpStakeClaim, StateOpStakeSlashEquivocation:
		return true
	case StateOpSwapLock, StateOpSwapClaim, StateOpSwapRefund:
		return true
	case StateOpSwapPunish:
		return s.IsModuleEnabled("xmr_swap", height)
	case StateOpDirectoryRegister:
		return s.IsModuleEnabled("directory", height)
	case StateOpOraclePriceVote:
		return s.IsModuleEnabled("oracle", height)
	case StateOpSubCreate, StateOpSubPull, StateOpSubTopUp, StateOpSubCancel:
		return s.IsModuleEnabled("subscription", height)
	default:
		return false
	}
}

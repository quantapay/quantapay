// Package qusd implements QuantaPay's Phase 10.5B Stage-2 L1-only native stablecoin (qUSD)
// transparent-vault accounting engine.
//
// Core architectural guarantees (ZERO external L2, ZERO wrapped bridge vaults, ZERO Admin/Freeze keys):
//   1. 100% Transparent On-Chain Solvency: TotalCollateralQTP and TotalDebtQUSD are publicly auditable
//      at every block (eliminating hidden inflation while user payments remain shielded in MASP).
//   2. Strict Over-Collateralization (NO algorithmic death-spiral): 200% Safe Mint Floor, 150% Hard
//      Liquidation Threshold.
//   3. Instant Same-Block Stability Pool Liquidations: underwater vaults (<150% CR) are absorbed
//      immediately without slow auction slippage.
//   4. Hard $1.00 Direct Redemption Floor: any qUSD holder can redeem 1 qUSD for $1.00 of QTP
//      (minus 0.50% anti-spam fee) directly from the lowest-CR vault(s).
//   5. Conservative Global Debt Cap + Stale-Oracle Minting Pause (fail-safe).
package qusd

import (
	"errors"
	"fmt"
	"math/bits"
	"sort"
	"sync"

	"pqpay/pkg/monetary"
	"pqpay/pkg/oracle"
	"pqpay/pkg/pqcrypto"
)

const (
	// MicroQUSDPerQUSD scales qUSD to exact 6-decimal integers ($1.00 = 1_000_000 micro-qUSD).
	MicroQUSDPerQUSD uint64 = 1_000_000

	// MinCollateralRatioBps is the 150% hard liquidation threshold (15,000 bps).
	MinCollateralRatioBps uint64 = 15_000

	// SafeMintRatioBps is the 200% minimum collateral ratio required to mint new qUSD (20,000 bps).
	SafeMintRatioBps uint64 = 20_000

	// RedemptionFeeBps charges 0.50% (50 bps) on direct redemptions to deter spam while preserving
	// a hard $0.995-$1.00 market peg floor.
	RedemptionFeeBps uint64 = 50

	// DefaultDebtCapMicroQUSD caps Stage-2 bootstrap supply conservatively at $10,000,000 qUSD.
	DefaultDebtCapMicroQUSD uint64 = 10_000_000 * MicroQUSDPerQUSD
)

// Vault tracks one transparent on-chain QTP collateral vault backing qUSD debt.
type Vault struct {
	Owner               pqcrypto.Hash `json:"owner"`
	CollateralQTPAtomic uint64        `json:"collateral_qtp_atomic"`
	DebtMicroQUSD       uint64        `json:"debt_micro_qusd"`
}

// StabilityPosition tracks a Stability Pool depositor's qUSD stake and earned QTP liquidation gains.
type StabilityPosition struct {
	Depositor              pqcrypto.Hash `json:"depositor"`
	DepositMicroQUSD       uint64        `json:"deposit_micro_qusd"`
	EarnedCollateralAtomic uint64        `json:"earned_collateral_atomic"`
}

// Status exposes 100% transparent on-chain solvency metrics (zero hidden inflation).
type Status struct {
	TotalCollateralQTPAtomic uint64 `json:"total_collateral_qtp_atomic"`
	TotalCollateralQTP       string `json:"total_collateral_qtp"`
	TotalDebtMicroQUSD       uint64 `json:"total_debt_micro_qusd"`
	TotalDebtQUSD            string `json:"total_debt_qusd"`
	GlobalCRBps              uint64 `json:"global_cr_bps"`
	StabilityPoolMicroQUSD   uint64 `json:"stability_pool_micro_qusd"`
	DebtCapMicroQUSD         uint64 `json:"debt_cap_micro_qusd"`
	ActiveVaults             int    `json:"active_vaults"`
	HasAdminOrFreezeKey      bool   `json:"has_admin_or_freeze_key"` // Always false by protocol law
}

// CollateralRatioBps computes exact integer CR in basis points (10,000 = 100%) using 128-bit math.
// Returns ^uint64(0) when debt == 0.
func CollateralRatioBps(collateralQTPAtomic, debtMicroQUSD, priceMicroUSD uint64) uint64 {
	if debtMicroQUSD == 0 {
		return ^uint64(0)
	}
	if collateralQTPAtomic == 0 || priceMicroUSD == 0 {
		return 0
	}
	// collateralMicroUSD = collateralQTPAtomic * priceMicroUSD / 1e8
	hi, lo := bits.Mul64(collateralQTPAtomic, priceMicroUSD)
	if hi >= monetary.AtomicUnitsPerCoin {
		return ^uint64(0)
	}
	collatMicroUSD, _ := bits.Div64(hi, lo, monetary.AtomicUnitsPerCoin)
	// crBps = collatMicroUSD * 10_000 / debtMicroQUSD
	cHi, cLo := bits.Mul64(collatMicroUSD, 10_000)
	if cHi >= debtMicroQUSD {
		return ^uint64(0)
	}
	cr, _ := bits.Div64(cHi, cLo, debtMicroQUSD)
	return cr
}

// QTPForMicroUSD computes exact atomic QTP worth amountMicroUSD at priceMicroUSD.
func QTPForMicroUSD(amountMicroUSD, priceMicroUSD uint64) (uint64, error) {
	if priceMicroUSD == 0 {
		return 0, errors.New("invalid zero oracle price")
	}
	hi, lo := bits.Mul64(amountMicroUSD, monetary.AtomicUnitsPerCoin)
	if hi >= priceMicroUSD {
		return 0, errors.New("QTP conversion overflow")
	}
	q, _ := bits.Div64(hi, lo, priceMicroUSD)
	return q, nil
}

// Engine manages transparent L1 qUSD collateral vaults, Stability Pool liquidations, and Direct Redemptions.
type Engine struct {
	mu            sync.RWMutex
	debtCap       uint64
	vaults        map[pqcrypto.Hash]*Vault
	stabilityPool map[pqcrypto.Hash]*StabilityPosition
}

// New creates a fresh Stage-2 qUSD transparent-vault engine with zero admin/freeze privileges.
func New(debtCapMicroQUSD uint64) *Engine {
	if debtCapMicroQUSD == 0 {
		debtCapMicroQUSD = DefaultDebtCapMicroQUSD
	}
	return &Engine{
		debtCap:       debtCapMicroQUSD,
		vaults:        make(map[pqcrypto.Hash]*Vault),
		stabilityPool: make(map[pqcrypto.Hash]*StabilityPosition),
	}
}

func (e *Engine) totalDebtLocked() uint64 {
	var sum uint64
	for _, v := range e.vaults {
		sum += v.DebtMicroQUSD
	}
	return sum
}

func (e *Engine) totalCollateralLocked() uint64 {
	var sum uint64
	for _, v := range e.vaults {
		sum += v.CollateralQTPAtomic
	}
	return sum
}

func (e *Engine) totalStabilityLocked() uint64 {
	var sum uint64
	for _, p := range e.stabilityPool {
		sum += p.DepositMicroQUSD
	}
	return sum
}

// OpenOrAdjustVault adds QTP collateral and/or mints new qUSD subject to 200% Safe Mint CR,
// global Debt Cap, and live (non-stale) oracle price verification.
func (e *Engine) OpenOrAdjustVault(owner pqcrypto.Hash, addCollateralQTP, mintMicroQUSD, priceMicroUSD uint64, oracleStale bool) (*Vault, error) {
	if owner.IsZero() {
		return nil, errors.New("vault owner required")
	}
	if mintMicroQUSD > 0 {
		if oracleStale {
			return nil, errors.New("qUSD minting paused: BFT oracle feed is stale/frozen")
		}
		if priceMicroUSD < oracle.MinValidPriceMicroUSD {
			return nil, errors.New("qUSD minting requires valid BFT TWAP oracle price")
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	if mintMicroQUSD > 0 {
		totDebt := e.totalDebtLocked()
		if totDebt+mintMicroQUSD < totDebt || totDebt+mintMicroQUSD > e.debtCap {
			return nil, fmt.Errorf("qUSD global debt cap exceeded (current=%d + mint=%d > cap=%d)", totDebt, mintMicroQUSD, e.debtCap)
		}
	}

	v := e.vaults[owner]
	if v == nil {
		v = &Vault{Owner: owner}
	}
	newCollat := v.CollateralQTPAtomic + addCollateralQTP
	if newCollat < v.CollateralQTPAtomic {
		return nil, errors.New("collateral overflow")
	}
	newDebt := v.DebtMicroQUSD + mintMicroQUSD
	if newDebt < v.DebtMicroQUSD {
		return nil, errors.New("debt overflow")
	}
	if mintMicroQUSD > 0 {
		cr := CollateralRatioBps(newCollat, newDebt, priceMicroUSD)
		if cr < SafeMintRatioBps {
			return nil, fmt.Errorf("vault collateral ratio %d bps below safe mint floor %d bps (200%%)", cr, SafeMintRatioBps)
		}
	}
	v.CollateralQTPAtomic = newCollat
	v.DebtMicroQUSD = newDebt
	e.vaults[owner] = v
	cp := *v
	return &cp, nil
}

// RepayAndWithdraw burns qUSD debt and/or withdraws QTP collateral while preserving >= 150% CR.
func (e *Engine) RepayAndWithdraw(owner pqcrypto.Hash, repayMicroQUSD, withdrawQTP, priceMicroUSD uint64) (*Vault, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	v := e.vaults[owner]
	if v == nil {
		return nil, errors.New("vault not found")
	}
	if repayMicroQUSD > v.DebtMicroQUSD {
		repayMicroQUSD = v.DebtMicroQUSD
	}
	if withdrawQTP > v.CollateralQTPAtomic {
		return nil, errors.New("withdraw exceeds vault collateral")
	}
	newDebt := v.DebtMicroQUSD - repayMicroQUSD
	newCollat := v.CollateralQTPAtomic - withdrawQTP
	if newDebt > 0 && withdrawQTP > 0 {
		cr := CollateralRatioBps(newCollat, newDebt, priceMicroUSD)
		if cr < MinCollateralRatioBps {
			return nil, fmt.Errorf("withdrawal would drop vault CR to %d bps (< 150%% floor)", cr)
		}
	}
	v.DebtMicroQUSD = newDebt
	v.CollateralQTPAtomic = newCollat
	cp := *v
	if v.DebtMicroQUSD == 0 && v.CollateralQTPAtomic == 0 {
		delete(e.vaults, owner)
	}
	return &cp, nil
}

// DepositStabilityPool locks qUSD into the instant same-block liquidation Stability Pool.
func (e *Engine) DepositStabilityPool(depositor pqcrypto.Hash, amountMicroQUSD uint64) error {
	if depositor.IsZero() || amountMicroQUSD == 0 {
		return errors.New("valid depositor and positive amount required")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.stabilityPool[depositor]
	if p == nil {
		p = &StabilityPosition{Depositor: depositor}
		e.stabilityPool[depositor] = p
	}
	p.DepositMicroQUSD += amountMicroQUSD
	return nil
}

// LiquidateVault executes an instant same-block Stability Pool liquidation on any vault whose
// collateral ratio has dropped strictly below 150% (MinCollateralRatioBps).
func (e *Engine) LiquidateVault(targetOwner pqcrypto.Hash, priceMicroUSD uint64) (debtClearedMicroQUSD, seizedQTPAtomic uint64, err error) {
	if priceMicroUSD < oracle.MinValidPriceMicroUSD {
		return 0, 0, errors.New("valid oracle price required for liquidation")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	v := e.vaults[targetOwner]
	if v == nil || v.DebtMicroQUSD == 0 {
		return 0, 0, errors.New("vault has no active debt")
	}
	cr := CollateralRatioBps(v.CollateralQTPAtomic, v.DebtMicroQUSD, priceMicroUSD)
	if cr >= MinCollateralRatioBps {
		return 0, 0, fmt.Errorf("vault is healthy (CR=%d bps >= %d bps)", cr, MinCollateralRatioBps)
	}
	poolTotal := e.totalStabilityLocked()
	if poolTotal < v.DebtMicroQUSD {
		return 0, 0, fmt.Errorf("insufficient Stability Pool liquidity (%d < debt %d)", poolTotal, v.DebtMicroQUSD)
	}

	debtToClear := v.DebtMicroQUSD
	collatSeized := v.CollateralQTPAtomic

	// Deterministic pro-rata distribution across Stability Pool depositors.
	depositors := make([]*StabilityPosition, 0, len(e.stabilityPool))
	for _, p := range e.stabilityPool {
		if p.DepositMicroQUSD > 0 {
			depositors = append(depositors, p)
		}
	}
	sort.Slice(depositors, func(i, j int) bool {
		return depositors[i].Depositor.Hex() < depositors[j].Depositor.Hex()
	})

	var burnedSum, creditedSum uint64
	for idx, p := range depositors {
		var burnShare, gainShare uint64
		if debtToClear == poolTotal {
			burnShare = p.DepositMicroQUSD
			if idx == len(depositors)-1 {
				gainShare = collatSeized - creditedSum
			} else {
				hiG, loG := bits.Mul64(collatSeized, p.DepositMicroQUSD)
				gainShare, _ = bits.Div64(hiG, loG, poolTotal)
			}
		} else if idx == len(depositors)-1 {
			burnShare = debtToClear - burnedSum
			gainShare = collatSeized - creditedSum
		} else {
			hiB, loB := bits.Mul64(debtToClear, p.DepositMicroQUSD)
			burnShare, _ = bits.Div64(hiB, loB, poolTotal)
			hiG, loG := bits.Mul64(collatSeized, p.DepositMicroQUSD)
			gainShare, _ = bits.Div64(hiG, loG, poolTotal)
		}
		if burnShare > p.DepositMicroQUSD {
			burnShare = p.DepositMicroQUSD
		}
		p.DepositMicroQUSD -= burnShare
		p.EarnedCollateralAtomic += gainShare
		burnedSum += burnShare
		creditedSum += gainShare
	}
	if burnedSum < debtToClear {
		rem := debtToClear - burnedSum
		for _, p := range depositors {
			if rem == 0 {
				break
			}
			take := rem
			if take > p.DepositMicroQUSD {
				take = p.DepositMicroQUSD
			}
			p.DepositMicroQUSD -= take
			burnedSum += take
			rem -= take
		}
	}

	delete(e.vaults, targetOwner)
	return debtToClear, collatSeized, nil
}

// RedeemQUSD enforces the hard $1.00 peg floor: burns amountMicroQUSD against the lowest-CR
// active vault(s) and delivers $1.00 of QTP per qUSD minus the 0.50% redemption fee.
func (e *Engine) RedeemQUSD(amountMicroQUSD, priceMicroUSD uint64, oracleStale bool) (qtpDeliveredAtomic, feeQTPAtomic uint64, err error) {
	if amountMicroQUSD == 0 {
		return 0, 0, errors.New("redemption amount must be positive")
	}
	if oracleStale || priceMicroUSD < oracle.MinValidPriceMicroUSD {
		return 0, 0, errors.New("direct redemption requires fresh BFT TWAP oracle price")
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	active := make([]*Vault, 0, len(e.vaults))
	var totalDebt uint64
	for _, v := range e.vaults {
		if v.DebtMicroQUSD > 0 && v.CollateralQTPAtomic > 0 {
			// Skip underwater (< 100% CR) vaults so redeemers never receive less than $1.00/qUSD;
			// underwater vaults must be cleared via Stability Pool liquidation.
			if CollateralRatioBps(v.CollateralQTPAtomic, v.DebtMicroQUSD, priceMicroUSD) < 10_000 {
				continue
			}
			active = append(active, v)
			totalDebt += v.DebtMicroQUSD
		}
	}
	if amountMicroQUSD > totalDebt {
		return 0, 0, fmt.Errorf("redemption %d exceeds total solvent system debt %d", amountMicroQUSD, totalDebt)
	}
	// Deterministic lowest-CR-first redemption order (tie-break by Owner hex).
	sort.Slice(active, func(i, j int) bool {
		ci := CollateralRatioBps(active[i].CollateralQTPAtomic, active[i].DebtMicroQUSD, priceMicroUSD)
		cj := CollateralRatioBps(active[j].CollateralQTPAtomic, active[j].DebtMicroQUSD, priceMicroUSD)
		if ci != cj {
			return ci < cj
		}
		return active[i].Owner.Hex() < active[j].Owner.Hex()
	})

	type vaultDelta struct {
		v        *Vault
		takeDebt uint64
		needQTP  uint64
	}
	var deltas []vaultDelta
	remaining := amountMicroQUSD
	var grossQTP uint64
	for _, v := range active {
		if remaining == 0 {
			break
		}
		takeDebt := remaining
		if takeDebt > v.DebtMicroQUSD {
			takeDebt = v.DebtMicroQUSD
		}
		needQTP, err := QTPForMicroUSD(takeDebt, priceMicroUSD)
		if err != nil {
			return 0, 0, err
		}
		if needQTP > v.CollateralQTPAtomic {
			// Guard rounding edge at exact 100% CR: only clear debt backed by delivered collateral.
			continue
		}
		nextGross, carry := bits.Add64(grossQTP, needQTP, 0)
		if carry != 0 {
			return 0, 0, errors.New("redemption QTP total overflow")
		}
		deltas = append(deltas, vaultDelta{v: v, takeDebt: takeDebt, needQTP: needQTP})
		grossQTP = nextGross
		remaining -= takeDebt
	}
	if remaining > 0 {
		return 0, 0, errors.New("insufficient vault collateral to fulfill redemption")
	}
	for _, d := range deltas {
		d.v.DebtMicroQUSD -= d.takeDebt
		d.v.CollateralQTPAtomic -= d.needQTP
		if d.v.DebtMicroQUSD == 0 && d.v.CollateralQTPAtomic == 0 {
			delete(e.vaults, d.v.Owner)
		}
	}
	feeHi, feeLo := bits.Mul64(grossQTP, RedemptionFeeBps)
	feeQTP, _ := bits.Div64(feeHi, feeLo, 10_000)
	return grossQTP - feeQTP, feeQTP, nil
}

// StabilityPositionOf returns a snapshot of depositor's Stability Pool position.
func (e *Engine) StabilityPositionOf(depositor pqcrypto.Hash) (StabilityPosition, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	p := e.stabilityPool[depositor]
	if p == nil {
		return StabilityPosition{}, false
	}
	return *p, true
}

// Status returns 100% transparent on-chain solvency telemetry.
func (e *Engine) Status(priceMicroUSD uint64) Status {
	e.mu.RLock()
	defer e.mu.RUnlock()
	collat := e.totalCollateralLocked()
	debt := e.totalDebtLocked()
	return Status{
		TotalCollateralQTPAtomic: collat,
		TotalCollateralQTP:       monetary.FormatQTP(collat),
		TotalDebtMicroQUSD:       debt,
		TotalDebtQUSD:            oracle.FormatMicroUSD(debt),
		GlobalCRBps:              CollateralRatioBps(collat, debt, priceMicroUSD),
		StabilityPoolMicroQUSD:   e.totalStabilityLocked(),
		DebtCapMicroQUSD:         e.debtCap,
		ActiveVaults:             len(e.vaults),
		HasAdminOrFreezeKey:      false,
	}
}

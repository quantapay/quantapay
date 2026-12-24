package node

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math/bits"
	"sort"
	"strings"
	"sync"

	"pqpay/pkg/directory"
	"pqpay/pkg/monetary"
	"pqpay/pkg/oracle"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/staking"
	"pqpay/pkg/stark"
	"pqpay/pkg/subscription"
	"pqpay/pkg/swap"
	"pqpay/pkg/zkpool"
)

const (
	// DefaultMaxBlockTxs bounds shielded zk-STARK transactions per block under Phase 10.3
	// parallel verification, verified-tx caching, and 128-bit BlockAggAIR aggregation (512 txs/block).
	DefaultMaxBlockTxs = 512

	// DefaultTargetBlockTxs is the EIP-1559-style 50% block utilization equilibrium target.
	DefaultTargetBlockTxs = 256

	// maxFeeMultiplier caps dynamic congestion base fee at 100x MinTxFee (0.01 QTP at default floor)
	// so honest retail users never face runaway fee spikes.
	maxFeeMultiplier = 100

	// maxStateOpMempool bounds pending consensus-replicated staking ops in RAM.
	maxStateOpMempool = 256
)

// FeeMarketStats exposes live EIP-1559-style congestion fee market telemetry on /api/status.
type FeeMarketStats struct {
	BaseMinFeeAtomic      uint64 `json:"base_min_fee_atomic"`
	DynamicMinFeeAtomic   uint64 `json:"dynamic_min_fee_atomic"`
	DynamicMinFeeQTP      string `json:"dynamic_min_fee_qtp"`
	MaxBlockTxs           int    `json:"max_block_txs"`
	TargetBlockTxs        int    `json:"target_block_txs"`
	LastBlockTxs          int    `json:"last_block_txs"`
	CongestionPct         int    `json:"congestion_pct"`
	EvictedLowFeeTxsTotal uint64 `json:"evicted_low_fee_txs_total"`
}

type feeMarketState struct {
	mu             sync.Mutex
	maxBlockTxs    int
	targetBlockTxs int
	dynamicFee     uint64
	lastBlockTxs   int
	evictedTotal   uint64
}

func newFeeMarketState(baseMinFee uint64, maxBlockTxs int) *feeMarketState {
	if maxBlockTxs <= 0 {
		maxBlockTxs = DefaultMaxBlockTxs
	}
	target := maxBlockTxs / 2
	if target < 1 {
		target = 1
	}
	return &feeMarketState{
		maxBlockTxs:    maxBlockTxs,
		targetBlockTxs: target,
		dynamicFee:     baseMinFee,
	}
}

// EffectiveMinFee returns the active congestion-adjusted minimum transaction fee (>= floor).
func (f *feeMarketState) EffectiveMinFee(baseMinFee uint64) uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dynamicFee < baseMinFee {
		f.dynamicFee = baseMinFee
	}
	return f.dynamicFee
}

func feeMulDivU64(a, b, d uint64) uint64 {
	if d == 0 || a == 0 || b == 0 {
		return 0
	}
	hi, lo := bits.Mul64(a, b)
	if hi >= d {
		return ^uint64(0)
	}
	q, _ := bits.Div64(hi, lo, d)
	return q
}

// ObserveBlock updates the EIP-1559-style dynamic base fee after a finalized block commits:
//   - blockTxs > target: increases up to +12.5% per block proportional to excess
//   - blockTxs < target: decays up to -12.5% per block back down to baseMinFee floor
func (f *feeMarketState) ObserveBlock(blockTxs int, baseMinFee uint64) uint64 {
	if blockTxs < 0 {
		blockTxs = 0
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.dynamicFee < baseMinFee {
		f.dynamicFee = baseMinFee
	}
	f.lastBlockTxs = blockTxs
	if baseMinFee == 0 {
		return f.dynamicFee
	}
	hi, lo := bits.Mul64(baseMinFee, maxFeeMultiplier)
	maxFee := lo
	if hi != 0 {
		maxFee = ^uint64(0)
	}
	target := f.targetBlockTxs
	if target < 1 {
		target = 1
	}

	if blockTxs > target {
		excess := uint64(blockTxs - target)
		// delta = dynamicFee * excess / target / 8 (up to +12.5% at 2x target = full block)
		delta := feeMulDivU64(f.dynamicFee, excess, uint64(target)*8)
		if delta == 0 {
			delta = 1
		}
		if f.dynamicFee+delta > maxFee || f.dynamicFee+delta < f.dynamicFee {
			f.dynamicFee = maxFee
		} else {
			f.dynamicFee += delta
		}
	} else if blockTxs < target && f.dynamicFee > baseMinFee {
		slack := uint64(target - blockTxs)
		delta := feeMulDivU64(f.dynamicFee, slack, uint64(target)*8)
		if delta == 0 {
			delta = 1
		}
		if delta >= f.dynamicFee || f.dynamicFee-delta < baseMinFee {
			f.dynamicFee = baseMinFee
		} else {
			f.dynamicFee -= delta
		}
	}
	return f.dynamicFee
}

func (f *feeMarketState) recordEviction() {
	f.mu.Lock()
	f.evictedTotal++
	f.mu.Unlock()
}

func (f *feeMarketState) Stats(baseMinFee uint64) FeeMarketStats {
	f.mu.Lock()
	defer f.mu.Unlock()
	eff := f.dynamicFee
	if eff < baseMinFee {
		eff = baseMinFee
	}
	cong := 0
	if f.maxBlockTxs > 0 {
		cong = (f.lastBlockTxs * 100) / f.maxBlockTxs
		if cong > 100 {
			cong = 100
		}
	}
	return FeeMarketStats{
		BaseMinFeeAtomic:      baseMinFee,
		DynamicMinFeeAtomic:   eff,
		DynamicMinFeeQTP:      monetary.FormatQTP(eff),
		MaxBlockTxs:           f.maxBlockTxs,
		TargetBlockTxs:        f.targetBlockTxs,
		LastBlockTxs:          f.lastBlockTxs,
		CongestionPct:         cong,
		EvictedLowFeeTxsTotal: f.evictedTotal,
	}
}

// SyncBaseFloor adjusts the idle dynamic fee immediately when an oracle epoch lowers the
// USD-targeted base floor while the network is uncongested (below TargetBlockTxs).
func (f *feeMarketState) SyncBaseFloor(newBaseMinFee uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.lastBlockTxs < f.targetBlockTxs && f.dynamicFee > newBaseMinFee {
		f.dynamicFee = newBaseMinFee
	}
	if f.dynamicFee < newBaseMinFee {
		f.dynamicFee = newBaseMinFee
	}
}

// BaseMinTxFee returns the active epoch base minimum fee: the deterministic BFT 2/3 TWAP
// USD-targeted fee capped strictly at the governance runtime ceiling (ActiveRuntime.MinTxFee).
// When the oracle module is frozen by the MVM schedule (Mainnet Genesis Days 0-90), it locks
// cleanly to the static governance ceiling with zero dynamic oracle fee mutations.
func (d *Daemon) BaseMinTxFee() uint64 {
	ceiling := d.host.ActiveRuntime().MinTxFee
	if d.oracle == nil || !d.mvmSchedule.IsModuleEnabled("oracle", d.pool.Height()) {
		return ceiling
	}
	return d.oracle.AutoBaseFeeAtomic(ceiling)
}

// EffectiveMinFee returns the node's live congestion-adjusted minimum fee floor.
func (d *Daemon) EffectiveMinFee() uint64 {
	base := d.BaseMinTxFee()
	if d.feeMarket == nil {
		return base
	}
	return d.feeMarket.EffectiveMinFee(base)
}

// activeOracleWeights returns the active stake weights for oracle vote validation & quorum checks.
func (d *Daemon) activeOracleWeights() map[pqcrypto.Hash]uint64 {
	if d.staking != nil {
		if w := d.staking.ActiveWeights(); len(w) > 0 {
			return w
		}
	}
	if d.bft != nil && d.bft.enabled() {
		w, _, _ := d.bft.snapshotWeights()
		if len(w) > 0 {
			return w
		}
	}
	return nil
}

// insertMempoolWithPriorityLocked inserts tx into d.mempool; if mempool is at capacity,
// it evicts the strictly lowest-fee transaction when tx.Fee exceeds it (spam resistance).
func (d *Daemon) insertMempoolWithPriorityLocked(id pqcrypto.Hash, tx *zkpool.ZKTransaction) bool {
	if _, exists := d.mempool[id]; exists {
		return true
	}
	if len(d.mempool) < maxMempoolTxs {
		d.mempool[id] = tx
		return true
	}
	var worstID pqcrypto.Hash
	var worstFee uint64
	first := true
	for k, existing := range d.mempool {
		if first || existing.Fee < worstFee || (existing.Fee == worstFee && k.Hex() > worstID.Hex()) {
			worstID = k
			worstFee = existing.Fee
			first = false
		}
	}
	if !first && tx.Fee > worstFee {
		delete(d.mempool, worstID)
		d.mempool[id] = tx
		if d.feeMarket != nil {
			d.feeMarket.recordEviction()
		}
		return true
	}
	return false
}

// sortAndCapBlockTxs orders mempool txs by highest fee first (deterministic SigHash tie-break)
// and enforces the per-block MaxBlockTxs cap so spam bursts cannot starve retail payments.
func sortAndCapBlockTxs(txs []*zkpool.ZKTransaction, maxBlockTxs int) []*zkpool.ZKTransaction {
	if len(txs) > 1 {
		sort.Slice(txs, func(i, j int) bool {
			if txs[i].Fee != txs[j].Fee {
				return txs[i].Fee > txs[j].Fee
			}
			return pqcrypto.Hash(txs[i].SigHash()).Hex() < pqcrypto.Hash(txs[j].SigHash()).Hex()
		})
	}
	if maxBlockTxs > 0 && len(txs) > maxBlockTxs {
		return txs[:maxBlockTxs]
	}
	return txs
}

// --- Phase 9.6 Consensus-Replicated Staking StateOps ---

func (d *Daemon) stateOpPoolSize() int {
	d.mu.Lock()
	n := len(d.stateOpPool)
	d.mu.Unlock()
	return n
}

func (d *Daemon) oracleTWAPSnapshot() (uint64, bool) {
	if d.oracle == nil {
		return 0, false
	}
	return d.oracle.TWAPPriceMicroUSD(), d.oracle.IsStaleFrozen()
}

func (d *Daemon) isStateOpAllowedAtHeight(op zkpool.StateOp, height uint64) error {
	if !d.mvmSchedule.IsStateOpEnabled(op.Kind, height) {
		return fmt.Errorf("state op kind %d frozen by MVM schedule at height %d", op.Kind, height)
	}
	if op.Kind == zkpool.StateOpSwapLock && !d.mvmSchedule.IsModuleEnabled("xmr_swap", height) {
		var hdr struct {
			Direction    string        `json:"direction"`
			EVMToken     string        `json:"evm_token"`
			EVMMode      string        `json:"evm_mode"`
			XMRRefundPub pqcrypto.Hash `json:"xmr_refund_pub"`
		}
		if err := json.Unmarshal(op.Payload, &hdr); err == nil {
			if strings.EqualFold(hdr.Direction, "QTP_TO_XMR") || strings.EqualFold(hdr.EVMToken, "XMR") ||
				strings.EqualFold(hdr.EVMMode, "XMR_ED25519") || !hdr.XMRRefundPub.IsZero() {
				return fmt.Errorf("xmr_swap module frozen by MVM schedule until height %d", d.mvmSchedule.XMRSwapActivationHeight)
			}
		}
	}
	return nil
}

func isCriticalStateOp(kind zkpool.StateOpKind) bool {
	return kind == zkpool.StateOpStakeSlashEquivocation || kind == zkpool.StateOpOraclePriceVote
}

func (d *Daemon) admitStateOp(op zkpool.StateOp) bool {
	if err := op.ValidateBasic(); err != nil {
		return false
	}
	if err := d.isStateOpAllowedAtHeight(op, d.pool.Height()+1); err != nil {
		return false
	}
	switch {
	case op.Kind == zkpool.StateOpDirectoryRegister:
		if d.directory == nil {
			return false
		}
		if err := d.directory.ValidateStateOpWithPool(op, d.pool.Height()+1, d.pool); err != nil {
			return false
		}
	case op.Kind == zkpool.StateOpOraclePriceVote:
		if d.oracle == nil {
			return false
		}
		if err := d.oracle.ValidateStateOp(op, d.pool.Height()+1, d.activeOracleWeights()); err != nil {
			return false
		}
	case subscription.IsSubscriptionStateOp(op.Kind):
		if d.subscriptions == nil {
			return false
		}
		twap, stale := d.oracleTWAPSnapshot()
		if err := d.subscriptions.ValidateStateOp(op, d.pool.Height()+1, twap, stale); err != nil {
			return false
		}
	case swap.IsSwapStateOp(op.Kind):
		if d.swaps == nil {
			return false
		}
		if err := d.swaps.ValidateStateOp(op, d.pool.Height()+1, d.pool, d.pool.StrictChainID()); err != nil {
			return false
		}
	default:
		if d.staking == nil {
			return false
		}
		if err := d.staking.ValidateStateOp(op, d.pool.Height()+1, d.pool); err != nil {
			return false
		}
	}
	oid := op.OpID()
	d.mu.Lock()
	if _, dup := d.stateOpPool[oid]; dup {
		d.mu.Unlock()
		return false
	}
	if len(d.stateOpPool) >= maxStateOpMempool {
		if !isCriticalStateOp(op.Kind) {
			d.mu.Unlock()
			return false
		}
		// Evict one deterministic non-critical op so equivocation slashes and oracle votes
		// cannot be censored by saturating the StateOp pool (R8-P1-3).
		var victimID pqcrypto.Hash
		foundVictim := false
		for k, existing := range d.stateOpPool {
			if isCriticalStateOp(existing.Kind) {
				continue
			}
			if !foundVictim || k.Hex() > victimID.Hex() {
				victimID = k
				foundVictim = true
			}
		}
		if !foundVictim {
			d.mu.Unlock()
			return false
		}
		delete(d.stateOpPool, victimID)
	}
	d.stateOpPool[oid] = zkpool.StateOp{Kind: op.Kind, Payload: append([]byte(nil), op.Payload...)}
	d.mu.Unlock()
	if swap.IsSwapStateOp(op.Kind) {
		if ftx := swap.ExtractFundingTx(op); ftx != nil && !d.pool.IsZKTransactionCommitted(ftx) {
			if err := d.SubmitRawZKTransaction(ftx); err != nil {
				d.mu.Lock()
				delete(d.stateOpPool, oid)
				d.mu.Unlock()
				return false
			}
		}
	} else if op.Kind == zkpool.StateOpDirectoryRegister {
		if ftx := directory.ExtractFeeTx(op); ftx != nil && !d.pool.IsZKTransactionCommitted(ftx) {
			_ = d.SubmitRawZKTransaction(ftx)
		}
	} else if !subscription.IsSubscriptionStateOp(op.Kind) && op.Kind != zkpool.StateOpOraclePriceVote && d.staking != nil {
		if btx := staking.ExtractBondTx(op); btx != nil {
			_ = d.SubmitRawZKTransaction(btx)
		}
	}
	d.wakeBFT()
	return true
}

func stateOpOrderRank(k zkpool.StateOpKind) int {
	switch k {
	case zkpool.StateOpSubCreate:
		return 10
	case zkpool.StateOpSubTopUp:
		return 11
	case zkpool.StateOpSubPull:
		return 12
	case zkpool.StateOpSubCancel:
		return 13
	case zkpool.StateOpSwapLock:
		return 20
	case zkpool.StateOpSwapClaim:
		return 21
	case zkpool.StateOpSwapRefund:
		return 22
	case zkpool.StateOpSwapPunish:
		return 23
	default:
		return 0
	}
}

func (d *Daemon) drainStateOps() []zkpool.StateOp {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.stateOpPool) == 0 {
		return nil
	}
	out := make([]zkpool.StateOp, 0, len(d.stateOpPool))
	for _, op := range d.stateOpPool {
		out = append(out, op)
	}
	sort.Slice(out, func(i, j int) bool {
		ri, rj := stateOpOrderRank(out[i].Kind), stateOpOrderRank(out[j].Kind)
		if ri != rj {
			return ri < rj
		}
		return out[i].OpID().Hex() < out[j].OpID().Hex()
	})
	if len(out) > zkpool.MaxStateOpsPerBlock {
		out = out[:zkpool.MaxStateOpsPerBlock]
	}
	return out
}

func (d *Daemon) pruneStateOps(b *zkpool.ZKBlock) {
	if b == nil {
		return
	}
	d.mu.Lock()
	for _, op := range b.StateOps {
		delete(d.stateOpPool, op.OpID())
	}
	var remaining []zkpool.StateOp
	if len(d.stateOpPool) > 0 {
		remaining = make([]zkpool.StateOp, 0, len(d.stateOpPool))
		for _, op := range d.stateOpPool {
			remaining = append(remaining, op)
		}
	}
	d.mu.Unlock()
	if len(remaining) == 0 {
		return
	}
	nextHeight := b.Height + 1
	strict := d.pool.StrictChainID()
	oracleWeights := d.activeOracleWeights()
	twap, stale := d.oracleTWAPSnapshot()
	var staleIDs []pqcrypto.Hash
	for _, op := range remaining {
		if err := d.isStateOpAllowedAtHeight(op, nextHeight); err != nil {
			staleIDs = append(staleIDs, op.OpID())
			continue
		}
		var verr error
		switch {
		case op.Kind == zkpool.StateOpDirectoryRegister:
			if d.directory == nil {
				verr = errors.New("directory unavailable")
			} else {
				verr = d.directory.ValidateStateOpWithPool(op, nextHeight, d.pool)
			}
		case op.Kind == zkpool.StateOpOraclePriceVote:
			if d.oracle == nil {
				verr = errors.New("oracle unavailable")
			} else {
				verr = d.oracle.ValidateStateOp(op, nextHeight, oracleWeights)
			}
		case subscription.IsSubscriptionStateOp(op.Kind):
			if d.subscriptions == nil {
				verr = errors.New("subscriptions unavailable")
			} else {
				verr = d.subscriptions.ValidateStateOp(op, nextHeight, twap, stale)
			}
		case swap.IsSwapStateOp(op.Kind):
			if d.swaps == nil {
				verr = errors.New("swaps unavailable")
			} else {
				verr = d.swaps.ValidateStateOp(op, nextHeight, d.pool, strict)
			}
		default:
			if d.staking == nil {
				verr = errors.New("staking unavailable")
			} else {
				verr = d.staking.ValidateStateOp(op, nextHeight, d.pool)
			}
		}
		if verr != nil {
			staleIDs = append(staleIDs, op.OpID())
		}
	}
	if len(staleIDs) > 0 {
		d.mu.Lock()
		for _, id := range staleIDs {
			delete(d.stateOpPool, id)
		}
		d.mu.Unlock()
	}
}

// planBlockStateOpsAndEscrowReleases dry-runs pending StateOps against isolated overlays so only
// composable, valid ops enter the next block alongside their exact zero-inflation swap EscrowReleases.
func (d *Daemon) planBlockStateOpsAndEscrowReleases(
	height uint64,
	parentRoot stark.Digest,
	blockTxs []*zkpool.ZKTransaction,
	ops []zkpool.StateOp,
) (validOps []zkpool.StateOp, releases []*zkpool.ZKOutputRecord) {
	if len(ops) == 0 {
		return nil, nil
	}
	var stakeClone *staking.Registry
	if d.staking != nil {
		stakeClone = d.staking.NewOverlay()
	}
	var dirClone *directory.Registry
	if d.directory != nil {
		dirClone = d.directory.NewOverlay()
	}
	var oracleClone *oracle.Engine
	if d.oracle != nil {
		oracleClone = oracle.Restore(d.oracle.Snapshot(), d.oracle.EpochBlocks())
	}
	var subClone *subscription.Registry
	if d.subscriptions != nil {
		subClone = subscription.Restore(d.subscriptions.Snapshot())
	}
	var swapClone *swap.Registry
	if d.swaps != nil {
		swapClone = swap.Restore(d.swaps.Snapshot())
	}
	strict := d.pool.StrictChainID()
	oracleWeights := d.activeOracleWeights()
	twap, stale := d.oracleTWAPSnapshot()
	var staleIDs []pqcrypto.Hash
	for _, op := range ops {
		if err := d.isStateOpAllowedAtHeight(op, height); err != nil {
			staleIDs = append(staleIDs, op.OpID())
			continue
		}
		switch {
		case op.Kind == zkpool.StateOpDirectoryRegister:
			if dirClone == nil {
				staleIDs = append(staleIDs, op.OpID())
				continue
			}
			if _, err := dirClone.ApplyStateOpWithPool(op, height, d.pool); err != nil {
				staleIDs = append(staleIDs, op.OpID())
				continue
			}
		case op.Kind == zkpool.StateOpOraclePriceVote:
			if oracleClone == nil {
				staleIDs = append(staleIDs, op.OpID())
				continue
			}
			if err := oracleClone.ApplyStateOp(op, height, oracleWeights); err != nil {
				staleIDs = append(staleIDs, op.OpID())
				continue
			}
		case subscription.IsSubscriptionStateOp(op.Kind):
			if subClone == nil {
				staleIDs = append(staleIDs, op.OpID())
				continue
			}
			if _, err := subClone.ApplyStateOp(op, height, twap, stale); err != nil {
				staleIDs = append(staleIDs, op.OpID())
				continue
			}
		case swap.IsSwapStateOp(op.Kind):
			if swapClone == nil {
				staleIDs = append(staleIDs, op.OpID())
				continue
			}
			_, rel, err := swapClone.ApplyStateOp(op, height, parentRoot, blockTxs, d.pool, strict)
			if err != nil {
				staleIDs = append(staleIDs, op.OpID())
				continue
			}
			if rel != nil {
				releases = append(releases, rel)
			}
		default:
			if stakeClone == nil {
				staleIDs = append(staleIDs, op.OpID())
				continue
			}
			if _, err := stakeClone.ApplyStateOp(op, height, d.pool); err != nil {
				staleIDs = append(staleIDs, op.OpID())
				continue
			}
		}
		validOps = append(validOps, op)
	}
	if len(staleIDs) > 0 {
		d.mu.Lock()
		for _, id := range staleIDs {
			delete(d.stateOpPool, id)
		}
		d.mu.Unlock()
	}
	return validOps, releases
}

// validateBlockStateOps validates every consensus StateOp AND every EscrowRelease inside a block.
func (d *Daemon) validateBlockStateOps(b *zkpool.ZKBlock) error {
	if b == nil {
		return nil
	}
	if len(b.StateOps) == 0 && len(b.EscrowReleases) == 0 {
		return nil
	}
	if len(b.StateOps) == 0 && len(b.EscrowReleases) > 0 {
		return fmt.Errorf("block #%d carries %d unauthorized escrow releases without StateOps", b.Height, len(b.EscrowReleases))
	}
	// Validate sequentially against cloned snapshots so multiple ops in one block compose cleanly.
	var stakeClone *staking.Registry
	if d.staking != nil {
		stakeClone = d.staking.NewOverlay()
	}
	var dirClone *directory.Registry
	if d.directory != nil {
		dirClone = d.directory.NewOverlay()
	}
	var oracleClone *oracle.Engine
	if d.oracle != nil {
		oracleClone = oracle.Restore(d.oracle.Snapshot(), d.oracle.EpochBlocks())
	}
	var subClone *subscription.Registry
	if d.subscriptions != nil {
		subClone = subscription.Restore(d.subscriptions.Snapshot())
	}
	var swapClone *swap.Registry
	if d.swaps != nil {
		swapClone = swap.Restore(d.swaps.Snapshot())
	}
	strict := d.pool.StrictChainID()
	oracleWeights := d.activeOracleWeights()
	twap, stale := d.oracleTWAPSnapshot()
	var wantReleases []*zkpool.ZKOutputRecord
	for i, op := range b.StateOps {
		if err := d.isStateOpAllowedAtHeight(op, b.Height); err != nil {
			return fmt.Errorf("block #%d state_op[%d] frozen: %w", b.Height, i, err)
		}
		switch {
		case op.Kind == zkpool.StateOpDirectoryRegister:
			if dirClone == nil {
				return fmt.Errorf("block #%d state_op[%d]: directory unavailable", b.Height, i)
			}
			if _, err := dirClone.ApplyStateOpWithPool(op, b.Height, d.pool); err != nil {
				return fmt.Errorf("block #%d state_op[%d] invalid: %w", b.Height, i, err)
			}
		case op.Kind == zkpool.StateOpOraclePriceVote:
			if oracleClone == nil {
				return fmt.Errorf("block #%d state_op[%d]: oracle unavailable", b.Height, i)
			}
			if err := oracleClone.ApplyStateOp(op, b.Height, oracleWeights); err != nil {
				return fmt.Errorf("block #%d state_op[%d] invalid: %w", b.Height, i, err)
			}
		case subscription.IsSubscriptionStateOp(op.Kind):
			if subClone == nil {
				return fmt.Errorf("block #%d state_op[%d]: subscriptions unavailable", b.Height, i)
			}
			if _, err := subClone.ApplyStateOp(op, b.Height, twap, stale); err != nil {
				return fmt.Errorf("block #%d state_op[%d] invalid: %w", b.Height, i, err)
			}
		case swap.IsSwapStateOp(op.Kind):
			if swapClone == nil {
				return fmt.Errorf("block #%d state_op[%d]: swaps unavailable", b.Height, i)
			}
			_, rel, err := swapClone.ApplyStateOp(op, b.Height, b.ParentRoot, b.Txs, d.pool, strict)
			if err != nil {
				return fmt.Errorf("block #%d state_op[%d] invalid: %w", b.Height, i, err)
			}
			if rel != nil {
				wantReleases = append(wantReleases, rel)
			}
		default:
			if stakeClone == nil {
				return fmt.Errorf("block #%d state_op[%d]: staking unavailable", b.Height, i)
			}
			if _, err := stakeClone.ApplyStateOp(op, b.Height, d.pool); err != nil {
				return fmt.Errorf("block #%d state_op[%d] invalid: %w", b.Height, i, err)
			}
		}
	}
	if len(b.EscrowReleases) != len(wantReleases) {
		return fmt.Errorf("block #%d escrow releases count mismatch: got %d, want %d", b.Height, len(b.EscrowReleases), len(wantReleases))
	}
	for i := range wantReleases {
		if err := zkpool.MatchEscrowReleaseRecord(b.EscrowReleases[i], wantReleases[i]); err != nil {
			return fmt.Errorf("block #%d escrow_release[%d]: %w", b.Height, i, err)
		}
	}
	return nil
}

// applyBlockStateOps deterministically executes every committed StateOp in block b across all nodes.
func (d *Daemon) applyBlockStateOps(b *zkpool.ZKBlock) {
	if b == nil || len(b.StateOps) == 0 {
		return
	}
	rosterChanged := false
	strict := d.pool.StrictChainID()
	oracleWeights := d.activeOracleWeights()
	twap, stale := d.oracleTWAPSnapshot()
	for i, op := range b.StateOps {
		if err := d.isStateOpAllowedAtHeight(op, b.Height); err != nil {
			log.Printf("[pqpayd] WARN: block #%d state_op[%d] skipped (MVM frozen): %v", b.Height, i, err)
			continue
		}
		switch {
		case op.Kind == zkpool.StateOpDirectoryRegister:
			if d.directory != nil {
				if _, err := d.directory.ApplyStateOpWithPool(op, b.Height, d.pool); err != nil {
					log.Printf("[pqpayd] WARN: block #%d directory state_op[%d] skipped: %v", b.Height, i, err)
				}
			}
		case op.Kind == zkpool.StateOpOraclePriceVote:
			if d.oracle != nil {
				if err := d.oracle.ApplyStateOp(op, b.Height, oracleWeights); err != nil {
					log.Printf("[pqpayd] WARN: block #%d oracle state_op[%d] skipped: %v", b.Height, i, err)
				}
			}
		case subscription.IsSubscriptionStateOp(op.Kind):
			if d.subscriptions != nil {
				if _, err := d.subscriptions.ApplyStateOp(op, b.Height, twap, stale); err != nil {
					log.Printf("[pqpayd] WARN: block #%d subscription state_op[%d] skipped: %v", b.Height, i, err)
				}
			}
		case swap.IsSwapStateOp(op.Kind):
			if d.swaps != nil {
				if _, _, err := d.swaps.ApplyStateOp(op, b.Height, b.ParentRoot, b.Txs, d.pool, strict); err != nil {
					log.Printf("[pqpayd] WARN: block #%d swap state_op[%d] skipped: %v", b.Height, i, err)
				}
			}
		default:
			if d.staking == nil {
				continue
			}
			changed, err := d.staking.ApplyStateOp(op, b.Height, d.pool)
			if err != nil {
				log.Printf("[pqpayd] WARN: block #%d state_op[%d] skipped during apply: %v", b.Height, i, err)
				continue
			}
			if changed {
				rosterChanged = true
			}
		}
	}
	if rosterChanged && d.bft != nil && d.bft.enabled() {
		d.bft.UpdateWeightedRoster(d.staking.ActiveWeights())
	}
}

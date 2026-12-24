// Package oracle implements QuantaPay's Phase 10.5B deterministic on-chain BFT 2/3
// stake-weighted median + multi-epoch TWAP QTP/USD reference oracle and 5-layer hardened
// USD-targeted automatic MinTxFee engine (eliminating the "$50 coffee gas fee" risk even
// if QTP appreciates 10,000x, with zero external oracle middleware and zero consensus forks).
package oracle

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"sort"
	"sync"

	"pqpay/pkg/consensus"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

const (
	// CtxOraclePrice domain-separates ML-DSA-65 validator price vote signatures.
	CtxOraclePrice = "pqpay.oracle.price.v1"

	// MicroUSDPerUSD scales USD prices to exact 6-decimal integers ($1.00 = 1_000_000).
	MicroUSDPerUSD uint64 = 1_000_000

	// DefaultTargetFeeMicroUSD targets $0.005 (half a cent) per standard shielded tx.
	DefaultTargetFeeMicroUSD uint64 = 5_000

	// MinAutoBaseFeeAtomic floors auto-adjusted fees at 5 atomic units (0.00000005 QTP),
	// keeping a standard tx at exactly $0.005 even if QTP reaches $100,000!
	MinAutoBaseFeeAtomic uint64 = 5

	// DefaultMaxAutoBaseFeeAtomic caps auto-adjusted idle fees at 0.0001 QTP (10,000 atomic)
	// so a colluding validator cartel reporting an artificially low price can NEVER hike idle fees.
	DefaultMaxAutoBaseFeeAtomic uint64 = 10_000

	// MinValidPriceMicroUSD ($0.001) and MaxValidPriceMicroUSD ($1,000,000) bound sanity.
	MinValidPriceMicroUSD uint64 = 1_000
	MaxValidPriceMicroUSD uint64 = 1_000_000 * MicroUSDPerUSD

	// MaxEpochMoveBps limits epoch-to-epoch median movement to +/- 25% (circuit breaker).
	MaxEpochMoveBps uint64 = 2_500

	// TWAPWindowEpochs averages the last 4 finalized epoch medians to smooth flash spikes.
	TWAPWindowEpochs = 4

	// DefaultEpochBlocks matches testnet epoch cadence (60 blocks; Mainnet uses 600).
	DefaultEpochBlocks uint64 = 60
)

// PriceVote is an ML-DSA-65 validator-authenticated QTP/USD reference price submission.
type PriceVote struct {
	ValidatorID   pqcrypto.Hash               `json:"validator_id"`
	Epoch         uint64                      `json:"epoch"`
	PriceMicroUSD uint64                      `json:"price_micro_usd"`
	Sig           *pqcrypto.SignatureEnvelope `json:"sig"`
}

// VoteEntry persists one pending epoch vote in Snapshot.
type VoteEntry struct {
	Epoch         uint64        `json:"epoch"`
	ValidatorID   pqcrypto.Hash `json:"validator_id"`
	PriceMicroUSD uint64        `json:"price_micro_usd"`
}

// Snapshot captures full deterministic oracle state for crash-safe checkpoint/WAL recovery.
type Snapshot struct {
	EpochBlocks           uint64      `json:"epoch_blocks"`
	TargetFeeMicroUSD     uint64      `json:"target_fee_micro_usd"`
	TWAPPriceMicroUSD     uint64      `json:"twap_price_micro_usd"`
	LastMedianMicroUSD    uint64      `json:"last_median_micro_usd"`
	LastFinalizedEpoch    uint64      `json:"last_finalized_epoch"`
	EpochMedians          []uint64    `json:"epoch_medians,omitempty"`
	CircuitBreakerClamped bool        `json:"circuit_breaker_clamped"`
	StaleFrozen           bool        `json:"stale_frozen"`
	PendingVotes          []VoteEntry `json:"pending_votes,omitempty"`
}

// Status reports human-readable oracle & USD-targeted fee telemetry on /api/status & /api/oracle/status.
type Status struct {
	Enabled                  bool    `json:"enabled"`
	EpochBlocks              uint64  `json:"epoch_blocks"`
	CurrentEpoch             uint64  `json:"current_epoch"`
	LastFinalizedEpoch       uint64  `json:"last_finalized_epoch"`
	TWAPPriceMicroUSD        uint64  `json:"twap_price_micro_usd"`
	TWAPPriceUSD             string  `json:"twap_price_usd"`
	LastMedianMicroUSD       uint64  `json:"last_median_micro_usd"`
	PendingVotesCurrentEpoch int     `json:"pending_votes_current_epoch"`
	CircuitBreakerClamped    bool    `json:"circuit_breaker_clamped"`
	StaleFrozen              bool    `json:"stale_frozen"`
	TargetFeeMicroUSD        uint64  `json:"target_fee_micro_usd"`
	TargetFeeUSD             string  `json:"target_fee_usd"`
	AutoBaseFeeAtomic        uint64  `json:"auto_base_fee_atomic"`
	AutoBaseFeeQTP           string  `json:"auto_base_fee_qtp"`
	ImpliedFeeUSD            string  `json:"implied_fee_usd"`
	TWAPWindowCount          int     `json:"twap_window_count"`
	MaxEpochMovePct          float64 `json:"max_epoch_move_pct"`
}

func priceVoteDigest(valID pqcrypto.Hash, epoch, priceMicroUSD uint64) pqcrypto.Hash {
	var buf [16]byte
	binary.LittleEndian.PutUint64(buf[0:8], epoch)
	binary.LittleEndian.PutUint64(buf[8:16], priceMicroUSD)
	return pqcrypto.HashDomain(CtxOraclePrice, valID[:], buf[:])
}

// SignPriceVote signs a validator's QTP/USD reference price vote with its ML-DSA-65 consensus key.
func SignPriceVote(id *pqcrypto.Identity, epoch, priceMicroUSD uint64) (*PriceVote, error) {
	if id == nil {
		return nil, errors.New("validator identity required")
	}
	if epoch == 0 {
		return nil, errors.New("oracle epoch must be >= 1")
	}
	if priceMicroUSD < MinValidPriceMicroUSD || priceMicroUSD > MaxValidPriceMicroUSD {
		return nil, fmt.Errorf("price_micro_usd %d out of valid bounds [%d, %d]", priceMicroUSD, MinValidPriceMicroUSD, MaxValidPriceMicroUSD)
	}
	valID := consensus.ValidatorID(id)
	d := priceVoteDigest(valID, epoch, priceMicroUSD)
	sig, err := pqcrypto.SignMessage(id.ConsensusKey, CtxOraclePrice, d[:])
	if err != nil {
		return nil, fmt.Errorf("sign oracle price vote: %w", err)
	}
	return &PriceVote{
		ValidatorID:   valID,
		Epoch:         epoch,
		PriceMicroUSD: priceMicroUSD,
		Sig:           sig,
	}, nil
}

// VerifyPriceVote cryptographically verifies an ML-DSA-65 validator price vote.
func VerifyPriceVote(v *PriceVote) error {
	if v == nil || v.Sig == nil {
		return errors.New("missing oracle price vote or ML-DSA-65 signature")
	}
	if v.Sig.Alg != pqcrypto.SigAlgMLDSA65 {
		return fmt.Errorf("oracle price vote requires ML-DSA-65 consensus key (got alg %d)", v.Sig.Alg)
	}
	if v.Epoch == 0 {
		return errors.New("oracle epoch must be >= 1")
	}
	if v.PriceMicroUSD < MinValidPriceMicroUSD || v.PriceMicroUSD > MaxValidPriceMicroUSD {
		return fmt.Errorf("price_micro_usd %d out of valid bounds [%d, %d]", v.PriceMicroUSD, MinValidPriceMicroUSD, MaxValidPriceMicroUSD)
	}
	if pqcrypto.PubKeyHash(v.Sig) != v.ValidatorID {
		return errors.New("oracle vote ML-DSA-65 public key does not match validator_id")
	}
	d := priceVoteDigest(v.ValidatorID, v.Epoch, v.PriceMicroUSD)
	if err := pqcrypto.VerifyMessage(v.Sig, CtxOraclePrice, d[:]); err != nil {
		return fmt.Errorf("invalid ML-DSA-65 oracle vote signature: %w", err)
	}
	return nil
}

// EncodeStateOp wraps a verified PriceVote into a consensus-replicated StateOpOraclePriceVote.
func EncodeStateOp(v *PriceVote) (zkpool.StateOp, error) {
	if err := VerifyPriceVote(v); err != nil {
		return zkpool.StateOp{}, err
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return zkpool.StateOp{}, err
	}
	return zkpool.StateOp{
		Kind:    zkpool.StateOpOraclePriceVote,
		Payload: raw,
	}, nil
}

// FormatMicroUSD formats micro-USD (1_000_000 = $1.00) deterministically without float rounding drift.
func FormatMicroUSD(micro uint64) string {
	whole := micro / MicroUSDPerUSD
	frac := micro % MicroUSDPerUSD
	if whole >= 1 {
		return fmt.Sprintf("$%d.%04d", whole, frac/100)
	}
	return fmt.Sprintf("$0.%06d", frac)
}

// RoundDiscreteFeeAtomic snaps a raw fee onto a coarse uniform ladder (1, 2, 5 × 10^k) so every
// wallet on the network pays the identical integer fee during an epoch (zero fingerprinting).
func RoundDiscreteFeeAtomic(raw, minAtomic, maxAtomic uint64) uint64 {
	if maxAtomic < minAtomic {
		maxAtomic = minAtomic
	}
	if raw <= minAtomic {
		return minAtomic
	}
	if raw >= maxAtomic {
		return maxAtomic
	}
	// Walk standard 1-2-5 logarithmic steps to find the closest discrete rung <= maxAtomic.
	best := minAtomic
	bestDist := uint64(^uint64(0))
	for pow10 := uint64(1); pow10 <= 1_000_000_000_000; pow10 *= 10 {
		for _, mult := range [3]uint64{1, 2, 5} {
			cand := pow10 * mult
			if cand < minAtomic {
				continue
			}
			if cand > maxAtomic {
				break
			}
			var dist uint64
			if cand >= raw {
				dist = cand - raw
			} else {
				dist = raw - cand
			}
			if dist < bestDist || (dist == bestDist && cand < best) {
				bestDist = dist
				best = cand
			}
		}
		if pow10 > maxAtomic {
			break
		}
	}
	return best
}

// ComputeAutoBaseFeeAtomic derives the exact integer QTP base fee targeting targetFeeMicroUSD
// at twapPriceMicroUSD, strictly bounded by [MinAutoBaseFeeAtomic, ceilingAtomic] and rounded
// onto the uniform discrete ladder using overflow-free 128-bit integer arithmetic.
func ComputeAutoBaseFeeAtomic(twapPriceMicroUSD, targetFeeMicroUSD, ceilingAtomic uint64) uint64 {
	if ceilingAtomic == 0 {
		ceilingAtomic = DefaultMaxAutoBaseFeeAtomic
	}
	if twapPriceMicroUSD == 0 || targetFeeMicroUSD == 0 {
		return ceilingAtomic
	}
	// Exact 128-bit: raw = ceil(targetFeeMicroUSD * 1e8 / twapPriceMicroUSD)
	hi, lo := bits.Mul64(targetFeeMicroUSD, monetary.AtomicUnitsPerCoin)
	var raw uint64
	if hi >= twapPriceMicroUSD {
		raw = ceilingAtomic
	} else {
		q, rem := bits.Div64(hi, lo, twapPriceMicroUSD)
		raw = q
		if rem > 0 && raw < ^uint64(0) {
			raw++
		}
	}
	return RoundDiscreteFeeAtomic(raw, MinAutoBaseFeeAtomic, ceilingAtomic)
}

// Engine tracks deterministic consensus validator price votes, epoch TWAP finalization,
// circuit breaker clamping, stale-feed freeze, and USD-targeted MinTxFee derivation.
type Engine struct {
	mu                    sync.RWMutex
	epochBlocks           uint64
	targetFeeMicroUSD     uint64
	twapPriceMicroUSD     uint64
	lastMedianMicroUSD    uint64
	lastFinalizedEpoch    uint64
	epochMedians          []uint64
	circuitBreakerClamped bool
	staleFrozen           bool
	pendingVotes          map[uint64]map[pqcrypto.Hash]uint64
}

// New creates a fresh deterministic oracle Engine.
func New(epochBlocks uint64) *Engine {
	if epochBlocks == 0 {
		epochBlocks = DefaultEpochBlocks
	}
	return &Engine{
		epochBlocks:       epochBlocks,
		targetFeeMicroUSD: DefaultTargetFeeMicroUSD,
		pendingVotes:      make(map[uint64]map[pqcrypto.Hash]uint64),
	}
}

// Restore rebuilds an Engine from a persisted Snapshot.
func Restore(snap *Snapshot, defaultEpochBlocks uint64) *Engine {
	if snap == nil {
		return New(defaultEpochBlocks)
	}
	ep := snap.EpochBlocks
	if ep == 0 {
		ep = defaultEpochBlocks
	}
	e := New(ep)
	if snap.TargetFeeMicroUSD > 0 {
		e.targetFeeMicroUSD = snap.TargetFeeMicroUSD
	}
	e.twapPriceMicroUSD = snap.TWAPPriceMicroUSD
	e.lastMedianMicroUSD = snap.LastMedianMicroUSD
	e.lastFinalizedEpoch = snap.LastFinalizedEpoch
	if len(snap.EpochMedians) > 0 {
		e.epochMedians = append([]uint64(nil), snap.EpochMedians...)
		if len(e.epochMedians) > TWAPWindowEpochs {
			e.epochMedians = e.epochMedians[len(e.epochMedians)-TWAPWindowEpochs:]
		}
	}
	e.circuitBreakerClamped = snap.CircuitBreakerClamped
	e.staleFrozen = snap.StaleFrozen
	for _, ve := range snap.PendingVotes {
		if ve.Epoch <= e.lastFinalizedEpoch || ve.PriceMicroUSD < MinValidPriceMicroUSD || ve.PriceMicroUSD > MaxValidPriceMicroUSD {
			continue
		}
		m := e.pendingVotes[ve.Epoch]
		if m == nil {
			m = make(map[pqcrypto.Hash]uint64)
			e.pendingVotes[ve.Epoch] = m
		}
		m[ve.ValidatorID] = ve.PriceMicroUSD
	}
	return e
}

// ReplaceFromSnapshot atomically replaces oracle state from a verified remote snapshot.
func (e *Engine) ReplaceFromSnapshot(snap *Snapshot) {
	if snap == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if snap.EpochBlocks > 0 {
		e.epochBlocks = snap.EpochBlocks
	}
	if snap.TargetFeeMicroUSD > 0 {
		e.targetFeeMicroUSD = snap.TargetFeeMicroUSD
	}
	e.twapPriceMicroUSD = snap.TWAPPriceMicroUSD
	e.lastMedianMicroUSD = snap.LastMedianMicroUSD
	e.lastFinalizedEpoch = snap.LastFinalizedEpoch
	if len(snap.EpochMedians) > 0 {
		e.epochMedians = append([]uint64(nil), snap.EpochMedians...)
		if len(e.epochMedians) > TWAPWindowEpochs {
			e.epochMedians = e.epochMedians[len(e.epochMedians)-TWAPWindowEpochs:]
		}
	} else {
		e.epochMedians = nil
	}
	e.circuitBreakerClamped = snap.CircuitBreakerClamped
	e.staleFrozen = snap.StaleFrozen
	e.pendingVotes = make(map[uint64]map[pqcrypto.Hash]uint64)
	for _, ve := range snap.PendingVotes {
		if ve.Epoch <= e.lastFinalizedEpoch || ve.PriceMicroUSD < MinValidPriceMicroUSD || ve.PriceMicroUSD > MaxValidPriceMicroUSD {
			continue
		}
		m := e.pendingVotes[ve.Epoch]
		if m == nil {
			m = make(map[pqcrypto.Hash]uint64)
			e.pendingVotes[ve.Epoch] = m
		}
		m[ve.ValidatorID] = ve.PriceMicroUSD
	}
}

// Snapshot exports deterministic state for disk checkpoints & WAL metadata.
func (e *Engine) Snapshot() *Snapshot {
	e.mu.RLock()
	defer e.mu.RUnlock()
	votes := make([]VoteEntry, 0)
	for ep, vm := range e.pendingVotes {
		for vid, price := range vm {
			votes = append(votes, VoteEntry{Epoch: ep, ValidatorID: vid, PriceMicroUSD: price})
		}
	}
	sort.Slice(votes, func(i, j int) bool {
		if votes[i].Epoch != votes[j].Epoch {
			return votes[i].Epoch < votes[j].Epoch
		}
		return votes[i].ValidatorID.Hex() < votes[j].ValidatorID.Hex()
	})
	return &Snapshot{
		EpochBlocks:           e.epochBlocks,
		TargetFeeMicroUSD:     e.targetFeeMicroUSD,
		TWAPPriceMicroUSD:     e.twapPriceMicroUSD,
		LastMedianMicroUSD:    e.lastMedianMicroUSD,
		LastFinalizedEpoch:    e.lastFinalizedEpoch,
		EpochMedians:          append([]uint64(nil), e.epochMedians...),
		CircuitBreakerClamped: e.circuitBreakerClamped,
		StaleFrozen:           e.staleFrozen,
		PendingVotes:          votes,
	}
}

// EpochForHeight returns the 1-indexed active oracle voting epoch for the next block at height.
func (e *Engine) EpochForHeight(height uint64) uint64 {
	e.mu.RLock()
	eb := e.epochBlocks
	e.mu.RUnlock()
	if eb == 0 {
		eb = DefaultEpochBlocks
	}
	return (height / eb) + 1
}

// EpochBlocks returns the configured oracle epoch length in blocks.
func (e *Engine) EpochBlocks() uint64 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.epochBlocks
}

// ValidateVote verifies a validator price vote against consensus rules without mutating state.
func (e *Engine) ValidateVote(v *PriceVote, nextHeight uint64, activeWeights map[pqcrypto.Hash]uint64) error {
	if err := VerifyPriceVote(v); err != nil {
		return err
	}
	if len(activeWeights) > 0 {
		if w, ok := activeWeights[v.ValidatorID]; !ok || w == 0 {
			return fmt.Errorf("oracle voter %s is not an active BFT validator", v.ValidatorID.Short())
		}
	}
	e.mu.RLock()
	eb := e.epochBlocks
	lastFin := e.lastFinalizedEpoch
	e.mu.RUnlock()
	if eb == 0 {
		eb = DefaultEpochBlocks
	}
	curEpoch := ((nextHeight - 1) / eb) + 1
	if nextHeight == 0 {
		curEpoch = 1
	}
	if v.Epoch <= lastFin {
		return fmt.Errorf("oracle vote epoch %d already finalized (last=%d)", v.Epoch, lastFin)
	}
	if v.Epoch < curEpoch || v.Epoch > curEpoch+1 {
		return fmt.Errorf("oracle vote epoch %d outside active window [%d, %d]", v.Epoch, curEpoch, curEpoch+1)
	}
	return nil
}

// ApplyVote validates and records a validator's price vote for its target epoch.
func (e *Engine) ApplyVote(v *PriceVote, nextHeight uint64, activeWeights map[pqcrypto.Hash]uint64) error {
	if err := e.ValidateVote(v, nextHeight, activeWeights); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	m := e.pendingVotes[v.Epoch]
	if m == nil {
		m = make(map[pqcrypto.Hash]uint64)
		e.pendingVotes[v.Epoch] = m
	}
	m[v.ValidatorID] = v.PriceMicroUSD
	return nil
}

// ValidateStateOp checks a StateOpOraclePriceVote without mutating state.
func (e *Engine) ValidateStateOp(op zkpool.StateOp, nextHeight uint64, activeWeights map[pqcrypto.Hash]uint64) error {
	if op.Kind != zkpool.StateOpOraclePriceVote {
		return fmt.Errorf("unexpected state op kind %d for oracle", op.Kind)
	}
	var v PriceVote
	if err := json.Unmarshal(op.Payload, &v); err != nil {
		return fmt.Errorf("decode oracle price vote state op: %w", err)
	}
	return e.ValidateVote(&v, nextHeight, activeWeights)
}

// ApplyStateOp applies a consensus-replicated StateOpOraclePriceVote at block height.
func (e *Engine) ApplyStateOp(op zkpool.StateOp, blockHeight uint64, activeWeights map[pqcrypto.Hash]uint64) error {
	if op.Kind != zkpool.StateOpOraclePriceVote {
		return fmt.Errorf("unexpected state op kind %d for oracle", op.Kind)
	}
	var v PriceVote
	if err := json.Unmarshal(op.Payload, &v); err != nil {
		return fmt.Errorf("decode oracle price vote state op: %w", err)
	}
	return e.ApplyVote(&v, blockHeight, activeWeights)
}

// OnBlockFinalized advances deterministic epoch finalization whenever height hits an epoch boundary.
// Requires >= 2/3 stake-weighted quorum of active validators; otherwise fail-safe freezes the TWAP.
func (e *Engine) OnBlockFinalized(height uint64, activeWeights map[pqcrypto.Hash]uint64) (epochClosed bool, twapMicroUSD uint64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if height == 0 || e.epochBlocks == 0 || height%e.epochBlocks != 0 {
		return false, e.twapPriceMicroUSD
	}
	epoch := height / e.epochBlocks
	if epoch <= e.lastFinalizedEpoch {
		return false, e.twapPriceMicroUSD
	}
	e.lastFinalizedEpoch = epoch

	type weightedPrice struct {
		id     pqcrypto.Hash
		price  uint64
		weight uint64
	}
	var totalStake uint64
	for _, w := range activeWeights {
		totalStake += w
	}

	votes := e.pendingVotes[epoch]
	valid := make([]weightedPrice, 0, len(votes))
	var votedStake uint64
	for vid, price := range votes {
		w := activeWeights[vid]
		if len(activeWeights) == 0 {
			w = 1
			totalStake++
		}
		if w == 0 {
			continue
		}
		votedStake += w
		valid = append(valid, weightedPrice{id: vid, price: price, weight: w})
	}

	// Prune votes <= finalized epoch to bound memory O(active_validators).
	for ep := range e.pendingVotes {
		if ep <= epoch {
			delete(e.pendingVotes, ep)
		}
	}

	quorum := zkpool.WeightedQuorumThreshold(totalStake)
	if totalStake == 0 || len(valid) == 0 || votedStake < quorum {
		// Attack Defense #3: fail-safe freeze on stale/missing 2/3 quorum -> zero forks!
		if e.twapPriceMicroUSD > 0 {
			e.staleFrozen = true
		}
		return true, e.twapPriceMicroUSD
	}

	// Sort deterministically by price ascending (tie-break by ValidatorID hex) for stake-weighted median.
	sort.Slice(valid, func(i, j int) bool {
		if valid[i].price != valid[j].price {
			return valid[i].price < valid[j].price
		}
		return valid[i].id.Hex() < valid[j].id.Hex()
	})
	halfStake := (votedStake + 1) / 2
	var acc uint64
	median := valid[len(valid)-1].price
	for _, vp := range valid {
		acc += vp.weight
		if acc >= halfStake {
			median = vp.price
			break
		}
	}

	// Apply +/- 25% per-epoch circuit breaker relative to active TWAP.
	clamped := false
	if e.twapPriceMicroUSD > 0 {
		delta := (e.twapPriceMicroUSD * MaxEpochMoveBps) / 10_000
		if delta == 0 {
			delta = 1
		}
		hiBound := e.twapPriceMicroUSD + delta
		loBound := uint64(MinValidPriceMicroUSD)
		if e.twapPriceMicroUSD > delta && e.twapPriceMicroUSD-delta > loBound {
			loBound = e.twapPriceMicroUSD - delta
		}
		if median > hiBound {
			median = hiBound
			clamped = true
		} else if median < loBound {
			median = loBound
			clamped = true
		}
	}

	e.lastMedianMicroUSD = median
	e.circuitBreakerClamped = clamped
	e.staleFrozen = false
	e.epochMedians = append(e.epochMedians, median)
	if len(e.epochMedians) > TWAPWindowEpochs {
		e.epochMedians = e.epochMedians[len(e.epochMedians)-TWAPWindowEpochs:]
	}
	var sumHi, sumLo uint64
	for _, m := range e.epochMedians {
		var carry uint64
		sumLo, carry = bits.Add64(sumLo, m, 0)
		sumHi += carry
	}
	e.twapPriceMicroUSD, _ = bits.Div64(sumHi, sumLo, uint64(len(e.epochMedians)))
	return true, e.twapPriceMicroUSD
}

// TWAPPriceMicroUSD returns the current deterministic on-chain TWAP price (0 if not yet initialized).
func (e *Engine) TWAPPriceMicroUSD() uint64 {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.twapPriceMicroUSD
}

// IsStaleFrozen reports whether the last epoch missed 2/3 quorum and froze the oracle price.
func (e *Engine) IsStaleFrozen() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.staleFrozen
}

// AutoBaseFeeAtomic returns the deterministic USD-targeted idle MinTxFee bounded by ceilingAtomic.
func (e *Engine) AutoBaseFeeAtomic(ceilingAtomic uint64) uint64 {
	e.mu.RLock()
	twap := e.twapPriceMicroUSD
	target := e.targetFeeMicroUSD
	e.mu.RUnlock()
	return ComputeAutoBaseFeeAtomic(twap, target, ceilingAtomic)
}

// Status builds a read-only telemetry snapshot for /api/status and /api/oracle/status.
func (e *Engine) Status(currentHeight, ceilingAtomic uint64) Status {
	e.mu.RLock()
	defer e.mu.RUnlock()
	curEp := (currentHeight / e.epochBlocks) + 1
	feeAtomic := ComputeAutoBaseFeeAtomic(e.twapPriceMicroUSD, e.targetFeeMicroUSD, ceilingAtomic)
	var impliedMicro uint64
	if e.twapPriceMicroUSD > 0 {
		hi, lo := bits.Mul64(feeAtomic, e.twapPriceMicroUSD)
		if hi >= monetary.AtomicUnitsPerCoin {
			impliedMicro = ^uint64(0)
		} else {
			impliedMicro, _ = bits.Div64(hi, lo, monetary.AtomicUnitsPerCoin)
		}
	}
	return Status{
		Enabled:                  true,
		EpochBlocks:              e.epochBlocks,
		CurrentEpoch:             curEp,
		LastFinalizedEpoch:       e.lastFinalizedEpoch,
		TWAPPriceMicroUSD:        e.twapPriceMicroUSD,
		TWAPPriceUSD:             FormatMicroUSD(e.twapPriceMicroUSD),
		LastMedianMicroUSD:       e.lastMedianMicroUSD,
		PendingVotesCurrentEpoch: len(e.pendingVotes[curEp]),
		CircuitBreakerClamped:    e.circuitBreakerClamped,
		StaleFrozen:              e.staleFrozen,
		TargetFeeMicroUSD:        e.targetFeeMicroUSD,
		TargetFeeUSD:             FormatMicroUSD(e.targetFeeMicroUSD),
		AutoBaseFeeAtomic:        feeAtomic,
		AutoBaseFeeQTP:           monetary.FormatQTP(feeAtomic),
		ImpliedFeeUSD:            FormatMicroUSD(impliedMicro),
		TWAPWindowCount:          len(e.epochMedians),
		MaxEpochMovePct:          float64(MaxEpochMoveBps) / 100.0,
	}
}

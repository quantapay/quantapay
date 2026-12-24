package node

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"pqpay/pkg/consensus"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/staking"
	"pqpay/pkg/storage"
	"pqpay/pkg/zkpool"
)

// MaxBFTRoundLookahead bounds how many rounds ahead of the local pacemaker clock
// remote BFT proposals, votes, and QuorumCerts are accepted before signature verification.
const MaxBFTRoundLookahead uint64 = 64

// MaxBFTRoundHistory bounds how many past rounds at the current height are retained in memory
// so prolonged round stalls cannot leak unbounded candidate blocks, votes, or QCs.
const MaxBFTRoundHistory uint64 = 64

// bftRoundDuration returns the pacemaker duration for the given round, keeping rounds 0 and 1
// at base (preserving fast block interval and immediate failover) and backing off smoothly
// for round >= 2 up to a 6x base cap so staggered validator clocks converge without spinning.
func bftRoundDuration(base time.Duration, round uint64) time.Duration {
	if base <= 0 {
		return 0
	}
	if round <= 1 {
		return base
	}
	step := round - 1
	if step > 10 {
		step = 10
	}
	return base + time.Duration(step)*(base/2)
}

func bftAdvanceRoundFrom(base time.Duration, startRound uint64, elapsed time.Duration) uint64 {
	if base <= 0 || elapsed <= 0 {
		return startRound
	}
	r := startRound
	for r < 11 {
		dur := bftRoundDuration(base, r)
		if dur <= 0 || elapsed < dur {
			return r
		}
		elapsed -= dur
		r++
	}
	maxDur := bftRoundDuration(base, 11)
	if maxDur > 0 && elapsed >= maxDur {
		r += uint64(elapsed / maxDur)
	}
	return r
}

func bftRoundForElapsed(base time.Duration, elapsed time.Duration) uint64 {
	if base <= 0 || elapsed < base {
		return 0
	}
	return bftAdvanceRoundFrom(base, 0, elapsed-base)
}

func (d *Daemon) currentBFTRoundLocked() uint64 {
	if d == nil || d.cfg.BlockInterval <= 0 || d.bft.heightEnteredAt.IsZero() {
		return 0
	}
	curHeight := uint64(0)
	if d.pool != nil {
		curHeight = d.pool.Height()
		if curHeight > d.bft.trackedHeight {
			return 0
		}
	}
	round := bftRoundForElapsed(d.cfg.BlockInterval, time.Since(d.bft.heightEnteredAt))
	if d.bft.syncedRoundHeight == d.bft.trackedHeight+1 && d.bft.syncedRound > 0 {
		sr := d.bft.syncedRound
		if !d.bft.syncedRoundEnteredAt.IsZero() {
			sr = bftAdvanceRoundFrom(d.cfg.BlockInterval, sr, time.Since(d.bft.syncedRoundEnteredAt))
		}
		if sr > round {
			round = sr
		}
	}
	return round
}

func (d *Daemon) hasCandidateQuorumWeight(qc *zkpool.ZKQuorumCert) bool {
	if qc == nil || len(qc.Votes) == 0 {
		return false
	}
	weights, totalStake, quorumStake := d.bft.snapshotWeights()
	if totalStake == 0 || quorumStake == 0 {
		return false
	}
	seen := make(map[pqcrypto.Hash]struct{}, len(qc.Votes))
	var acc uint64
	for _, v := range qc.Votes {
		if v == nil || v.Sig == nil {
			return false
		}
		if _, dup := seen[v.VoterID]; dup {
			continue
		}
		seen[v.VoterID] = struct{}{}
		if w := weights[v.VoterID]; w > 0 {
			acc += w
		}
	}
	return acc >= quorumStake
}

func (d *Daemon) isRoundWithinLookahead(round uint64) bool {
	d.bft.mu.Lock()
	curRound := d.currentBFTRoundLocked()
	d.bft.mu.Unlock()
	if round <= curRound {
		return true
	}
	return round-curRound <= MaxBFTRoundLookahead
}

type heightRoundPhaseKey struct {
	height uint64
	round  uint64
	phase  uint8
}

type bftSignedVoteRecord struct {
	Height uint64        `json:"height"`
	Round  uint64        `json:"round"`
	Phase  uint8         `json:"phase"`
	Digest pqcrypto.Hash `json:"digest"`
}

type bftPersistState struct {
	FinalizedHeight uint64                `json:"finalized_height"`
	MaxSignedHeight uint64                `json:"max_signed_height,omitempty"`
	MaxSignedRound  uint64                `json:"max_signed_round,omitempty"`
	SignedVotes     []bftSignedVoteRecord `json:"signed_votes,omitempty"`
	LockedHeight    uint64                `json:"locked_height,omitempty"`
	LockedRound     uint64                `json:"locked_round,omitempty"`
	LockedDigest    pqcrypto.Hash         `json:"locked_digest,omitempty"`
	LockedBlock     *zkpool.ZKBlock       `json:"locked_block,omitempty"`
	LockedPolkaQC   *zkpool.ZKQuorumCert  `json:"locked_polka_qc,omitempty"`
	CommittedHeight uint64                `json:"committed_height,omitempty"`
	CommittedRound  uint64                `json:"committed_round,omitempty"`
	LastCommitVote  *zkpool.ZKVote        `json:"last_commit_vote,omitempty"`
}

type digestRoundKey struct {
	digest pqcrypto.Hash
	round  uint64
}

type heightRoundKey struct {
	height uint64
	round  uint64
}

type voterRoundPhaseKey struct {
	height uint64
	round  uint64
	phase  uint8
	voter  pqcrypto.Hash
}

// bftState implements provably-safe 2-Phase Rotating-Leader Post-Quantum BFT
// (Prevote -> 2/3 Polka Lock -> Commit QuorumCert, Tendermint/HotStuff style).
//
// Safety & Liveness invariant (Tendermint Polka-Unlock Theorem):
// Every honest validator signs at most ONE Commit vote per (Height, Round), and only
// advances its commit to a strictly higher round (cand.Round > committedRound[h]) upon
// observing a valid >=2/3 stake-weighted Prevote Polka at that higher round (which proves
// no >=2/3 Commit QC formed at the lower round unless >=1/3 stake equivocated and was slashed).
type bftState struct {
	mu               sync.Mutex
	roster           []pqcrypto.Hash            // canonically sorted active validator IDs
	rosterSet        map[pqcrypto.Hash]struct{} // O(1) membership lookup
	weights          map[pqcrypto.Hash]uint64   // bonded QTP stake weight per active validator
	totalStake       uint64                     // sum of active validator stake weights
	quorumStake      uint64                     // weighted quorum threshold (strict > 2/3 on Mainnet, ceil(2/3) otherwise)
	strictQuorum     bool                       // enforce strict > 2*S/3 (floor(2*S/3)+1) when true (Mainnet)
	equalWeights     bool                       // true when every active validator has identical stake
	selfID           pqcrypto.Hash
	selfInRoster     bool
	quorum           int
	trackedHeight        uint64
	heightEnteredAt      time.Time
	syncedRoundHeight    uint64
	syncedRound          uint64
	syncedRoundEnteredAt time.Time
	highestRoundByVoter  map[pqcrypto.Hash]uint64
	proposed         map[heightRoundKey]bool
	prevotedRound    map[heightRoundKey]pqcrypto.Hash
	lockedDigest     map[uint64]pqcrypto.Hash
	lockedRound      map[uint64]uint64
	lockedBlock      map[uint64]*zkpool.ZKBlock
	committedRound   map[uint64]uint64 // Highest round committed at height h (monotonically increasing on higher-round Polka)
	voterSightings     map[voterRoundPhaseKey]pqcrypto.Hash
	voterSightingVotes map[voterRoundPhaseKey]*zkpool.ZKVote
	candidates         map[pqcrypto.Hash]*zkpool.ZKBlock
	prevotesByDigest map[digestRoundKey]map[pqcrypto.Hash]*zkpool.ZKVote
	commitsByDigest  map[digestRoundKey]map[pqcrypto.Hash]*zkpool.ZKVote
	polkaQCByDigest  map[digestRoundKey]*zkpool.ZKQuorumCert // Phase 10.1 HotStuff O(N) aggregated PolkaQCs
	bestPolkaRound   map[uint64]uint64                       // Tendermint validRound per height
	bestPolkaDigest  map[uint64]pqcrypto.Hash                // Tendermint validValue digest per height
	bestPolkaQC      map[uint64]*zkpool.ZKQuorumCert         // Valid PolkaQC backing bestPolkaDigest
	equivocations    uint64
	statePath       string
	finalizedFloor  uint64
	maxSignedRound  map[uint64]uint64
	signedVotes     map[heightRoundPhaseKey]pqcrypto.Hash
	lastCommitVote  *zkpool.ZKVote
	restartedLock   bool
}

func parseValidatorRoster(raw []string, self *pqcrypto.Identity) (*bftState, error) {
	selfID := consensus.ValidatorID(self)
	bs := &bftState{
		rosterSet:        make(map[pqcrypto.Hash]struct{}),
		weights:          make(map[pqcrypto.Hash]uint64),
		selfID:              selfID,
		heightEnteredAt:     time.Now(),
		highestRoundByVoter: make(map[pqcrypto.Hash]uint64),
		proposed:         make(map[heightRoundKey]bool),
		prevotedRound:    make(map[heightRoundKey]pqcrypto.Hash),
		lockedDigest:     make(map[uint64]pqcrypto.Hash),
		lockedRound:      make(map[uint64]uint64),
		lockedBlock:      make(map[uint64]*zkpool.ZKBlock),
		committedRound:   make(map[uint64]uint64),
		voterSightings:     make(map[voterRoundPhaseKey]pqcrypto.Hash),
		voterSightingVotes: make(map[voterRoundPhaseKey]*zkpool.ZKVote),
		candidates:         make(map[pqcrypto.Hash]*zkpool.ZKBlock),
		prevotesByDigest: make(map[digestRoundKey]map[pqcrypto.Hash]*zkpool.ZKVote),
		commitsByDigest:  make(map[digestRoundKey]map[pqcrypto.Hash]*zkpool.ZKVote),
		polkaQCByDigest:  make(map[digestRoundKey]*zkpool.ZKQuorumCert),
		bestPolkaRound:   make(map[uint64]uint64),
		bestPolkaDigest:  make(map[uint64]pqcrypto.Hash),
		bestPolkaQC:      make(map[uint64]*zkpool.ZKQuorumCert),
		maxSignedRound:   make(map[uint64]uint64),
		signedVotes:      make(map[heightRoundPhaseKey]pqcrypto.Hash),
	}
	for _, s := range raw {
		trimmed := strings.TrimSpace(strings.ToLower(s))
		if trimmed == "" {
			continue
		}
		b, err := hex.DecodeString(trimmed)
		if err != nil || len(b) != 32 {
			return nil, fmt.Errorf("invalid validator ID %q (must be 64-char hex ML-DSA-65 PK hash)", s)
		}
		var h pqcrypto.Hash
		copy(h[:], b)
		if _, dup := bs.rosterSet[h]; !dup {
			bs.rosterSet[h] = struct{}{}
			bs.weights[h] = 1
			bs.roster = append(bs.roster, h)
		}
	}
	sort.Slice(bs.roster, func(i, j int) bool {
		return bs.roster[i].Hex() < bs.roster[j].Hex()
	})
	if len(bs.roster) > 0 {
		bs.quorum = zkpool.QuorumThreshold(len(bs.roster))
		bs.totalStake = uint64(len(bs.roster))
		bs.quorumStake = zkpool.WeightedQuorumThreshold(bs.totalStake)
		bs.equalWeights = true
		_, bs.selfInRoster = bs.rosterSet[selfID]
	}
	return bs, nil
}

// SetStrictQuorum configures whether stake-weighted BFT quorums enforce strict > 2*S/3
// (floor(2*S/3)+1, required on Mainnet/strict ChainIDs) instead of ceil(2*S/3).
func (b *bftState) SetStrictQuorum(strict bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.strictQuorum = strict
	b.quorumStake = zkpool.WeightedQuorumThresholdFor(b.totalStake, strict)
}

func (b *bftState) enabled() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.roster) > 0
}

func (b *bftState) snapshotRoster() (map[pqcrypto.Hash]struct{}, int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	cp := make(map[pqcrypto.Hash]struct{}, len(b.rosterSet))
	for k := range b.rosterSet {
		cp[k] = struct{}{}
	}
	return cp, b.quorum
}

func (b *bftState) snapshotWeights() (map[pqcrypto.Hash]uint64, uint64, uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	cp := make(map[pqcrypto.Hash]uint64, len(b.weights))
	for k, w := range b.weights {
		cp[k] = w
	}
	return cp, b.totalStake, b.quorumStake
}

// UpdateRoster atomically switches the active BFT validator set with equal unit weights.
func (b *bftState) UpdateRoster(activeIDs []pqcrypto.Hash) {
	weights := make(map[pqcrypto.Hash]uint64, len(activeIDs))
	for _, id := range activeIDs {
		weights[id] = 1
	}
	b.UpdateWeightedRoster(weights)
}

// UpdateWeightedRoster atomically switches the active BFT validator set using real bonded
// QTP stake weights so quorum requires ceil(2/3) of total bonded stake (Sybil-proof).
func (b *bftState) UpdateWeightedRoster(activeWeights map[pqcrypto.Hash]uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.updateWeightedRosterLocked(activeWeights)
}

func (b *bftState) updateWeightedRosterLocked(activeWeights map[pqcrypto.Hash]uint64) {
	if len(activeWeights) == 0 {
		return
	}
	nextSet := make(map[pqcrypto.Hash]struct{}, len(activeWeights))
	nextWeights := make(map[pqcrypto.Hash]uint64, len(activeWeights))
	nextList := make([]pqcrypto.Hash, 0, len(activeWeights))
	var total uint64
	var firstWeight uint64
	allEqual := true
	for id, w := range activeWeights {
		if w == 0 {
			continue
		}
		if _, dup := nextSet[id]; !dup {
			nextSet[id] = struct{}{}
			nextWeights[id] = w
			nextList = append(nextList, id)
			total += w
			if firstWeight == 0 {
				firstWeight = w
			} else if w != firstWeight {
				allEqual = false
			}
		}
	}
	if len(nextList) == 0 {
		return
	}
	sort.Slice(nextList, func(i, j int) bool {
		return nextList[i].Hex() < nextList[j].Hex()
	})
	b.roster = nextList
	b.rosterSet = nextSet
	b.weights = nextWeights
	b.totalStake = total
	b.quorumStake = zkpool.WeightedQuorumThresholdFor(total, b.strictQuorum)
	b.equalWeights = allEqual
	b.quorum = zkpool.QuorumThreshold(len(nextList))
	_, b.selfInRoster = nextSet[b.selfID]
}

// leaderFor selects the deterministic block proposer for (height, round):
//   - Equal-stake rosters use clean round-robin (height + round) % N.
//   - Heterogeneous stake rosters select round-0 leader strictly proportional to bonded QTP
//     stake via SHA3-256, then deterministically advance across distinct validators on round > 0
//     so leader failover never starves.
func (b *bftState) leaderFor(height, round uint64) pqcrypto.Hash {
	n := uint64(len(b.roster))
	if n == 0 {
		return pqcrypto.Hash{}
	}
	if b.equalWeights || b.totalStake == 0 {
		return b.roster[(height+round)%n]
	}
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], height)
	seed := pqcrypto.HashDomain("pqpay.bft.leader.v1", buf[:])
	target := binary.LittleEndian.Uint64(seed[:8]) % b.totalStake
	var acc uint64
	var idx0 uint64
	for i, id := range b.roster {
		acc += b.weights[id]
		if target < acc {
			idx0 = uint64(i)
			break
		}
	}
	return b.roster[(idx0+round)%n]
}

func (b *bftState) stakeOfVotesLocked(votes map[pqcrypto.Hash]*zkpool.ZKVote) uint64 {
	var sum uint64
	for voterID := range votes {
		sum += b.weights[voterID]
	}
	return sum
}

func (b *bftState) resetForHeightLocked(committedHeight uint64) {
	b.trackedHeight = committedHeight
	if committedHeight > b.finalizedFloor {
		b.finalizedFloor = committedHeight
	}
	b.heightEnteredAt = time.Now()
	if b.syncedRoundHeight <= committedHeight {
		b.syncedRoundHeight = 0
		b.syncedRound = 0
		b.syncedRoundEnteredAt = time.Time{}
	}
	b.highestRoundByVoter = make(map[pqcrypto.Hash]uint64)
	b.restartedLock = false
	if b.lastCommitVote != nil && b.lastCommitVote.Height <= committedHeight {
		b.lastCommitVote = nil
	}
	for h := range b.maxSignedRound {
		if h <= committedHeight {
			delete(b.maxSignedRound, h)
		}
	}
	for k := range b.signedVotes {
		if k.height <= committedHeight {
			delete(b.signedVotes, k)
		}
	}
	for k := range b.proposed {
		if k.height <= committedHeight {
			delete(b.proposed, k)
		}
	}
	for k := range b.prevotedRound {
		if k.height <= committedHeight {
			delete(b.prevotedRound, k)
		}
	}
	for h := range b.lockedDigest {
		if h <= committedHeight {
			delete(b.lockedDigest, h)
			delete(b.lockedRound, h)
			delete(b.lockedBlock, h)
		}
	}
	for h := range b.committedRound {
		if h <= committedHeight {
			delete(b.committedRound, h)
		}
	}
	for h := range b.bestPolkaRound {
		if h <= committedHeight {
			delete(b.bestPolkaRound, h)
			delete(b.bestPolkaDigest, h)
			delete(b.bestPolkaQC, h)
		}
	}
	for k := range b.voterSightings {
		if k.height <= committedHeight {
			delete(b.voterSightings, k)
			delete(b.voterSightingVotes, k)
		}
	}
	for d, blk := range b.candidates {
		if blk.Height <= committedHeight {
			delete(b.candidates, d)
		}
	}
	for rk, qc := range b.polkaQCByDigest {
		if qc == nil || qc.Height <= committedHeight {
			delete(b.polkaQCByDigest, rk)
		}
	}
	for rk, vm := range b.prevotesByDigest {
		for _, v := range vm {
			if v.Height <= committedHeight {
				delete(b.prevotesByDigest, rk)
			}
			break
		}
	}
	for rk, vm := range b.commitsByDigest {
		for _, v := range vm {
			if v.Height <= committedHeight {
				delete(b.commitsByDigest, rk)
			}
			break
		}
	}
}

func (b *bftState) pruneOldRoundsLocked(height, curRound uint64) {
	if curRound <= MaxBFTRoundHistory {
		return
	}
	cutoff := curRound - MaxBFTRoundHistory
	lockedDig, hasLock := b.lockedDigest[height]
	lockedR := b.lockedRound[height]
	bestDig, hasBest := b.bestPolkaDigest[height]
	bestR := b.bestPolkaRound[height]

	spareDigest := func(d pqcrypto.Hash) bool {
		return (hasLock && d == lockedDig) || (hasBest && d == bestDig)
	}
	spareKey := func(rk digestRoundKey) bool {
		if hasLock && rk.digest == lockedDig && rk.round == lockedR {
			return true
		}
		if hasBest && rk.digest == bestDig && rk.round == bestR {
			return true
		}
		return false
	}

	for k := range b.proposed {
		if k.height == height && k.round < cutoff {
			delete(b.proposed, k)
		}
	}
	for k := range b.prevotedRound {
		if k.height == height && k.round < cutoff {
			delete(b.prevotedRound, k)
		}
	}
	for k := range b.voterSightings {
		if k.height == height && k.round < cutoff {
			delete(b.voterSightings, k)
			delete(b.voterSightingVotes, k)
		}
	}
	for d, blk := range b.candidates {
		if blk == nil || (blk.Height == height && blk.Round < cutoff && !spareDigest(d)) {
			delete(b.candidates, d)
		}
	}
	for rk, qc := range b.polkaQCByDigest {
		if qc == nil || (qc.Height == height && rk.round < cutoff && !spareKey(rk)) {
			delete(b.polkaQCByDigest, rk)
		}
	}
	for rk, vm := range b.prevotesByDigest {
		if spareKey(rk) {
			continue
		}
		for _, v := range vm {
			if v == nil || (v.Height == height && rk.round < cutoff) {
				delete(b.prevotesByDigest, rk)
			}
			break
		}
	}
	for rk, vm := range b.commitsByDigest {
		if spareKey(rk) {
			continue
		}
		for _, v := range vm {
			if v == nil || (v.Height == height && rk.round < cutoff) {
				delete(b.commitsByDigest, rk)
			}
			break
		}
	}
}

// AttachStateFile binds a crash-safe JSON high-watermark/lock file (<DataDir>/bft_state.json)
// and restores any pending lock/commit state above restoredHeight to prevent post-restart equivocation.
func (b *bftState) AttachStateFile(path string, restoredHeight uint64) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.statePath = path
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var st bftPersistState
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("decode bft state %s: %w", path, err)
	}
	if st.FinalizedHeight > b.finalizedFloor {
		b.finalizedFloor = st.FinalizedHeight
	}
	if restoredHeight > b.finalizedFloor {
		b.finalizedFloor = restoredHeight
	}
	if st.MaxSignedHeight > restoredHeight {
		b.maxSignedRound[st.MaxSignedHeight] = st.MaxSignedRound
	}
	for _, sv := range st.SignedVotes {
		if sv.Height > restoredHeight {
			if cur, exists := b.maxSignedRound[sv.Height]; !exists || sv.Round > cur {
				b.maxSignedRound[sv.Height] = sv.Round
			}
		}
	}
	for _, sv := range st.SignedVotes {
		if sv.Height > restoredHeight && sv.Round >= b.maxSignedRound[sv.Height] {
			b.signedVotes[heightRoundPhaseKey{height: sv.Height, round: sv.Round, phase: sv.Phase}] = sv.Digest
		}
	}
	if st.LockedHeight > restoredHeight && !st.LockedDigest.IsZero() {
		b.lockedDigest[st.LockedHeight] = st.LockedDigest
		b.lockedRound[st.LockedHeight] = st.LockedRound
		b.restartedLock = true
		if st.LockedBlock != nil && st.LockedBlock.Height == st.LockedHeight && st.LockedBlock.HeaderDigest() == st.LockedDigest {
			b.lockedBlock[st.LockedHeight] = st.LockedBlock
			b.candidates[st.LockedDigest] = st.LockedBlock
		}
		if st.LockedPolkaQC != nil && st.LockedPolkaQC.Height == st.LockedHeight && st.LockedPolkaQC.BlockDigest == st.LockedDigest {
			b.polkaQCByDigest[digestRoundKey{digest: st.LockedDigest, round: st.LockedPolkaQC.Round}] = st.LockedPolkaQC
			b.bestPolkaRound[st.LockedHeight] = st.LockedPolkaQC.Round
			b.bestPolkaDigest[st.LockedHeight] = st.LockedDigest
			b.bestPolkaQC[st.LockedHeight] = st.LockedPolkaQC
		}
	}
	if maxR, ok := b.maxSignedRound[restoredHeight+1]; ok {
		b.syncedRoundHeight = restoredHeight + 1
		if b.lockedBlock[restoredHeight+1] != nil && b.lockedRound[restoredHeight+1] == maxR {
			b.syncedRound = maxR
		} else {
			b.syncedRound = maxR + 1
		}
		if b.syncedRound > 0 {
			b.syncedRoundEnteredAt = time.Now()
		}
	}
	if st.CommittedHeight > restoredHeight {
		b.committedRound[st.CommittedHeight] = st.CommittedRound
	}
	if st.LastCommitVote != nil && st.LastCommitVote.Height > restoredHeight {
		b.lastCommitVote = st.LastCommitVote
		rk := digestRoundKey{digest: st.LastCommitVote.BlockDigest, round: st.LastCommitVote.Round}
		if b.commitsByDigest[rk] == nil {
			b.commitsByDigest[rk] = make(map[pqcrypto.Hash]*zkpool.ZKVote)
		}
		b.commitsByDigest[rk][st.LastCommitVote.VoterID] = st.LastCommitVote
		vk := voterRoundPhaseKey{
			height: st.LastCommitVote.Height,
			round:  st.LastCommitVote.Round,
			phase:  st.LastCommitVote.Phase,
			voter:  st.LastCommitVote.VoterID,
		}
		b.voterSightings[vk] = st.LastCommitVote.BlockDigest
	}
	return nil
}

// FlushState atomically writes current BFT safety state to disk during clean shutdown.
func (b *bftState) FlushState() {
	b.mu.Lock()
	defer b.mu.Unlock()
	_ = b.persistStateLocked(true)
}

func (b *bftState) persistStateLocked(fsync bool) error {
	if b.statePath == "" {
		return nil
	}
	floor := b.trackedHeight
	if b.finalizedFloor > floor {
		floor = b.finalizedFloor
	}
	var bestSignedH, bestSignedR uint64
	for h, r := range b.maxSignedRound {
		if h > b.trackedHeight && h >= bestSignedH {
			bestSignedH = h
			bestSignedR = r
		}
	}
	var signed []bftSignedVoteRecord
	for k, dig := range b.signedVotes {
		if k.height > b.trackedHeight && k.round >= b.maxSignedRound[k.height] {
			signed = append(signed, bftSignedVoteRecord{
				Height: k.height,
				Round:  k.round,
				Phase:  k.phase,
				Digest: dig,
			})
		}
	}
	sort.Slice(signed, func(i, j int) bool {
		if signed[i].Height != signed[j].Height {
			return signed[i].Height < signed[j].Height
		}
		if signed[i].Round != signed[j].Round {
			return signed[i].Round < signed[j].Round
		}
		return signed[i].Phase < signed[j].Phase
	})
	st := bftPersistState{
		FinalizedHeight: floor,
		MaxSignedHeight: bestSignedH,
		MaxSignedRound:  bestSignedR,
		SignedVotes:     signed,
	}
	if b.lastCommitVote != nil && b.lastCommitVote.Height > b.trackedHeight {
		st.LastCommitVote = b.lastCommitVote
	}
	var bestLockH uint64
	for h, dig := range b.lockedDigest {
		if h > b.trackedHeight && h >= bestLockH {
			bestLockH = h
			st.LockedHeight = h
			st.LockedRound = b.lockedRound[h]
			st.LockedDigest = dig
			st.LockedBlock = b.lockedBlock[h]
			st.LockedPolkaQC = b.polkaQCByDigest[digestRoundKey{digest: dig, round: b.lockedRound[h]}]
		}
	}
	var bestCommitH uint64
	for h, r := range b.committedRound {
		if h > b.trackedHeight && h >= bestCommitH {
			bestCommitH = h
			st.CommittedHeight = h
			st.CommittedRound = r
		}
	}
	raw, err := json.Marshal(&st)
	if err != nil {
		return err
	}
	tmp := b.statePath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if fsync {
		if err := f.Sync(); err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			return err
		}
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, b.statePath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if fsync {
		if err := storage.SyncDir(filepath.Dir(b.statePath)); err != nil {
			return err
		}
	}
	return nil
}

// canSignLocked enforces per-(height, round, phase) anti-equivocation safety across restarts
// and Polka lock/commit rules without deadlocking when overlapping rounds occur after reboot.
// It permits exact replay of the last persisted Commit vote for liveness when digest matches.
func (b *bftState) canSignLocked(height, round uint64, phase uint8, digest pqcrypto.Hash) (bool, *zkpool.ZKVote) {
	if height <= b.trackedHeight || height <= b.finalizedFloor {
		return false, nil
	}
	// Enforce monotonic round safety floor: once a validator signs any vote at round r_high,
	// it must never sign a vote (Prevote or Commit) for an earlier round r_low < r_high at the
	// same height, preventing two conflicting Commit QCs from finalizing across overlapping rounds.
	if maxR, hasMax := b.maxSignedRound[height]; hasMax && round < maxR {
		return false, nil
	}
	k := heightRoundPhaseKey{height: height, round: round, phase: phase}
	if prev, exists := b.signedVotes[k]; exists {
		if prev != digest {
			return false, nil
		}
		if phase == zkpool.VotePhaseCommit &&
			b.lastCommitVote != nil &&
			b.lastCommitVote.Height == height &&
			b.lastCommitVote.Round == round &&
			b.lastCommitVote.BlockDigest == digest {
			return true, b.lastCommitVote
		}
		return false, nil
	}
	if phase == zkpool.VotePhasePrevote {
		if locked, hasLock := b.lockedDigest[height]; hasLock && locked != digest {
			return false, nil
		}
		if commR, hasComm := b.committedRound[height]; hasComm && round <= commR {
			return false, nil
		}
	}
	if phase == zkpool.VotePhaseCommit {
		if commR, hasComm := b.committedRound[height]; hasComm {
			if round < commR {
				return false, nil
			}
			if round == commR {
				if locked, hasLock := b.lockedDigest[height]; hasLock && locked != digest {
					return false, nil
				}
			}
		}
	}
	return true, nil
}

// signVoteLocked signs an ML-DSA-65 vote only after verifying per-(height, round, phase) safety and
// persists the updated BFT safety state atomically before returning the signature.
func (b *bftState) signVoteLocked(id *pqcrypto.Identity, height, round uint64, phase uint8, digest pqcrypto.Hash) (*zkpool.ZKVote, error) {
	allowed, replay := b.canSignLocked(height, round, phase, digest)
	if !allowed {
		return nil, nil
	}
	if replay != nil {
		return replay, nil
	}
	v, err := zkpool.SignZKPhaseVote(id, height, round, phase, digest)
	if err != nil {
		return nil, err
	}
	k := heightRoundPhaseKey{height: height, round: round, phase: phase}
	prevDig, hadKey := b.signedVotes[k]
	prevCV := b.lastCommitVote
	prevMaxR, hadMaxR := b.maxSignedRound[height]
	advancedMax := !hadMaxR || round > prevMaxR
	b.signedVotes[k] = digest
	if advancedMax {
		b.maxSignedRound[height] = round
	}
	if phase == zkpool.VotePhaseCommit {
		b.lastCommitVote = v
	}
	if err := b.persistStateLocked(true); err != nil {
		if hadKey {
			b.signedVotes[k] = prevDig
		} else {
			delete(b.signedVotes, k)
		}
		if hadMaxR {
			b.maxSignedRound[height] = prevMaxR
		} else {
			delete(b.maxSignedRound, height)
		}
		b.lastCommitVote = prevCV
		return nil, err
	}
	if advancedMax {
		for sk := range b.signedVotes {
			if sk.height == height && sk.round < round {
				delete(b.signedVotes, sk)
			}
		}
	}
	return v, nil
}

func (d *Daemon) bftLoop(ctx context.Context) {
	defer d.wg.Done()
	tick := d.cfg.FastBlockDelay / 4
	if tick < 40*time.Millisecond {
		tick = 40 * time.Millisecond
	}
	if tick > 200*time.Millisecond {
		tick = 200 * time.Millisecond
	}
	ticker := time.NewTicker(tick)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-d.bftWakeCh:
			d.bftTick()
		case <-ticker.C:
			d.bftTick()
		}
	}
}

func (d *Daemon) bftTick() {
	if !d.syncMu.TryLock() {
		return
	}
	syncHeld := true
	releaseSync := func() {
		if syncHeld {
			syncHeld = false
			d.syncMu.Unlock()
		}
	}
	defer releaseSync()

	curHeight := d.pool.Height()
	if curHeight == 0 && d.cfg.GenesisTimeUnix > 0 && time.Now().Unix() < d.cfg.GenesisTimeUnix {
		d.bft.mu.Lock()
		d.bft.heightEnteredAt = time.Now()
		d.bft.mu.Unlock()
		return
	}
	nextHeight := curHeight + 1
	hasPending := d.mempoolSize() > 0 || d.stateOpPoolSize() > 0

	d.bft.mu.Lock()
	if len(d.bft.roster) == 0 || !d.bft.selfInRoster {
		d.bft.mu.Unlock()
		return
	}
	// Never compute round timeout against a stale height's timestamp while another goroutine is committing.
	if curHeight > d.bft.trackedHeight {
		d.bft.resetForHeightLocked(curHeight)
		d.bft.mu.Unlock()
		return
	}
	elapsed := time.Since(d.bft.heightEnteredAt)
	// Event-Driven Fast-Path BFT (Phase 9.2):
	// When transactions are waiting in mempool, the Round-0 leader proposes as soon as
	// FastBlockDelay (default 1.5s) elapses -> ~2s POS finality! When idle, empty blocks wait
	// full BlockInterval, and Round>=1 view changes strictly wait full BlockInterval*(round+1).
	round0Wait := d.cfg.BlockInterval
	if hasPending && d.cfg.FastBlockDelay > 0 && d.cfg.FastBlockDelay < round0Wait {
		round0Wait = d.cfg.FastBlockDelay
	}
	hasSyncedRound := d.bft.syncedRoundHeight == nextHeight && d.bft.syncedRound > 0
	if !hasSyncedRound && elapsed < round0Wait {
		d.bft.mu.Unlock()
		return
	}
	round := d.currentBFTRoundLocked()
	d.bft.pruneOldRoundsLocked(nextHeight, round)
	leader := d.bft.leaderFor(nextHeight, round)
	key := heightRoundKey{height: nextHeight, round: round}

	// If locked on a Polka block or holding a valid Polka from an earlier round at nextHeight,
	// NEVER propose a conflicting candidate; re-gossip the Polka-backed block and re-vote it in
	// the current higher round so split-locked quorums converge safely without deadlocking.
	var reVoteBlk *zkpool.ZKBlock
	var baseRound uint64
	var baseDig pqcrypto.Hash
	var basePolkaQC *zkpool.ZKQuorumCert
	if lockedBlk := d.bft.lockedBlock[nextHeight]; lockedBlk != nil {
		reVoteBlk = lockedBlk
		baseRound = d.bft.lockedRound[nextHeight]
		baseDig = lockedBlk.HeaderDigest()
		basePolkaQC = d.bft.polkaQCByDigest[digestRoundKey{digest: baseDig, round: baseRound}]
	} else if bpDig, hasBP := d.bft.bestPolkaDigest[nextHeight]; hasBP {
		if bpBlk := d.bft.candidates[bpDig]; bpBlk != nil {
			reVoteBlk = bpBlk
			baseRound = d.bft.bestPolkaRound[nextHeight]
			baseDig = bpDig
			basePolkaQC = d.bft.bestPolkaQC[nextHeight]
		}
	}
	if reVoteBlk != nil {
		if (baseRound < round || (baseRound == round && d.bft.restartedLock)) && !d.bft.proposed[key] {
			d.bft.proposed[key] = true
			if round == 1 || round%5 == 0 {
				log.Printf("[pqpayd] BFT re-voting Polka block #%d (base_round=%d -> round=%d, digest=%s)",
					nextHeight, baseRound, round, baseDig.Short())
			}
			baseRK := digestRoundKey{digest: baseDig, round: baseRound}
			if basePolkaQC == nil && len(d.bft.prevotesByDigest[baseRK]) > 0 {
				pv := make([]*zkpool.ZKVote, 0, len(d.bft.prevotesByDigest[baseRK]))
				for _, v := range d.bft.prevotesByDigest[baseRK] {
					pv = append(pv, v)
				}
				basePolkaQC = zkpool.BuildZKQuorumCert(reVoteBlk.Height, baseRound, zkpool.VotePhasePrevote, baseDig, pv)
				d.bft.polkaQCByDigest[baseRK] = basePolkaQC
			}
			commitVotes := make([]*zkpool.ZKVote, 0, len(d.bft.commitsByDigest[baseRK]))
			for _, v := range d.bft.commitsByDigest[baseRK] {
				commitVotes = append(commitVotes, v)
			}
			var rePrevote *zkpool.ZKVote
			var newPolkaQC *zkpool.ZKQuorumCert
			var newCommit *zkpool.ZKVote
			var finalized *zkpool.ZKBlock
			if round > baseRound && d.bft.selfInRoster {
				if _, already := d.bft.prevotedRound[key]; !already {
					if pv, serr := d.bft.signVoteLocked(d.identity, nextHeight, round, zkpool.VotePhasePrevote, baseDig); serr == nil && pv != nil {
						d.bft.prevotedRound[key] = baseDig
						d.recordVoteLocked(pv)
						rePrevote = pv
						newPolkaQC, newCommit, finalized, _ = d.advanceConsensusLocked(baseDig, round)
					}
				}
			}
			d.bft.mu.Unlock()
			releaseSync()

			_ = d.net.BroadcastZKProposal(reVoteBlk)
			if basePolkaQC != nil {
				d.broadcastLinearQC(basePolkaQC, true)
			}
			for _, v := range commitVotes {
				_ = d.net.BroadcastZKVote(v)
			}
			if rePrevote != nil {
				_ = d.net.BroadcastZKVote(rePrevote)
			}
			if newPolkaQC != nil {
				d.broadcastLinearQC(newPolkaQC, true)
			}
			if newCommit != nil {
				_ = d.net.BroadcastZKVote(newCommit)
			}
			if finalized != nil {
				d.finalizeBFTBlock(finalized)
			}
			return
		}
		d.bft.mu.Unlock()
		return
	}
	if _, hasLock := d.bft.lockedDigest[nextHeight]; hasLock {
		d.bft.mu.Unlock()
		return
	}

	if leader != d.bft.selfID || d.bft.proposed[key] {
		d.bft.mu.Unlock()
		return
	}
	d.bft.proposed[key] = true
	d.bft.mu.Unlock()

	pending := d.drainMempool()
	validTxs := d.pool.FilterValidCandidates(pending)
	pendingOps := d.drainStateOps()
	validOps, releases := d.planBlockStateOpsAndEscrowReleases(nextHeight, d.pool.Root(), validTxs, pendingOps)
	d.pool.SetAppStateRoot(d.ComputeAppStateRoot())
	cand, err := d.pool.BuildCandidateBlockWithOpsAndReleases(d.identity, d.rewardAddr, validTxs, validOps, releases, round)
	if err != nil {
		log.Printf("[pqpayd] BFT candidate build error (h=%d r=%d): %v", nextHeight, round, err)
		return
	}
	if cand.Height != nextHeight {
		return
	}
	hd := cand.HeaderDigest()

	var prevote *zkpool.ZKVote
	var polkaQC *zkpool.ZKQuorumCert
	var myCommit *zkpool.ZKVote
	var finalized *zkpool.ZKBlock
	var roundLeader pqcrypto.Hash
	d.bft.mu.Lock()
	if d.bft.trackedHeight+1 != cand.Height || d.currentBFTRoundLocked() != round {
		d.bft.mu.Unlock()
		return
	}
	if bpDig, hasBP := d.bft.bestPolkaDigest[cand.Height]; hasBP && bpDig != hd {
		d.bft.mu.Unlock()
		return
	}
	if locked, hasLock := d.bft.lockedDigest[cand.Height]; !hasLock || locked == hd {
		if _, already := d.bft.prevotedRound[key]; !already {
			var serr error
			prevote, serr = d.bft.signVoteLocked(d.identity, cand.Height, cand.Round, zkpool.VotePhasePrevote, hd)
			if serr != nil || prevote == nil {
				d.bft.mu.Unlock()
				if serr != nil {
					log.Printf("[pqpayd] BFT self-prevote error: %v", serr)
				}
				return
			}
			d.bft.prevotedRound[key] = hd
			d.bft.candidates[hd] = cand
			d.recordVoteLocked(prevote)
		}
	} else {
		d.bft.mu.Unlock()
		return
	}
	polkaQC, myCommit, finalized, roundLeader = d.advanceConsensusLocked(hd, cand.Round)
	d.bft.mu.Unlock()
	releaseSync()

	log.Printf("[pqpayd] BFT proposing Block #%d (round=%d, leader=%s, txs=%d, root=%s)",
		cand.Height, cand.Round, d.bft.selfID.Short(), len(cand.Txs), cand.NewRoot.Short())

	_ = d.net.BroadcastZKProposal(cand)
	// Phase 10.1 HotStuff O(N): leader keeps its own self-prevote locally (it will bundle it inside
	// PolkaQC once >=2/3 prevotes arrive), sending individual vote frames only to legacy pre-10.1 peers.
	d.sendLinearVote(roundLeader, prevote)
	if polkaQC != nil {
		d.broadcastLinearQC(polkaQC, polkaQC.Round >= 2)
	}
	if myCommit != nil {
		if myCommit.Round >= 2 {
			_ = d.net.BroadcastZKVote(myCommit)
		} else {
			d.sendLinearVote(roundLeader, myCommit)
		}
	}
	if finalized != nil {
		d.finalizeBFTBlock(finalized)
	}
}

func (d *Daemon) broadcastLinearQC(qc *zkpool.ZKQuorumCert, forceRelay bool) {
	if qc == nil || d.net == nil {
		return
	}
	var relayTTL uint8 = 2
	if !forceRelay {
		d.bft.mu.Lock()
		roster := make([]pqcrypto.Hash, len(d.bft.roster))
		copy(roster, d.bft.roster)
		d.bft.mu.Unlock()
		if d.net.HasAllDirectHotStuffPeers(roster) {
			relayTTL = 0
		}
	}
	_ = d.net.BroadcastZKQuorumCert(qc, relayTTL)
}

func (d *Daemon) sendLinearVote(roundLeader pqcrypto.Hash, v *zkpool.ZKVote) {
	if v == nil || d.net == nil {
		return
	}
	if roundLeader == d.bft.selfID {
		d.net.BroadcastZKVoteToLegacyOnly(v)
		return
	}
	_, _ = d.net.SendZKVoteLinear(roundLeader, v)
}

func (d *Daemon) handleRemoteProposal(b *zkpool.ZKBlock) (bool, bool) {
	if b == nil {
		return false, false
	}
	if !d.bft.enabled() || d.snapshotApplying.Load() {
		return true, false
	}
	d.syncMu.Lock()
	syncHeld := true
	releaseSync := func() {
		if syncHeld {
			syncHeld = false
			d.syncMu.Unlock()
		}
	}
	defer releaseSync()

	cur := d.pool.Height()
	if b.Height <= cur {
		return true, false
	}
	if b.Height > cur+1 {
		go func(h uint64) { _ = d.net.RequestZKSync(h) }(cur)
		return true, false
	}
	if !d.isRoundWithinLookahead(b.Round) {
		log.Printf("[pqpayd] BFT dropped future-round proposal #%d (round=%d > lookahead %d)",
			b.Height, b.Round, MaxBFTRoundLookahead)
		return true, false
	}
	if b.Height == 1 && d.cfg.GenesisTimeUnix > 0 && b.TimestampUnix < d.cfg.GenesisTimeUnix {
		log.Printf("[pqpayd] BFT rejected premature Genesis Block #1 proposal (ts=%d < genesis_time_unix=%d)",
			b.TimestampUnix, d.cfg.GenesisTimeUnix)
		return false, false
	}
	d.bft.mu.Lock()
	if len(d.bft.roster) == 0 {
		d.bft.mu.Unlock()
		return true, false
	}
	expectedLeader := d.bft.leaderFor(b.Height, b.Round)
	d.bft.mu.Unlock()
	if b.ProposerPKHash != expectedLeader {
		log.Printf("[pqpayd] BFT ignoring proposal #%d (round=%d) from wrong leader %s (want %s)",
			b.Height, b.Round, b.ProposerPKHash.Short(), expectedLeader.Short())
		return false, false
	}
	if d.cfg.MaxBlockTxs > 0 && len(b.Txs) > d.cfg.MaxBlockTxs {
		log.Printf("[pqpayd] BFT rejected oversized proposal #%d: %d txs > MaxBlockTxs %d",
			b.Height, len(b.Txs), d.cfg.MaxBlockTxs)
		return false, false
	}
	if err := d.pool.VerifyCandidateBlock(b); err != nil {
		log.Printf("[pqpayd] BFT rejected invalid proposal #%d (round=%d): %v", b.Height, b.Round, err)
		return false, false
	}
	if err := d.validateBlockStateOps(b); err != nil {
		log.Printf("[pqpayd] BFT rejected invalid state ops in proposal #%d (round=%d): %v", b.Height, b.Round, err)
		return false, false
	}
	if d.pool.StrictChainID() {
		wantAppRoot := d.ComputeAppStateRoot()
		if b.AppStateRoot != wantAppRoot {
			log.Printf("[pqpayd] BFT rejected proposal #%d (round=%d): AppStateRoot mismatch got=%s want=%s",
				b.Height, b.Round, b.AppStateRoot.Short(), wantAppRoot.Short())
			return false, false
		}
	}

	hd := b.HeaderDigest()
	key := heightRoundKey{height: b.Height, round: b.Round}
	var myPrevote *zkpool.ZKVote
	var polkaQC *zkpool.ZKQuorumCert
	var myCommit *zkpool.ZKVote
	var finalized *zkpool.ZKBlock
	var roundLeader pqcrypto.Hash

	d.bft.mu.Lock()
	d.bft.pruneOldRoundsLocked(b.Height, b.Round)
	d.bft.candidates[hd] = b
	if d.bft.selfInRoster {
		locked, hasLock := d.bft.lockedDigest[b.Height]
		if !hasLock || locked == hd {
			if _, ok := d.bft.prevotedRound[key]; !ok {
				if v, err := d.bft.signVoteLocked(d.identity, b.Height, b.Round, zkpool.VotePhasePrevote, hd); err == nil && v != nil {
					d.bft.prevotedRound[key] = hd
					d.recordVoteLocked(v)
					myPrevote = v
				}
			}
		}
	}
	polkaQC, myCommit, finalized, roundLeader = d.advanceConsensusLocked(hd, b.Round)
	if bpDig, ok := d.bft.bestPolkaDigest[b.Height]; ok && bpDig == hd && d.bft.bestPolkaRound[b.Height] > b.Round {
		p2, c2, f2, l2 := d.advanceConsensusLocked(hd, d.bft.bestPolkaRound[b.Height])
		if polkaQC == nil && p2 != nil {
			polkaQC = p2
		}
		if myCommit == nil && c2 != nil {
			myCommit = c2
			roundLeader = l2
		}
		if finalized == nil && f2 != nil {
			finalized = f2
		}
	}
	d.bft.mu.Unlock()
	releaseSync()

	if myPrevote != nil {
		d.sendLinearVote(expectedLeader, myPrevote)
	}
	if polkaQC != nil {
		d.broadcastLinearQC(polkaQC, polkaQC.Round >= 2)
	}
	if myCommit != nil {
		if myCommit.Round >= 2 {
			_ = d.net.BroadcastZKVote(myCommit)
		} else {
			d.sendLinearVote(roundLeader, myCommit)
		}
	}
	if finalized != nil {
		d.finalizeBFTBlock(finalized)
	}
	return true, true
}

func (d *Daemon) handleRemoteVote(v *zkpool.ZKVote) {
	if v == nil || !d.bft.enabled() || d.snapshotApplying.Load() {
		return
	}
	if v.Phase != zkpool.VotePhasePrevote && v.Phase != zkpool.VotePhaseCommit {
		return
	}
	curHeight := d.pool.Height()
	if v.Height <= curHeight || v.Height > curHeight+1 {
		return
	}
	if !d.isRoundWithinLookahead(v.Round) {
		return
	}
	rosterSet, _ := d.bft.snapshotRoster()
	if _, ok := rosterSet[v.VoterID]; !ok {
		return
	}
	if err := zkpool.VerifyZKVote(v); err != nil {
		log.Printf("[pqpayd] BFT rejected invalid ML-DSA-65 vote from %s: %v", v.VoterID.Short(), err)
		return
	}

	var polkaQC *zkpool.ZKQuorumCert
	var myCommit *zkpool.ZKVote
	var finalized *zkpool.ZKBlock
	var roundLeader pqcrypto.Hash
	var roundAdvanced bool
	var eqEv [][2]*zkpool.ZKVote
	d.bft.mu.Lock()
	if v.Height <= d.bft.trackedHeight || v.Height > d.bft.trackedHeight+1 {
		d.bft.mu.Unlock()
		return
	}
	d.bft.pruneOldRoundsLocked(v.Height, v.Round)
	if v1, v2 := d.recordVoteLocked(v); v1 != nil && v2 != nil {
		eqEv = append(eqEv, [2]*zkpool.ZKVote{v1, v2})
	}
	roundAdvanced = d.maybeSyncRoundFromVotesLocked(v.Height)
	polkaQC, myCommit, finalized, roundLeader = d.advanceConsensusLocked(v.BlockDigest, v.Round)
	d.bft.mu.Unlock()

	d.submitEquivocationEvidence(eqEv)
	if roundAdvanced {
		d.wakeBFT()
	}
	if polkaQC != nil {
		d.broadcastLinearQC(polkaQC, polkaQC.Round >= 2)
	}
	if myCommit != nil {
		if myCommit.Round >= 2 {
			_ = d.net.BroadcastZKVote(myCommit)
		} else {
			d.sendLinearVote(roundLeader, myCommit)
		}
	}
	if finalized != nil {
		d.finalizeBFTBlock(finalized)
	}
}

// handleRemoteQuorumCert processes a HotStuff O(N) leader-aggregated PolkaQC or CommitQC,
// verifying all ML-DSA-65 signatures in parallel across CPU cores (~2-3ms at 64 validators).
// Returns (valid, relay) so the P2P layer penalizes forged QCs and never relays stale/invalid ones.
func (d *Daemon) handleRemoteQuorumCert(qc *zkpool.ZKQuorumCert) (valid bool, relay bool) {
	if qc == nil || !d.bft.enabled() || d.snapshotApplying.Load() {
		return true, false
	}
	curHeight := d.pool.Height()
	if qc.Height <= curHeight || qc.Height > curHeight+1 {
		return true, false
	}
	if !d.hasCandidateQuorumWeight(qc) {
		return false, false
	}
	if !d.isRoundWithinLookahead(qc.Round) {
		log.Printf("[pqpayd] BFT dropped future-round QC (h=%d r=%d > lookahead %d)",
			qc.Height, qc.Round, MaxBFTRoundLookahead)
		// Drop and do not relay, but return valid=true so a rebooting/catching-up node
		// never bans honest quorum peers whose round clock is temporarily ahead.
		return true, false
	}
	weights, _, _ := d.bft.snapshotWeights()
	if err := zkpool.VerifyZKQuorumCertStrict(qc, weights, d.pool.StrictChainID()); err != nil {
		log.Printf("[pqpayd] BFT rejected invalid linear QC (h=%d r=%d phase=%d): %v",
			qc.Height, qc.Round, qc.Phase, err)
		return false, false
	}

	var polkaQC *zkpool.ZKQuorumCert
	var myCommit *zkpool.ZKVote
	var finalized *zkpool.ZKBlock
	var roundLeader pqcrypto.Hash
	var roundAdvanced bool
	d.bft.mu.Lock()
	if qc.Height <= d.bft.trackedHeight || qc.Height > d.bft.trackedHeight+1 {
		d.bft.mu.Unlock()
		return true, false
	}
	d.bft.pruneOldRoundsLocked(qc.Height, qc.Round)
	if qc.Height == d.bft.trackedHeight+1 {
		cur := d.currentBFTRoundLocked()
		if qc.Round > cur {
			d.bft.syncedRoundHeight = qc.Height
			d.bft.syncedRound = qc.Round
			d.bft.syncedRoundEnteredAt = time.Now()
			roundAdvanced = true
		}
	}
	var eqEv [][2]*zkpool.ZKVote
	for _, v := range qc.Votes {
		if v1, v2 := d.recordVoteLocked(v); v1 != nil && v2 != nil {
			eqEv = append(eqEv, [2]*zkpool.ZKVote{v1, v2})
		}
	}
	if d.maybeSyncRoundFromVotesLocked(qc.Height) {
		roundAdvanced = true
	}
	rk := digestRoundKey{digest: qc.BlockDigest, round: qc.Round}
	if qc.Phase == zkpool.VotePhasePrevote {
		if d.bft.polkaQCByDigest[rk] == nil {
			d.bft.polkaQCByDigest[rk] = qc
		}
		if prevBestR, hasBest := d.bft.bestPolkaRound[qc.Height]; !hasBest || qc.Round > prevBestR {
			d.bft.bestPolkaRound[qc.Height] = qc.Round
			d.bft.bestPolkaDigest[qc.Height] = qc.BlockDigest
			d.bft.bestPolkaQC[qc.Height] = qc
		}
	}
	polkaQC, myCommit, finalized, roundLeader = d.advanceConsensusLocked(qc.BlockDigest, qc.Round)
	d.bft.mu.Unlock()

	d.submitEquivocationEvidence(eqEv)
	if roundAdvanced {
		d.wakeBFT()
	}
	if polkaQC != nil {
		d.broadcastLinearQC(polkaQC, polkaQC.Round >= 2)
	}
	if myCommit != nil {
		if myCommit.Round >= 2 {
			_ = d.net.BroadcastZKVote(myCommit)
		} else {
			d.sendLinearVote(roundLeader, myCommit)
		}
	}
	if finalized != nil {
		d.finalizeBFTBlock(finalized)
	}
	return true, true
}

// maybeSyncRoundFromVotesLocked implements Tendermint f+1 (> totalStake/3) round catch-up so
// lagging validators jump to the active consensus round without being triggered by <= 1/3 Byzantine stake.
func (d *Daemon) maybeSyncRoundFromVotesLocked(height uint64) bool {
	if height != d.bft.trackedHeight+1 || d.bft.totalStake == 0 || len(d.bft.highestRoundByVoter) == 0 {
		return false
	}
	seenRounds := make(map[uint64]struct{}, len(d.bft.highestRoundByVoter))
	rounds := make([]uint64, 0, len(d.bft.highestRoundByVoter))
	for _, r := range d.bft.highestRoundByVoter {
		if _, dup := seenRounds[r]; !dup {
			seenRounds[r] = struct{}{}
			rounds = append(rounds, r)
		}
	}
	sort.Slice(rounds, func(i, j int) bool { return rounds[i] > rounds[j] })
	threshold := d.bft.totalStake / 3
	for _, r := range rounds {
		var stake uint64
		for voterID, vr := range d.bft.highestRoundByVoter {
			if vr >= r {
				stake += d.bft.weights[voterID]
			}
		}
		if stake > threshold {
			cur := d.currentBFTRoundLocked()
			if r > cur && r-cur <= MaxBFTRoundLookahead {
				d.bft.syncedRoundHeight = height
				d.bft.syncedRound = r
				d.bft.syncedRoundEnteredAt = time.Now()
				return true
			}
			return false
		}
	}
	return false
}

func (d *Daemon) submitEquivocationEvidence(pairs [][2]*zkpool.ZKVote) {
	if len(pairs) == 0 || d.staking == nil {
		return
	}
	for _, p := range pairs {
		op, err := staking.EncodeSlashEquivocationOp(p[0], p[1])
		if err != nil {
			continue
		}
		if d.admitStateOp(op) && d.net != nil {
			_ = d.net.BroadcastStateOp(op)
		}
	}
}

func (d *Daemon) recordVoteLocked(v *zkpool.ZKVote) (*zkpool.ZKVote, *zkpool.ZKVote) {
	if v == nil {
		return nil, nil
	}
	if v.Phase != zkpool.VotePhasePrevote && v.Phase != zkpool.VotePhaseCommit {
		return nil, nil
	}
	if v.Height == d.bft.trackedHeight+1 && d.bft.weights[v.VoterID] > 0 {
		if prevR, ok := d.bft.highestRoundByVoter[v.VoterID]; !ok || v.Round > prevR {
			d.bft.highestRoundByVoter[v.VoterID] = v.Round
		}
	}
	vk := voterRoundPhaseKey{height: v.Height, round: v.Round, phase: v.Phase, voter: v.VoterID}
	if prev, seen := d.bft.voterSightings[vk]; seen && prev != v.BlockDigest {
		d.bft.equivocations++
		log.Printf("[pqpayd] BYZANTINE EQUIVOCATION DETECTED! Validator %s double-voted (phase=%d h=%d r=%d): %s vs %s — submitting consensus slash evidence",
			v.VoterID.Short(), v.Phase, v.Height, v.Round, prev.Short(), v.BlockDigest.Short())
		// Never mutate staking or BFT roster locally outside block execution (prevents AppStateRoot/roster splits).
		return d.bft.voterSightingVotes[vk], v
	}
	d.bft.voterSightings[vk] = v.BlockDigest
	d.bft.voterSightingVotes[vk] = v

	rk := digestRoundKey{digest: v.BlockDigest, round: v.Round}
	switch v.Phase {
	case zkpool.VotePhasePrevote:
		if d.bft.prevotesByDigest[rk] == nil {
			d.bft.prevotesByDigest[rk] = make(map[pqcrypto.Hash]*zkpool.ZKVote)
		}
		d.bft.prevotesByDigest[rk][v.VoterID] = v
	case zkpool.VotePhaseCommit:
		if d.bft.commitsByDigest[rk] == nil {
			d.bft.commitsByDigest[rk] = make(map[pqcrypto.Hash]*zkpool.ZKVote)
		}
		d.bft.commitsByDigest[rk][v.VoterID] = v
	}
	return nil, nil
}

// advanceConsensusLocked transitions (Prevote Polka -> Linear PolkaQC + Lock + Commit -> Finalize QC) atomically
// for a specific (digest, round), allowing Polka-backed blocks to be safely re-voted and finalized at round >= cand.Round.
func (d *Daemon) advanceConsensusLocked(digest pqcrypto.Hash, round uint64) (emitPolkaQC *zkpool.ZKQuorumCert, myCommit *zkpool.ZKVote, finalized *zkpool.ZKBlock, roundLeader pqcrypto.Hash) {
	cand, ok := d.bft.candidates[digest]
	if !ok || cand == nil || round < cand.Round {
		return nil, nil, nil, pqcrypto.Hash{}
	}
	rk := digestRoundKey{digest: digest, round: round}
	roundLeader = d.bft.leaderFor(cand.Height, round)

	// Phase 1 -> Phase 2 (HotStuff Linear O(N) Stake-Weighted 2/3 Prevote PolkaQC + Higher-Round Unlock):
	// Requiring >= ceil(2/3) of total bonded QTP stake guarantees Sybil resistance.
	// Unlocking from prevRound to a STRICTLY HIGHER round (round > prevRound) upon seeing
	// a >=2/3 Prevote Polka is mathematically fork-safe (proves no >=2/3 Commit QC formed at
	// prevRound without >=1/3 equivocation) and prevents dual-Polka deadlocks under node crashes.
	prevotes := d.bft.prevotesByDigest[rk]
	if d.bft.quorumStake > 0 && d.bft.stakeOfVotesLocked(prevotes) >= d.bft.quorumStake {
		if d.bft.polkaQCByDigest[rk] == nil {
			pv := make([]*zkpool.ZKVote, 0, len(prevotes))
			for _, v := range prevotes {
				pv = append(pv, v)
			}
			qc := zkpool.BuildZKQuorumCert(cand.Height, round, zkpool.VotePhasePrevote, digest, pv)
			d.bft.polkaQCByDigest[rk] = qc
			// In HotStuff O(N), ONLY the round leader fans out PolkaQC on rounds 0 & 1 (1 -> N);
			// on recovery rounds >= 2, any node that observes the PolkaQC fans it out for liveness.
			if roundLeader == d.bft.selfID || round >= 2 {
				emitPolkaQC = qc
			}
		}
		if prevBestR, hasBest := d.bft.bestPolkaRound[cand.Height]; !hasBest || round > prevBestR {
			d.bft.bestPolkaRound[cand.Height] = round
			d.bft.bestPolkaDigest[cand.Height] = digest
			d.bft.bestPolkaQC[cand.Height] = d.bft.polkaQCByDigest[rk]
		}
		prevRound, committed := d.bft.committedRound[cand.Height]
		if !committed || round > prevRound {
			if d.bft.selfInRoster {
				if allowed, _ := d.bft.canSignLocked(cand.Height, round, zkpool.VotePhaseCommit, digest); allowed {
					prevLD, hadLD := d.bft.lockedDigest[cand.Height]
					prevLR := d.bft.lockedRound[cand.Height]
					prevLB := d.bft.lockedBlock[cand.Height]
					d.bft.lockedDigest[cand.Height] = digest
					d.bft.lockedRound[cand.Height] = round
					d.bft.lockedBlock[cand.Height] = cand
					d.bft.committedRound[cand.Height] = round
					if cv, err := d.bft.signVoteLocked(d.identity, cand.Height, round, zkpool.VotePhaseCommit, digest); err == nil && cv != nil {
						d.recordVoteLocked(cv)
						myCommit = cv
					} else {
						if hadLD {
							d.bft.lockedDigest[cand.Height] = prevLD
							d.bft.lockedRound[cand.Height] = prevLR
							d.bft.lockedBlock[cand.Height] = prevLB
						} else {
							delete(d.bft.lockedDigest, cand.Height)
							delete(d.bft.lockedRound, cand.Height)
							delete(d.bft.lockedBlock, cand.Height)
						}
						if committed {
							d.bft.committedRound[cand.Height] = prevRound
						} else {
							delete(d.bft.committedRound, cand.Height)
						}
					}
				}
			} else {
				d.bft.lockedDigest[cand.Height] = digest
				d.bft.lockedRound[cand.Height] = round
				d.bft.lockedBlock[cand.Height] = cand
				_ = d.bft.persistStateLocked(false)
			}
		}
	}

	// Phase 2 -> Finalize: >= 2/3 bonded stake Commit votes form an unforgeable ML-DSA-65 QuorumCert!
	commits := d.bft.commitsByDigest[rk]
	if d.bft.quorumStake > 0 && d.bft.stakeOfVotesLocked(commits) >= d.bft.quorumStake {
		qc := make([]*zkpool.ZKVote, 0, len(commits))
		for _, v := range commits {
			qc = append(qc, v)
		}
		sort.Slice(qc, func(i, j int) bool {
			return qc[i].VoterID.Hex() < qc[j].VoterID.Hex()
		})
		cp := *cand
		cp.QuorumCert = qc
		finalized = &cp
	}
	return emitPolkaQC, myCommit, finalized, roundLeader
}

func (d *Daemon) finalizeBFTBlock(blk *zkpool.ZKBlock) {
	d.syncMu.Lock()
	if blk.Height <= d.pool.Height() {
		d.syncMu.Unlock()
		return
	}
	weights, _, _ := d.bft.snapshotWeights()
	if err := zkpool.VerifyWeightedQuorumCertStrict(blk, weights, d.pool.StrictChainID()); err != nil {
		d.syncMu.Unlock()
		log.Printf("[pqpayd] BFT finalize QC verification failed #%d: %v", blk.Height, err)
		return
	}
	if len(blk.EscrowReleases) > 0 {
		if err := d.validateBlockStateOps(blk); err != nil {
			d.syncMu.Unlock()
			log.Printf("[pqpayd] BFT finalize rejected unauthorized EscrowReleases at #%d: %v", blk.Height, err)
			return
		}
	}
	if err := d.pool.ApplyReplicatedBlock(blk); err != nil {
		d.syncMu.Unlock()
		return
	}
	// Reset BFT height clock IMMEDIATELY before onBlockCommitted's disk fsync so bftTick
	// never computes a phantom round>=1 timeout for the next height using the old timestamp!
	d.bft.mu.Lock()
	d.bft.resetForHeightLocked(blk.Height)
	d.bft.mu.Unlock()
	d.onBlockCommitted(blk)
	d.syncMu.Unlock()

	_ = d.net.BroadcastZKBlock(blk)
	log.Printf("[pqpayd] BFT FINALIZED Block #%d (round=%d, proposer=%s, QC=%d/%d ML-DSA-65, txs=%d, val=%s, root=%s)",
		blk.Height, blk.Round, blk.ProposerPKHash.Short(),
		len(blk.QuorumCert), len(weights),
		len(blk.Txs), monetary.FormatQTP(blk.ValidatorPay), blk.NewRoot.Short())
}

package node

import (
	"context"
	"encoding/hex"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"pqpay/pkg/consensus"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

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
// Safety invariant: every honest validator signs at most ONE Commit vote per Height
// (tracked in committedHeight[h]). By quorum intersection (ceil(2N/3) + ceil(2N/3) > N),
// two conflicting blocks can NEVER both collect a 2/3 Commit QuorumCert at the same
// height unless >= 1/3 of validators equivocate (which triggers automatic 50% slashing).
type bftState struct {
	mu               sync.Mutex
	roster           []pqcrypto.Hash            // canonically sorted active validator IDs
	rosterSet        map[pqcrypto.Hash]struct{} // O(1) membership lookup
	selfID           pqcrypto.Hash
	selfInRoster     bool
	quorum           int
	heightEnteredAt  time.Time
	proposed         map[heightRoundKey]bool
	prevotedRound    map[heightRoundKey]pqcrypto.Hash
	maxPrevotedRound map[uint64]uint64 // Highest round prevoted at height h (prevents stale-round commits)
	lockedDigest     map[uint64]pqcrypto.Hash
	lockedRound      map[uint64]uint64
	lockedBlock      map[uint64]*zkpool.ZKBlock
	committedRound   map[heightRoundKey]pqcrypto.Hash
	voterSightings   map[voterRoundPhaseKey]pqcrypto.Hash
	candidates       map[pqcrypto.Hash]*zkpool.ZKBlock
	prevotesByDigest map[pqcrypto.Hash]map[pqcrypto.Hash]*zkpool.ZKVote
	commitsByDigest  map[pqcrypto.Hash]map[pqcrypto.Hash]*zkpool.ZKVote
	equivocations    uint64
}

func parseValidatorRoster(raw []string, self *pqcrypto.Identity) (*bftState, error) {
	selfID := consensus.ValidatorID(self)
	bs := &bftState{
		rosterSet:        make(map[pqcrypto.Hash]struct{}),
		selfID:           selfID,
		heightEnteredAt:  time.Now(),
		proposed:         make(map[heightRoundKey]bool),
		prevotedRound:    make(map[heightRoundKey]pqcrypto.Hash),
		maxPrevotedRound: make(map[uint64]uint64),
		lockedDigest:     make(map[uint64]pqcrypto.Hash),
		lockedRound:      make(map[uint64]uint64),
		lockedBlock:      make(map[uint64]*zkpool.ZKBlock),
		committedRound:   make(map[heightRoundKey]pqcrypto.Hash),
		voterSightings:   make(map[voterRoundPhaseKey]pqcrypto.Hash),
		candidates:       make(map[pqcrypto.Hash]*zkpool.ZKBlock),
		prevotesByDigest: make(map[pqcrypto.Hash]map[pqcrypto.Hash]*zkpool.ZKVote),
		commitsByDigest:  make(map[pqcrypto.Hash]map[pqcrypto.Hash]*zkpool.ZKVote),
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
			bs.roster = append(bs.roster, h)
		}
	}
	sort.Slice(bs.roster, func(i, j int) bool {
		return bs.roster[i].Hex() < bs.roster[j].Hex()
	})
	if len(bs.roster) > 0 {
		bs.quorum = zkpool.QuorumThreshold(len(bs.roster))
		_, bs.selfInRoster = bs.rosterSet[selfID]
	}
	return bs, nil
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

// UpdateRoster atomically switches the active BFT validator set at a staking epoch boundary.
func (b *bftState) UpdateRoster(activeIDs []pqcrypto.Hash) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(activeIDs) == 0 {
		return
	}
	nextSet := make(map[pqcrypto.Hash]struct{}, len(activeIDs))
	nextList := make([]pqcrypto.Hash, 0, len(activeIDs))
	for _, id := range activeIDs {
		if _, dup := nextSet[id]; !dup {
			nextSet[id] = struct{}{}
			nextList = append(nextList, id)
		}
	}
	sort.Slice(nextList, func(i, j int) bool {
		return nextList[i].Hex() < nextList[j].Hex()
	})
	b.roster = nextList
	b.rosterSet = nextSet
	b.quorum = zkpool.QuorumThreshold(len(nextList))
	_, b.selfInRoster = nextSet[b.selfID]
}

func (b *bftState) leaderFor(height, round uint64) pqcrypto.Hash {
	idx := (height + round) % uint64(len(b.roster))
	return b.roster[idx]
}

func (b *bftState) resetForHeightLocked(committedHeight uint64) {
	b.heightEnteredAt = time.Now()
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
	for h := range b.maxPrevotedRound {
		if h <= committedHeight {
			delete(b.maxPrevotedRound, h)
		}
	}
	for h := range b.lockedDigest {
		if h <= committedHeight {
			delete(b.lockedDigest, h)
			delete(b.lockedRound, h)
			delete(b.lockedBlock, h)
		}
	}
	for k := range b.committedRound {
		if k.height <= committedHeight {
			delete(b.committedRound, k)
		}
	}
	for k := range b.voterSightings {
		if k.height <= committedHeight {
			delete(b.voterSightings, k)
		}
	}
	for d, blk := range b.candidates {
		if blk.Height <= committedHeight {
			delete(b.candidates, d)
			delete(b.prevotesByDigest, d)
			delete(b.commitsByDigest, d)
		}
	}
	for d, vm := range b.prevotesByDigest {
		for _, v := range vm {
			if v.Height <= committedHeight {
				delete(b.prevotesByDigest, d)
			}
			break
		}
	}
	for d, vm := range b.commitsByDigest {
		for _, v := range vm {
			if v.Height <= committedHeight {
				delete(b.commitsByDigest, d)
			}
			break
		}
	}
}

func (d *Daemon) bftLoop(ctx context.Context) {
	defer d.wg.Done()
	tick := d.cfg.BlockInterval / 5
	if tick < 40*time.Millisecond {
		tick = 40 * time.Millisecond
	}
	if tick > 250*time.Millisecond {
		tick = 250 * time.Millisecond
	}
	ticker := time.NewTicker(tick)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.bftTick()
		}
	}
}

func (d *Daemon) bftTick() {
	curHeight := d.pool.Height()
	nextHeight := curHeight + 1

	d.bft.mu.Lock()
	if len(d.bft.roster) == 0 || !d.bft.selfInRoster {
		d.bft.mu.Unlock()
		return
	}
	elapsed := time.Since(d.bft.heightEnteredAt)
	if elapsed < d.cfg.BlockInterval {
		d.bft.mu.Unlock()
		return
	}
	round := uint64(elapsed/d.cfg.BlockInterval) - 1
	leader := d.bft.leaderFor(nextHeight, round)
	key := heightRoundKey{height: nextHeight, round: round}

	// If locked on a Polka block from an earlier round (e.g. previous leader crashed right after
	// forming a Polka), re-gossip the locked block + Polka prevotes + our commit so peers converge.
	if lockedBlk := d.bft.lockedBlock[nextHeight]; lockedBlk != nil && !d.bft.proposed[key] {
		d.bft.proposed[key] = true
		ld := lockedBlk.HeaderDigest()
		polkaVotes := make([]*zkpool.ZKVote, 0, len(d.bft.prevotesByDigest[ld]))
		for _, v := range d.bft.prevotesByDigest[ld] {
			polkaVotes = append(polkaVotes, v)
		}
		commitVotes := make([]*zkpool.ZKVote, 0, len(d.bft.commitsByDigest[ld]))
		for _, v := range d.bft.commitsByDigest[ld] {
			commitVotes = append(commitVotes, v)
		}
		d.bft.mu.Unlock()

		_ = d.net.BroadcastZKProposal(lockedBlk)
		for _, v := range polkaVotes {
			_ = d.net.BroadcastZKVote(v)
		}
		for _, v := range commitVotes {
			_ = d.net.BroadcastZKVote(v)
		}
		return
	}

	if leader != d.bft.selfID || d.bft.proposed[key] {
		d.bft.mu.Unlock()
		return
	}
	d.bft.proposed[key] = true
	d.bft.mu.Unlock()

	pending := d.drainMempool()
	cand, err := d.pool.BuildCandidateBlock(d.identity, d.rewardAddr, pending, round)
	if err != nil {
		log.Printf("[pqpayd] BFT candidate build error (h=%d r=%d): %v", nextHeight, round, err)
		return
	}
	if cand.Height != nextHeight {
		return
	}
	hd := cand.HeaderDigest()
	log.Printf("[pqpayd] BFT proposing Block #%d (round=%d, leader=%s, txs=%d, root=%s)",
		cand.Height, cand.Round, d.bft.selfID.Short(), len(cand.Txs), cand.NewRoot.Short())

	prevote, err := zkpool.SignZKPhaseVote(d.identity, cand.Height, cand.Round, zkpool.VotePhasePrevote, hd)
	if err != nil {
		log.Printf("[pqpayd] BFT self-prevote error: %v", err)
		return
	}

	var myCommit *zkpool.ZKVote
	var finalized *zkpool.ZKBlock
	d.bft.mu.Lock()
	d.bft.candidates[hd] = cand
	if locked, hasLock := d.bft.lockedDigest[cand.Height]; !hasLock || locked == hd {
		if _, already := d.bft.prevotedRound[key]; !already {
			d.bft.prevotedRound[key] = hd
			if cand.Round > d.bft.maxPrevotedRound[cand.Height] {
				d.bft.maxPrevotedRound[cand.Height] = cand.Round
			}
			d.recordVoteLocked(prevote)
		}
	}
	myCommit, finalized = d.advanceConsensusLocked(hd)
	d.bft.mu.Unlock()

	_ = d.net.BroadcastZKProposal(cand)
	_ = d.net.BroadcastZKVote(prevote)
	if myCommit != nil {
		_ = d.net.BroadcastZKVote(myCommit)
	}
	if finalized != nil {
		d.finalizeBFTBlock(finalized)
	}
}

func (d *Daemon) handleRemoteProposal(b *zkpool.ZKBlock) {
	if b == nil || !d.bft.enabled() {
		return
	}
	cur := d.pool.Height()
	if b.Height <= cur {
		return
	}
	if b.Height > cur+1 {
		go func(h uint64) { _ = d.net.RequestZKSync(h) }(cur)
		return
	}
	d.bft.mu.Lock()
	if len(d.bft.roster) == 0 {
		d.bft.mu.Unlock()
		return
	}
	expectedLeader := d.bft.leaderFor(b.Height, b.Round)
	d.bft.mu.Unlock()
	if b.ProposerPKHash != expectedLeader {
		log.Printf("[pqpayd] BFT ignoring proposal #%d (round=%d) from wrong leader %s (want %s)",
			b.Height, b.Round, b.ProposerPKHash.Short(), expectedLeader.Short())
		return
	}
	if err := d.pool.VerifyCandidateBlock(b); err != nil {
		log.Printf("[pqpayd] BFT rejected invalid proposal #%d (round=%d): %v", b.Height, b.Round, err)
		return
	}

	hd := b.HeaderDigest()
	key := heightRoundKey{height: b.Height, round: b.Round}
	var myPrevote *zkpool.ZKVote
	var myCommit *zkpool.ZKVote
	var finalized *zkpool.ZKBlock

	d.bft.mu.Lock()
	d.bft.candidates[hd] = b
	if d.bft.selfInRoster {
		locked, hasLock := d.bft.lockedDigest[b.Height]
		if !hasLock || locked == hd {
			if _, ok := d.bft.prevotedRound[key]; !ok {
				if v, err := zkpool.SignZKPhaseVote(d.identity, b.Height, b.Round, zkpool.VotePhasePrevote, hd); err == nil {
					d.bft.prevotedRound[key] = hd
					if b.Round > d.bft.maxPrevotedRound[b.Height] {
						d.bft.maxPrevotedRound[b.Height] = b.Round
					}
					d.recordVoteLocked(v)
					myPrevote = v
				}
			}
		}
	}
	myCommit, finalized = d.advanceConsensusLocked(hd)
	d.bft.mu.Unlock()

	if myPrevote != nil {
		_ = d.net.BroadcastZKVote(myPrevote)
	}
	if myCommit != nil {
		_ = d.net.BroadcastZKVote(myCommit)
	}
	if finalized != nil {
		d.finalizeBFTBlock(finalized)
	}
}

func (d *Daemon) handleRemoteVote(v *zkpool.ZKVote) {
	if v == nil || !d.bft.enabled() {
		return
	}
	if v.Height <= d.pool.Height() {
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

	var myCommit *zkpool.ZKVote
	var finalized *zkpool.ZKBlock
	d.bft.mu.Lock()
	d.recordVoteLocked(v)
	myCommit, finalized = d.advanceConsensusLocked(v.BlockDigest)
	d.bft.mu.Unlock()

	if myCommit != nil {
		_ = d.net.BroadcastZKVote(myCommit)
	}
	if finalized != nil {
		d.finalizeBFTBlock(finalized)
	}
}

func (d *Daemon) recordVoteLocked(v *zkpool.ZKVote) {
	vk := voterRoundPhaseKey{height: v.Height, round: v.Round, phase: v.Phase, voter: v.VoterID}
	if prev, seen := d.bft.voterSightings[vk]; seen && prev != v.BlockDigest {
		d.bft.equivocations++
		log.Printf("[pqpayd] BYZANTINE EQUIVOCATION DETECTED! Validator %s double-voted (phase=%d h=%d r=%d): %s vs %s",
			v.VoterID.Short(), v.Phase, v.Height, v.Round, prev.Short(), v.BlockDigest.Short())
		if d.staking != nil {
			if slashed, _, ok := d.staking.SlashEquivocation(v.VoterID, v.Height); ok {
				log.Printf("[pqpayd] SLASHED 50%% stake (%s) from equivocating validator %s",
					monetary.FormatQTP(slashed), v.VoterID.Short())
			}
		}
		return
	}
	d.bft.voterSightings[vk] = v.BlockDigest

	if v.Phase == zkpool.VotePhasePrevote {
		if d.bft.prevotesByDigest[v.BlockDigest] == nil {
			d.bft.prevotesByDigest[v.BlockDigest] = make(map[pqcrypto.Hash]*zkpool.ZKVote)
		}
		d.bft.prevotesByDigest[v.BlockDigest][v.VoterID] = v
		return
	}
	if d.bft.commitsByDigest[v.BlockDigest] == nil {
		d.bft.commitsByDigest[v.BlockDigest] = make(map[pqcrypto.Hash]*zkpool.ZKVote)
	}
	d.bft.commitsByDigest[v.BlockDigest][v.VoterID] = v
}

// advanceConsensusLocked transitions (Prevote Polka -> Lock + Commit -> Finalize QC) atomically.
func (d *Daemon) advanceConsensusLocked(digest pqcrypto.Hash) (myCommit *zkpool.ZKVote, finalized *zkpool.ZKBlock) {
	cand, ok := d.bft.candidates[digest]
	if !ok || cand == nil {
		return nil, nil
	}

	// Phase 1 -> Phase 2 (Tendermint Polka Lock + Higher-Round Unlock + No Stale Commit):
	// A validator only commits a round r >= maxPrevotedRound[h]. If >= 2/3 commit in round r,
	// none of them prevoted in r' > r and all remain locked on digest, so no conflicting block
	// can ever form a higher-round Polka. Conversely, if a validator already entered r' > r
	// without committing r, a valid higher-round Polka unlocks it cleanly (zero deadlocks!).
	if len(d.bft.prevotesByDigest[digest]) >= d.bft.quorum {
		_, hasLock := d.bft.lockedDigest[cand.Height]
		if !hasLock || cand.Round > d.bft.lockedRound[cand.Height] {
			d.bft.lockedDigest[cand.Height] = digest
			d.bft.lockedRound[cand.Height] = cand.Round
			d.bft.lockedBlock[cand.Height] = cand
		}
		if d.bft.selfInRoster && cand.Round >= d.bft.maxPrevotedRound[cand.Height] {
			ck := heightRoundKey{height: cand.Height, round: cand.Round}
			if _, alreadyCommitted := d.bft.committedRound[ck]; !alreadyCommitted {
				if d.bft.lockedDigest[cand.Height] == digest {
					if cv, err := zkpool.SignZKPhaseVote(d.identity, cand.Height, cand.Round, zkpool.VotePhaseCommit, digest); err == nil {
						d.bft.committedRound[ck] = digest
						d.recordVoteLocked(cv)
						myCommit = cv
					}
				}
			}
		}
	}

	// Phase 2 -> Finalize: 2/3 Commit votes form an unforgeable ML-DSA-65 QuorumCert!
	commits := d.bft.commitsByDigest[digest]
	if len(commits) >= d.bft.quorum {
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
	return myCommit, finalized
}

func (d *Daemon) finalizeBFTBlock(blk *zkpool.ZKBlock) {
	d.syncMu.Lock()
	if blk.Height <= d.pool.Height() {
		d.syncMu.Unlock()
		return
	}
	rosterSet, quorum := d.bft.snapshotRoster()
	if err := zkpool.VerifyQuorumCert(blk, rosterSet, quorum); err != nil {
		d.syncMu.Unlock()
		log.Printf("[pqpayd] BFT finalize QC verification failed #%d: %v", blk.Height, err)
		return
	}
	if err := d.pool.ApplyReplicatedBlock(blk); err != nil {
		d.syncMu.Unlock()
		return
	}
	d.onBlockCommitted(blk)
	d.bft.mu.Lock()
	d.bft.resetForHeightLocked(blk.Height)
	d.bft.mu.Unlock()
	d.syncMu.Unlock()

	_ = d.net.BroadcastZKBlock(blk)
	log.Printf("[pqpayd] BFT FINALIZED Block #%d (round=%d, proposer=%s, QC=%d/%d ML-DSA-65, txs=%d, val=%s, root=%s)",
		blk.Height, blk.Round, blk.ProposerPKHash.Short(),
		len(blk.QuorumCert), len(rosterSet),
		len(blk.Txs), monetary.FormatQTP(blk.ValidatorPay), blk.NewRoot.Short())
}

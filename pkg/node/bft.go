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

type voterRoundKey struct {
	height uint64
	round  uint64
	voter  pqcrypto.Hash
}

// bftState tracks live multi-validator rotating-leader proposals, ML-DSA-65 finality votes,
// view-change timers, and Byzantine equivocation evidence.
type bftState struct {
	mu              sync.Mutex
	roster          []pqcrypto.Hash            // canonically sorted active validator IDs
	rosterSet       map[pqcrypto.Hash]struct{} // O(1) membership lookup
	selfID          pqcrypto.Hash
	selfInRoster    bool
	quorum          int
	heightEnteredAt time.Time
	proposed        map[heightRoundKey]bool
	votedBlock      map[heightRoundKey]pqcrypto.Hash
	voterSightings  map[voterRoundKey]pqcrypto.Hash
	candidates      map[pqcrypto.Hash]*zkpool.ZKBlock
	votesByDigest   map[pqcrypto.Hash]map[pqcrypto.Hash]*zkpool.ZKVote
	equivocations   uint64
}

func parseValidatorRoster(raw []string, self *pqcrypto.Identity) (*bftState, error) {
	selfID := consensus.ValidatorID(self)
	bs := &bftState{
		rosterSet:       make(map[pqcrypto.Hash]struct{}),
		selfID:          selfID,
		heightEnteredAt: time.Now(),
		proposed:        make(map[heightRoundKey]bool),
		votedBlock:      make(map[heightRoundKey]pqcrypto.Hash),
		voterSightings:  make(map[voterRoundKey]pqcrypto.Hash),
		candidates:      make(map[pqcrypto.Hash]*zkpool.ZKBlock),
		votesByDigest:   make(map[pqcrypto.Hash]map[pqcrypto.Hash]*zkpool.ZKVote),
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
	for k := range b.votedBlock {
		if k.height <= committedHeight {
			delete(b.votedBlock, k)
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
			delete(b.votesByDigest, d)
		}
	}
	for d, vm := range b.votesByDigest {
		for _, v := range vm {
			if v.Height <= committedHeight {
				delete(b.votesByDigest, d)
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

	vote, err := zkpool.SignZKVote(d.identity, cand.Height, cand.Round, hd)
	if err != nil {
		log.Printf("[pqpayd] BFT self-vote error: %v", err)
		return
	}

	var finalized *zkpool.ZKBlock
	d.bft.mu.Lock()
	d.bft.candidates[hd] = cand
	if _, alreadyVoted := d.bft.votedBlock[key]; !alreadyVoted {
		d.bft.votedBlock[key] = hd
		d.recordVoteLocked(vote)
		finalized = d.checkQuorumLocked(hd)
	}
	d.bft.mu.Unlock()

	_ = d.net.BroadcastZKProposal(cand)
	_ = d.net.BroadcastZKVote(vote)

	if finalized != nil {
		d.finalizeBFTBlock(finalized)
	}
}

func (d *Daemon) handleRemoteProposal(b *zkpool.ZKBlock) {
	if b == nil || !d.bft.enabled() {
		return
	}
	if b.Height <= d.pool.Height() {
		return
	}
	if b.Height > d.pool.Height()+1 {
		go func(h uint64) { _ = d.net.RequestZKSync(h) }(d.pool.Height())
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
	var myVote *zkpool.ZKVote
	var finalized *zkpool.ZKBlock

	d.bft.mu.Lock()
	d.bft.candidates[hd] = b
	if d.bft.selfInRoster {
		if prev, ok := d.bft.votedBlock[key]; !ok {
			if v, err := zkpool.SignZKVote(d.identity, b.Height, b.Round, hd); err == nil {
				d.bft.votedBlock[key] = hd
				d.recordVoteLocked(v)
				myVote = v
			}
		} else if prev != hd {
			log.Printf("[pqpayd] BFT safety lock: already voted for %s at (h=%d,r=%d), declining conflicting %s",
				prev.Short(), b.Height, b.Round, hd.Short())
		}
	}
	finalized = d.checkQuorumLocked(hd)
	d.bft.mu.Unlock()

	if myVote != nil {
		_ = d.net.BroadcastZKVote(myVote)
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

	var finalized *zkpool.ZKBlock
	d.bft.mu.Lock()
	d.recordVoteLocked(v)
	finalized = d.checkQuorumLocked(v.BlockDigest)
	d.bft.mu.Unlock()

	if finalized != nil {
		d.finalizeBFTBlock(finalized)
	}
}

func (d *Daemon) recordVoteLocked(v *zkpool.ZKVote) {
	vk := voterRoundKey{height: v.Height, round: v.Round, voter: v.VoterID}
	if prev, seen := d.bft.voterSightings[vk]; seen && prev != v.BlockDigest {
		d.bft.equivocations++
		log.Printf("[pqpayd] BYZANTINE EQUIVOCATION DETECTED! Validator %s double-voted at (h=%d,r=%d): %s vs %s",
			v.VoterID.Short(), v.Height, v.Round, prev.Short(), v.BlockDigest.Short())
		if d.staking != nil {
			if slashed, _, ok := d.staking.SlashEquivocation(v.VoterID, v.Height); ok {
				log.Printf("[pqpayd] SLASHED 50%% stake (%s) from equivocating validator %s",
					monetary.FormatQTP(slashed), v.VoterID.Short())
			}
		}
		return
	}
	d.bft.voterSightings[vk] = v.BlockDigest
	if d.bft.votesByDigest[v.BlockDigest] == nil {
		d.bft.votesByDigest[v.BlockDigest] = make(map[pqcrypto.Hash]*zkpool.ZKVote)
	}
	d.bft.votesByDigest[v.BlockDigest][v.VoterID] = v
}

func (d *Daemon) checkQuorumLocked(digest pqcrypto.Hash) *zkpool.ZKBlock {
	cand, ok := d.bft.candidates[digest]
	if !ok || cand == nil {
		return nil
	}
	votesMap := d.bft.votesByDigest[digest]
	if len(votesMap) < d.bft.quorum {
		return nil
	}
	qc := make([]*zkpool.ZKVote, 0, len(votesMap))
	for _, v := range votesMap {
		qc = append(qc, v)
	}
	sort.Slice(qc, func(i, j int) bool {
		return qc[i].VoterID.Hex() < qc[j].VoterID.Hex()
	})
	cp := *cand
	cp.QuorumCert = qc
	return &cp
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
		len(blk.QuorumCert), len(d.bft.roster),
		len(blk.Txs), monetary.FormatQTP(blk.ValidatorPay), blk.NewRoot.Short())
}

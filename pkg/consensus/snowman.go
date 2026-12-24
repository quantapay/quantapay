// Package consensus implements an Avalanche Snowman-inspired metastable PoS
// consensus engine using NIST ML-DSA-65 validator votes, stake-weighted peer
// sub-sampling, sub-second finality, and cryptographic equivocation slashing.
package consensus

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"sync"

	"pqpay/pkg/ledger"
	"pqpay/pkg/pqcrypto"
)

// SnowmanParams configures metastable sub-sampling finality.
type SnowmanParams struct {
	SampleSizeK  int // Number of peers queried per poll round (k)
	QuorumAlpha  int // Minimum agreeing peers out of k for a successful poll (alpha)
	DecisionBeta int // Consecutive successful polls required for irreversible finality (beta)
}

// DefaultDevnetParams provides fast sub-second finality for 4-10 node devnets.
func DefaultDevnetParams(numValidators int) SnowmanParams {
	k := numValidators
	if k > 5 {
		k = 5
	}
	if k < 1 {
		k = 1
	}
	alpha := (k*3 + 3) / 4 // >= 75% of sampled peers
	if alpha < 1 {
		alpha = 1
	}
	return SnowmanParams{
		SampleSizeK:  k,
		QuorumAlpha:  alpha,
		DecisionBeta: 3,
	}
}

// Validator represents a bonded PoS validator with an ML-DSA-65 consensus identity.
type Validator struct {
	ID          pqcrypto.Hash `json:"id"`
	ConsensusPK []byte        `json:"consensus_pk"`
	Stake       uint64        `json:"stake"`
	Slashed     bool          `json:"slashed"`
}

// ValidatorID computes the canonical validator ID from an ML-DSA-65 public key.
func ValidatorID(id *pqcrypto.Identity) pqcrypto.Hash {
	return pqcrypto.HashDomain("pqpay.pkhash.v1", []byte{byte(pqcrypto.SigAlgMLDSA65)}, id.ConsensusKey.PublicKey().Bytes())
}

// ValidatorSet manages active stake-weighted validators and slashing state.
type ValidatorSet struct {
	mu         sync.RWMutex
	validators map[pqcrypto.Hash]*Validator
	orderedIDs []pqcrypto.Hash
}

// NewValidatorSet creates a validator set sorted canonically by Validator ID.
func NewValidatorSet(vals []*Validator) *ValidatorSet {
	vs := &ValidatorSet{
		validators: make(map[pqcrypto.Hash]*Validator, len(vals)),
		orderedIDs: make([]pqcrypto.Hash, 0, len(vals)),
	}
	for _, v := range vals {
		cp := *v
		cp.ConsensusPK = append([]byte(nil), v.ConsensusPK...)
		vs.validators[cp.ID] = &cp
		vs.orderedIDs = append(vs.orderedIDs, cp.ID)
	}
	sort.Slice(vs.orderedIDs, func(i, j int) bool {
		return vs.orderedIDs[i].Hex() < vs.orderedIDs[j].Hex()
	})
	return vs
}

// Get returns a copy of a validator by ID.
func (vs *ValidatorSet) Get(id pqcrypto.Hash) (*Validator, bool) {
	vs.mu.RLock()
	defer vs.mu.RUnlock()
	v, ok := vs.validators[id]
	if !ok {
		return nil, false
	}
	cp := *v
	return &cp, true
}

// ActiveCount returns the number of non-slashed validators with stake > 0.
func (vs *ValidatorSet) ActiveCount() int {
	vs.mu.RLock()
	defer vs.mu.RUnlock()
	n := 0
	for _, id := range vs.orderedIDs {
		v := vs.validators[id]
		if !v.Slashed && v.Stake > 0 {
			n++
		}
	}
	return n
}

// LeaderFor deterministically elects a stake-weighted block proposer for (height, round).
func (vs *ValidatorSet) LeaderFor(height, round uint64) (pqcrypto.Hash, error) {
	vs.mu.RLock()
	defer vs.mu.RUnlock()

	var totalStake uint64
	active := make([]*Validator, 0, len(vs.orderedIDs))
	for _, id := range vs.orderedIDs {
		v := vs.validators[id]
		if !v.Slashed && v.Stake > 0 {
			active = append(active, v)
			totalStake += v.Stake
		}
	}
	if len(active) == 0 || totalStake == 0 {
		return pqcrypto.Hash{}, errors.New("no active validators with stake")
	}

	var buf [16]byte
	binary.LittleEndian.PutUint64(buf[0:8], height)
	binary.LittleEndian.PutUint64(buf[8:16], round)
	seed := pqcrypto.HashDomain("pqpay.leader.v1", buf[:])
	pick := binary.LittleEndian.Uint64(seed[:8]) % totalStake

	var acc uint64
	for _, v := range active {
		acc += v.Stake
		if pick < acc {
			return v.ID, nil
		}
	}
	return active[len(active)-1].ID, nil
}

// SampleK randomly selects up to k distinct active validators weighted by stake
// using cryptographically secure randomness.
func (vs *ValidatorSet) SampleK(k int) []pqcrypto.Hash {
	vs.mu.RLock()
	defer vs.mu.RUnlock()

	pool := make([]*Validator, 0, len(vs.orderedIDs))
	var total uint64
	for _, id := range vs.orderedIDs {
		v := vs.validators[id]
		if !v.Slashed && v.Stake > 0 {
			pool = append(pool, v)
			total += v.Stake
		}
	}
	if k > len(pool) {
		k = len(pool)
	}
	selected := make([]pqcrypto.Hash, 0, k)
	for len(selected) < k && len(pool) > 0 && total > 0 {
		nBig, err := rand.Int(rand.Reader, new(big.Int).SetUint64(total))
		if err != nil {
			break
		}
		target := nBig.Uint64()
		var acc uint64
		chosenIdx := len(pool) - 1
		for i, v := range pool {
			acc += v.Stake
			if target < acc {
				chosenIdx = i
				break
			}
		}
		chosen := pool[chosenIdx]
		selected = append(selected, chosen.ID)
		total -= chosen.Stake
		pool = append(pool[:chosenIdx], pool[chosenIdx+1:]...)
	}
	return selected
}

// Slash removes penaltyBps (out of 10,000) of the validator's stake and marks them slashed.
func (vs *ValidatorSet) Slash(id pqcrypto.Hash, penaltyBps uint64) (slashedAmount uint64, ok bool) {
	vs.mu.Lock()
	defer vs.mu.Unlock()
	v, exists := vs.validators[id]
	if !exists || v.Slashed {
		return 0, false
	}
	if penaltyBps > 10_000 {
		penaltyBps = 10_000
	}
	slashedAmount = (v.Stake * penaltyBps) / 10_000
	v.Stake -= slashedAmount
	v.Slashed = true
	return slashedAmount, true
}

// Vote is an ML-DSA-65 signed preference statement for a candidate block at (Height, Round).
type Vote struct {
	Height    uint64                      `json:"height"`
	Round     uint64                      `json:"round"`
	BlockHash pqcrypto.Hash               `json:"block_hash"`
	VoterID   pqcrypto.Hash               `json:"voter_id"`
	Sig       *pqcrypto.SignatureEnvelope `json:"sig"`
}

// Digest computes the canonical message signed by Vote.Sig.
func (v *Vote) Digest() pqcrypto.Hash {
	var buf [16]byte
	binary.LittleEndian.PutUint64(buf[0:8], v.Height)
	binary.LittleEndian.PutUint64(buf[8:16], v.Round)
	return pqcrypto.HashDomain("pqpay.vote.digest.v1", buf[:], v.BlockHash[:], v.VoterID[:])
}

// Verify checks ML-DSA-65 signature validity and active validator membership.
func (v *Vote) Verify(vs *ValidatorSet) error {
	if v == nil || v.Sig == nil {
		return errors.New("nil vote or signature")
	}
	val, ok := vs.Get(v.VoterID)
	if !ok {
		return fmt.Errorf("unknown validator %s", v.VoterID.Short())
	}
	if val.Slashed {
		return fmt.Errorf("validator %s is slashed", v.VoterID.Short())
	}
	if pqcrypto.PubKeyHash(v.Sig) != v.VoterID {
		return errors.New("vote public key does not match voter ID")
	}
	d := v.Digest()
	return pqcrypto.VerifyMessage(v.Sig, pqcrypto.CtxBlockVote, d[:])
}

// EquivocationProof proves a Byzantine validator signed two conflicting blocks at the same (Height, Round).
type EquivocationProof struct {
	VoterID pqcrypto.Hash `json:"voter_id"`
	VoteA   *Vote         `json:"vote_a"`
	VoteB   *Vote         `json:"vote_b"`
}

// VerifyEquivocation cryptographically verifies double-signing evidence.
func VerifyEquivocation(vs *ValidatorSet, proof *EquivocationProof) error {
	if proof == nil || proof.VoteA == nil || proof.VoteB == nil {
		return errors.New("incomplete equivocation proof")
	}
	a, b := proof.VoteA, proof.VoteB
	if a.VoterID != b.VoterID || a.VoterID != proof.VoterID {
		return errors.New("voter ID mismatch in equivocation proof")
	}
	if a.Height != b.Height || a.Round != b.Round {
		return errors.New("votes are not for the same (height, round)")
	}
	if a.BlockHash == b.BlockHash {
		return errors.New("votes are identical, not an equivocation")
	}
	val, ok := vs.Get(proof.VoterID)
	if !ok {
		return errors.New("unknown validator")
	}
	for _, vt := range []*Vote{a, b} {
		if vt.Sig == nil || pqcrypto.PubKeyHash(vt.Sig) != val.ID {
			return errors.New("invalid voter signature key in equivocation proof")
		}
		d := vt.Digest()
		if err := pqcrypto.VerifyMessage(vt.Sig, pqcrypto.CtxBlockVote, d[:]); err != nil {
			return fmt.Errorf("invalid signature in equivocation proof: %w", err)
		}
	}
	return nil
}

type voteKey struct {
	height uint64
	round  uint64
	voter  pqcrypto.Hash
}

// Engine runs the Snowman metastable state machine for a single validator node.
type Engine struct {
	mu           sync.Mutex
	self         *pqcrypto.Identity
	selfID       pqcrypto.Hash
	ledger       *ledger.Ledger
	validators   *ValidatorSet
	params       SnowmanParams
	candidates   map[pqcrypto.Hash]*ledger.Block
	preference   pqcrypto.Hash
	lastMajority pqcrypto.Hash
	confidence   int
	seenVotes    map[voteKey]*Vote
}

// NewEngine constructs a Snowman consensus engine bound to a Ledger and ValidatorSet.
func NewEngine(self *pqcrypto.Identity, l *ledger.Ledger, vs *ValidatorSet, params SnowmanParams) *Engine {
	return &Engine{
		self:       self,
		selfID:     ValidatorID(self),
		ledger:     l,
		validators: vs,
		params:     params,
		candidates: make(map[pqcrypto.Hash]*ledger.Block),
		seenVotes:  make(map[voteKey]*Vote),
	}
}

// SelfID returns this validator's consensus ID.
func (e *Engine) SelfID() pqcrypto.Hash {
	return e.selfID
}

// Params returns the active Snowman k/alpha/beta settings.
func (e *Engine) Params() SnowmanParams {
	return e.params
}

// OnProposal validates a candidate block and registers it for Snowman voting.
func (e *Engine) OnProposal(b *ledger.Block) error {
	if _, _, err := e.ledger.ValidateBlock(b); err != nil {
		return fmt.Errorf("reject invalid candidate block: %w", err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	expectedHeight := e.ledger.Height() + 1
	if b.Header.Height != expectedHeight {
		return fmt.Errorf("candidate height %d != expected %d", b.Header.Height, expectedHeight)
	}
	h := b.Hash()
	e.candidates[h] = b
	if e.preference.IsZero() {
		e.preference = h
	}
	return nil
}

// Preference returns this validator's currently preferred candidate hash.
func (e *Engine) Preference() pqcrypto.Hash {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.preference
}

// CastVote signs an ML-DSA-65 vote for the validator's current preferred candidate.
func (e *Engine) CastVote(height, round uint64) (*Vote, error) {
	e.mu.Lock()
	pref := e.preference
	e.mu.Unlock()

	if pref.IsZero() {
		return nil, fmt.Errorf("no candidate preference at height %d", height)
	}
	if height != e.ledger.Height()+1 {
		return nil, fmt.Errorf("vote height %d != next height %d", height, e.ledger.Height()+1)
	}
	v := &Vote{
		Height:    height,
		Round:     round,
		BlockHash: pref,
		VoterID:   e.selfID,
	}
	d := v.Digest()
	sig, err := pqcrypto.SignMessage(e.self.ConsensusKey, pqcrypto.CtxBlockVote, d[:])
	if err != nil {
		return nil, fmt.Errorf("sign ML-DSA-65 vote: %w", err)
	}
	v.Sig = sig
	return v, nil
}

// TallyPoll processes a k-sample poll round, detects & slashes equivocators, updates
// metastable preference/confidence, and finalizes the block once confidence reaches beta.
func (e *Engine) TallyPoll(height, round uint64, votes []*Vote) (finalized *ledger.Block, equivocations []*EquivocationProof, err error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if height != e.ledger.Height()+1 {
		return nil, nil, fmt.Errorf("poll height %d != expected %d", height, e.ledger.Height()+1)
	}

	counts := make(map[pqcrypto.Hash]int)
	voterChoice := make(map[pqcrypto.Hash]pqcrypto.Hash, len(votes))
	equivocators := make(map[pqcrypto.Hash]struct{})

	for _, vt := range votes {
		if vt == nil || vt.Height != height || vt.Round != round {
			continue
		}
		if err := vt.Verify(e.validators); err != nil {
			continue
		}

		// Equivocation detection across any seen vote at (height, round, voter).
		vk := voteKey{height: vt.Height, round: vt.Round, voter: vt.VoterID}
		if prev, exists := e.seenVotes[vk]; exists {
			if prev.BlockHash != vt.BlockHash {
				proof := &EquivocationProof{
					VoterID: vt.VoterID,
					VoteA:   prev,
					VoteB:   vt,
				}
				if VerifyEquivocation(e.validators, proof) == nil {
					e.validators.Slash(vt.VoterID, 5_000) // 50% stake slash + jail
					equivocations = append(equivocations, proof)
				}
				// Exclude equivocator's earlier vote in this same poll from counts (R8-P1-5).
				if firstHash, had := voterChoice[vt.VoterID]; had {
					if counts[firstHash] > 0 {
						counts[firstHash]--
					}
					delete(voterChoice, vt.VoterID)
				}
				equivocators[vt.VoterID] = struct{}{}
				continue
			}
		} else {
			e.seenVotes[vk] = vt
		}

		if _, eq := equivocators[vt.VoterID]; eq {
			continue
		}
		if _, dup := voterChoice[vt.VoterID]; dup {
			continue
		}
		voterChoice[vt.VoterID] = vt.BlockHash
		counts[vt.BlockHash]++
	}

	var winner pqcrypto.Hash
	var winnerVotes int
	for h, c := range counts {
		if c >= e.params.QuorumAlpha && c > winnerVotes {
			winner = h
			winnerVotes = c
		}
	}

	if winner.IsZero() {
		e.confidence = 0
		return nil, equivocations, nil
	}

	// Only switch preference / count confidence for validated candidate blocks.
	cand, known := e.candidates[winner]
	if !known {
		e.confidence = 0
		return nil, equivocations, nil
	}

	e.preference = winner
	if winner == e.lastMajority {
		e.confidence++
	} else {
		e.lastMajority = winner
		e.confidence = 1
	}

	if e.confidence >= e.params.DecisionBeta {
		if _, err := e.ledger.ApplyBlock(cand); err != nil {
			return nil, equivocations, fmt.Errorf("finalize block: %w", err)
		}
		// Reset per-height consensus state cleanly and prune historical seenVotes (R8-P1-4).
		finalHeight := e.ledger.Height()
		for k := range e.seenVotes {
			if k.height <= finalHeight {
				delete(e.seenVotes, k)
			}
		}
		e.candidates = make(map[pqcrypto.Hash]*ledger.Block)
		e.preference = pqcrypto.Hash{}
		e.lastMajority = pqcrypto.Hash{}
		e.confidence = 0
		return cand, equivocations, nil
	}
	return nil, equivocations, nil
}

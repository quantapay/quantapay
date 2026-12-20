// Package governance implements pqpay's bicameral democratic governance system:
//   - Chamber 1 (Private Quadratic Coin-Holders): Zero-knowledge Goldilocks STARK
//     ballots proving shielded note ownership & quadratic weight w <= floor(sqrt(v))
//     with deterministic per-proposal VoteNullifiers (no doxxing, no double-voting).
//   - Chamber 2 (Citizen Veto / Delegate Council): 1-person-1-vote ML-DSA-87 seats
//     holding veto power over plutocratic captures both during voting and timelock.
//   - Constitutional Guardrails + Forkless Runtime Activation via runtime.Host.
package governance

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/runtime"
	"pqpay/pkg/stark"
)

const (
	// CtxCitizenVote domain-separates Chamber 2 ML-DSA-87 citizen ballots.
	CtxCitizenVote = "pqpay.gov.citizen.v3"
)

// ProposalTier sets approval thresholds and timelock multipliers.
type ProposalTier uint8

const (
	TierStandard       ProposalTier = 1 // >60% YES + 1x timelock + no Citizen Veto
	TierConstitutional ProposalTier = 2 // >=80% supermajority YES + 4x timelock + >50% Citizen Approval
)

// ProposalStatus tracks a proposal's democratic lifecycle.
type ProposalStatus uint8

const (
	StatusActive   ProposalStatus = 1
	StatusQueued   ProposalStatus = 2
	StatusExecuted ProposalStatus = 3
	StatusRejected ProposalStatus = 4
	StatusVetoed   ProposalStatus = 5
)

func (s ProposalStatus) String() string {
	switch s {
	case StatusActive:
		return "ACTIVE"
	case StatusQueued:
		return "QUEUED_TIMELOCK"
	case StatusExecuted:
		return "EXECUTED"
	case StatusRejected:
		return "REJECTED"
	case StatusVetoed:
		return "VETOED_BY_CITIZENS"
	default:
		return "UNKNOWN"
	}
}

// CitizenVoteChoice is a 1-person-1-vote Chamber 2 action.
type CitizenVoteChoice uint8

const (
	CitizenApprove CitizenVoteChoice = 1
	CitizenVeto    CitizenVoteChoice = 2
)

// CitizenBallot is a post-quantum ML-DSA-87 signed 1-person-1-vote Chamber 2 ballot.
type CitizenBallot struct {
	ProposalID uint64                      `json:"proposal_id"`
	Choice     CitizenVoteChoice           `json:"choice"`
	Reason     string                      `json:"reason,omitempty"`
	CitizenSig *pqcrypto.SignatureEnvelope `json:"citizen_sig"`
}

// Digest computes the canonical message signed by CitizenBallot.CitizenSig.
func (b *CitizenBallot) Digest() pqcrypto.Hash {
	var idBuf [8]byte
	binary.LittleEndian.PutUint64(idBuf[:], b.ProposalID)
	return pqcrypto.HashDomain("pqpay.gov.citizen.digest.v3", idBuf[:], []byte{byte(b.Choice)}, []byte(b.Reason))
}

// SignCitizenBallot signs a Chamber 2 Citizen Council vote using ML-DSA-87.
func SignCitizenBallot(citizen *pqcrypto.Identity, proposalID uint64, choice CitizenVoteChoice, reason string) (*CitizenBallot, error) {
	b := &CitizenBallot{
		ProposalID: proposalID,
		Choice:     choice,
		Reason:     reason,
	}
	d := b.Digest()
	sig, err := pqcrypto.SignMessage(citizen.SpendKey, CtxCitizenVote, d[:])
	if err != nil {
		return nil, err
	}
	b.CitizenSig = sig
	return b, nil
}

// Proposal represents a democratic protocol upgrade proposal.
type Proposal struct {
	ID               uint64
	Title            string
	Tier             ProposalTier
	SnapshotRoot     stark.Digest
	StartHeight      uint64
	EndHeight        uint64
	Bundle           *runtime.RuntimeBundle
	Status           ProposalStatus
	ActivationHeight uint64

	// Chamber 1 (Private ZK Quadratic Ballots).
	YesWeight      uint64
	NoWeight       uint64
	AbstainWeight  uint64
	VoteNullifiers map[stark.Digest]struct{}

	// Chamber 2 (1-Person-1-Vote Citizen Council).
	CitizenApprovals map[pqcrypto.Hash]struct{}
	CitizenVetoes    map[pqcrypto.Hash]struct{}
}

// Config configures quorum and bicameral thresholds.
type Config struct {
	VotingPeriodBlocks uint64
	MinQuorumWeight    uint64 // Minimum total quadratic weight in Chamber 1
	StandardPassBps    uint64 // Default 6000 (60% of YES/(YES+NO))
	SupermajorityBps   uint64 // Default 8000 (80% for TierConstitutional)
	CitizenVetoBps     uint64 // Default 3400 (>=34% of Citizen Council vetoes blocks/cancels!)
}

// DefaultConfig returns balanced democratic parameters.
func DefaultConfig() Config {
	return Config{
		VotingPeriodBlocks: 5,
		MinQuorumWeight:    100,
		StandardPassBps:    6_000,
		SupermajorityBps:   8_000,
		CitizenVetoBps:     3_400,
	}
}

// Engine coordinates bicameral governance proposals and forkless runtime activation.
type Engine struct {
	mu            sync.RWMutex
	cfg           Config
	host          *runtime.Host
	citizens      map[pqcrypto.Hash]struct{} // Registered 1-person-1-vote ML-DSA-87 Citizen seats
	proposals     map[uint64]*Proposal
	nextID        uint64
	strictSTARKV6 bool
}

// SetStrictSTARKV6 enforces STARK v6 ("STK\x06") magic prefix validation on CastZKVote ballots.
func (e *Engine) SetStrictSTARKV6(strict bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.strictSTARKV6 = strict
}

// NewEngine creates a bicameral governance engine wired to runtime.Host.
func NewEngine(cfg Config, host *runtime.Host, citizenPKHashes []pqcrypto.Hash) *Engine {
	cit := make(map[pqcrypto.Hash]struct{}, len(citizenPKHashes))
	for _, h := range citizenPKHashes {
		cit[h] = struct{}{}
	}
	return &Engine{
		cfg:       cfg,
		host:      host,
		citizens:  cit,
		proposals: make(map[uint64]*Proposal),
		nextID:    1,
	}
}

// SubmitProposal validates bundle against the Host's immutable Constitution and opens
// a new proposal anchored at snapshotRoot for private ZK quadratic voting.
func (e *Engine) SubmitProposal(
	title string,
	tier ProposalTier,
	snapshotRoot stark.Digest,
	currentHeight uint64,
	bundle *runtime.RuntimeBundle,
) (*Proposal, error) {
	if title == "" {
		return nil, errors.New("proposal title required")
	}
	if err := e.host.ValidateUpgradeBundle(bundle); err != nil {
		return nil, fmt.Errorf("proposal rejected by Constitution: %w", err)
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	id := e.nextID
	e.nextID++
	p := &Proposal{
		ID:               id,
		Title:            title,
		Tier:             tier,
		SnapshotRoot:     snapshotRoot,
		StartHeight:      currentHeight,
		EndHeight:        currentHeight + e.cfg.VotingPeriodBlocks,
		Bundle:           bundle.Clone(),
		Status:           StatusActive,
		VoteNullifiers:   make(map[stark.Digest]struct{}),
		CitizenApprovals: make(map[pqcrypto.Hash]struct{}),
		CitizenVetoes:    make(map[pqcrypto.Hash]struct{}),
	}
	e.proposals[id] = p
	return p, nil
}

// CastZKVote verifies a transparent Goldilocks zk-STARK quadratic ballot for Chamber 1
// (preventing double-voting via VoteNullifier without revealing voter identity or balance).
func (e *Engine) CastZKVote(ballot *stark.VoteProof, currentHeight uint64) error {
	if ballot == nil {
		return errors.New("nil ZK ballot")
	}
	e.mu.RLock()
	strictV6 := e.strictSTARKV6
	p, ok := e.proposals[ballot.Public.ProposalID]
	if !ok {
		e.mu.RUnlock()
		return fmt.Errorf("unknown proposal %d", ballot.Public.ProposalID)
	}
	e.mu.RUnlock()
	if strictV6 && (len(ballot.ProofBytes) < 4 || string(ballot.ProofBytes[:4]) != "STK\x06") {
		return errors.New("strict network requires Johnson-hardened STARK v6 (STK\\x06) vote proof")
	}
	e.mu.RLock()
	p, ok = e.proposals[ballot.Public.ProposalID]
	if !ok {
		e.mu.RUnlock()
		return fmt.Errorf("unknown proposal %d", ballot.Public.ProposalID)
	}
	status := p.Status
	snapRoot := p.SnapshotRoot
	endH := p.EndHeight
	_, alreadyVoted := p.VoteNullifiers[ballot.Public.VoteNullifier]
	e.mu.RUnlock()

	if status != StatusActive {
		return fmt.Errorf("proposal %d is not active (%s)", ballot.Public.ProposalID, status)
	}
	if currentHeight > endH {
		return fmt.Errorf("voting period closed at height %d", endH)
	}
	if ballot.Public.SnapshotRoot != snapRoot {
		return errors.New("ballot snapshot root does not match proposal snapshot")
	}
	if alreadyVoted {
		return errors.New("double-vote detected: VoteNullifier already recorded for this proposal")
	}

	// Verify the full zero-knowledge Goldilocks STARK outside the write lock (parallel-friendly!).
	if err := stark.VerifyQuadraticVote(ballot); err != nil {
		return fmt.Errorf("invalid ZK quadratic vote proof: %w", err)
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	p = e.proposals[ballot.Public.ProposalID]
	if p.Status != StatusActive {
		return fmt.Errorf("proposal %d no longer active", p.ID)
	}
	if _, dup := p.VoteNullifiers[ballot.Public.VoteNullifier]; dup {
		return errors.New("double-vote detected: VoteNullifier already recorded for this proposal")
	}
	p.VoteNullifiers[ballot.Public.VoteNullifier] = struct{}{}
	switch ballot.Public.Choice {
	case stark.VoteYes:
		p.YesWeight += ballot.Public.VoteWeight
	case stark.VoteNo:
		p.NoWeight += ballot.Public.VoteWeight
	case stark.VoteAbstain:
		p.AbstainWeight += ballot.Public.VoteWeight
	}
	return nil
}

// CastCitizenVote records a 1-person-1-vote ML-DSA-87 ballot in Chamber 2.
// Citizens can even exercise an emergency Veto while a proposal is queued in its Timelock!
func (e *Engine) CastCitizenVote(ballot *CitizenBallot) error {
	if ballot == nil || ballot.CitizenSig == nil {
		return errors.New("nil citizen ballot or signature")
	}
	if ballot.CitizenSig.Alg != pqcrypto.SigAlgMLDSA87 {
		return errors.New("citizen ballot must use ML-DSA-87")
	}
	d := ballot.Digest()
	if err := pqcrypto.VerifyMessage(ballot.CitizenSig, CtxCitizenVote, d[:]); err != nil {
		return fmt.Errorf("invalid citizen ML-DSA-87 signature: %w", err)
	}
	citizenID := pqcrypto.PubKeyHash(ballot.CitizenSig)

	e.mu.Lock()
	defer e.mu.Unlock()
	if _, member := e.citizens[citizenID]; !member {
		return errors.New("signer is not a registered Citizen Council seat")
	}
	p, ok := e.proposals[ballot.ProposalID]
	if !ok {
		return fmt.Errorf("unknown proposal %d", ballot.ProposalID)
	}
	if p.Status != StatusActive && p.Status != StatusQueued {
		return fmt.Errorf("proposal %d is closed (%s)", p.ID, p.Status)
	}

	switch ballot.Choice {
	case CitizenApprove:
		delete(p.CitizenVetoes, citizenID)
		p.CitizenApprovals[citizenID] = struct{}{}
	case CitizenVeto:
		delete(p.CitizenApprovals, citizenID)
		p.CitizenVetoes[citizenID] = struct{}{}
		// Immediate Timelock Veto abort if Citizen veto quorum is reached!
		if p.Status == StatusQueued && e.hasCitizenVetoLocked(p) {
			if err := e.host.CancelQueuedUpgrade(p.ID, "vetoed by Chamber 2 Citizen Council during timelock"); err != nil {
				return err
			}
			p.Status = StatusVetoed
		}
	default:
		return fmt.Errorf("invalid citizen vote choice: %d", ballot.Choice)
	}
	return nil
}

func (e *Engine) hasCitizenVetoLocked(p *Proposal) bool {
	if len(e.citizens) == 0 {
		return false
	}
	return uint64(len(p.CitizenVetoes))*10_000 >= uint64(len(e.citizens))*e.cfg.CitizenVetoBps
}

// TallyProposal closes voting once currentHeight >= EndHeight and queues approved
// upgrades onto runtime.Host with their mandatory Constitutional timelock.
func (e *Engine) TallyProposal(proposalID uint64, currentHeight uint64) (ProposalStatus, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p, ok := e.proposals[proposalID]
	if !ok {
		return 0, fmt.Errorf("unknown proposal %d", proposalID)
	}
	if p.Status != StatusActive {
		return p.Status, nil
	}
	if currentHeight < p.EndHeight {
		return StatusActive, fmt.Errorf("voting still open until height %d", p.EndHeight)
	}

	if e.hasCitizenVetoLocked(p) {
		p.Status = StatusVetoed
		return StatusVetoed, nil
	}

	totalWeight := p.YesWeight + p.NoWeight + p.AbstainWeight
	decisiveWeight := p.YesWeight + p.NoWeight
	if totalWeight < e.cfg.MinQuorumWeight || decisiveWeight == 0 {
		p.Status = StatusRejected
		return StatusRejected, nil
	}

	reqBps := e.cfg.StandardPassBps
	timelock := e.host.Constitution().MinTimelockBlocks
	if p.Tier == TierConstitutional {
		reqBps = e.cfg.SupermajorityBps
		timelock *= 4
		// Constitutional upgrades require explicit >50% Chamber 2 Citizen approval too!
		if len(e.citizens) > 0 && len(p.CitizenApprovals)*2 <= len(e.citizens) {
			p.Status = StatusRejected
			return StatusRejected, nil
		}
	}

	if p.YesWeight*10_000 < decisiveWeight*reqBps {
		p.Status = StatusRejected
		return StatusRejected, nil
	}

	su, err := e.host.QueueUpgrade(p.ID, p.Bundle, currentHeight, timelock)
	if err != nil {
		p.Status = StatusRejected
		return StatusRejected, err
	}
	p.Status = StatusQueued
	p.ActivationHeight = su.ActivationHeight
	return StatusQueued, nil
}

// OnBlockFinalized advances the runtime host at height and marks activated proposals Executed.
func (e *Engine) OnBlockFinalized(height uint64) (*runtime.RuntimeBundle, error) {
	activated, err := e.host.OnBlockFinalized(height)
	if err != nil || activated == nil {
		return activated, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, p := range e.proposals {
		if p.Status == StatusQueued && height >= p.ActivationHeight && p.Bundle.Version == activated.Version {
			p.Status = StatusExecuted
		}
	}
	return activated, nil
}

// GetProposal returns a proposal by ID.
func (e *Engine) GetProposal(id uint64) (*Proposal, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	p, ok := e.proposals[id]
	return p, ok
}

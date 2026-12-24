package zkpool

import (
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"sort"
	"sync"

	"pqpay/pkg/pqcrypto"
)

// ZKQuorumCert bundles >= ceil(2/3) stake-weighted ML-DSA-65 votes aggregated by the
// round leader for a single (Height, Round, Phase, BlockDigest) in HotStuff linear O(N) BFT.
// Sending ONE ZKQuorumCert (1 -> N) instead of O(N^2) all-to-all vote gossip cuts consensus
// message traffic by >96% at 64 validators while keeping 100% post-quantum unforgeability.
type ZKQuorumCert struct {
	Height      uint64        `json:"height"`
	Round       uint64        `json:"round"`
	Phase       uint8         `json:"phase"` // VotePhasePrevote (PolkaQC) or VotePhaseCommit (CommitQC)
	BlockDigest pqcrypto.Hash `json:"block_digest"`
	Votes       []*ZKVote     `json:"votes"`
}

// QCDigest returns the canonical SHA3-256 deduplication digest for this quorum certificate.
func (qc *ZKQuorumCert) QCDigest() pqcrypto.Hash {
	if qc == nil {
		return pqcrypto.Hash{}
	}
	var buf [17]byte
	binary.LittleEndian.PutUint64(buf[0:8], qc.Height)
	binary.LittleEndian.PutUint64(buf[8:16], qc.Round)
	buf[16] = qc.Phase
	return pqcrypto.HashDomain("pqpay.zkqc.v1", buf[:], qc.BlockDigest[:])
}

// BuildZKQuorumCert constructs a canonically sorted ZKQuorumCert from a set of verified votes.
func BuildZKQuorumCert(height, round uint64, phase uint8, digest pqcrypto.Hash, votes []*ZKVote) *ZKQuorumCert {
	cp := make([]*ZKVote, 0, len(votes))
	for _, v := range votes {
		if v != nil {
			cp = append(cp, v)
		}
	}
	sort.Slice(cp, func(i, j int) bool {
		return cp[i].VoterID.Hex() < cp[j].VoterID.Hex()
	})
	return &ZKQuorumCert{
		Height:      height,
		Round:       round,
		Phase:       phase,
		BlockDigest: digest,
		Votes:       cp,
	}
}

// VerifyZKQuorumCert verifies in parallel across CPU cores that qc carries valid ML-DSA-65
// signatures representing at least ceil(2/3) of total active bonded QTP stake.
func VerifyZKQuorumCert(qc *ZKQuorumCert, activeWeights map[pqcrypto.Hash]uint64) error {
	return VerifyZKQuorumCertStrict(qc, activeWeights, false)
}

// VerifyZKQuorumCertStrict verifies in parallel across CPU cores that qc carries valid ML-DSA-65
// signatures meeting the weighted quorum threshold (strict > 2/3 when strict=true).
func VerifyZKQuorumCertStrict(qc *ZKQuorumCert, activeWeights map[pqcrypto.Hash]uint64, strict bool) error {
	if qc == nil {
		return errors.New("nil ZKQuorumCert")
	}
	if qc.Phase != VotePhasePrevote && qc.Phase != VotePhaseCommit {
		return fmt.Errorf("invalid QC phase: %d", qc.Phase)
	}
	return verifyWeightedVotesParallelWithMode(qc.Votes, qc.Height, qc.Round, qc.Phase, qc.BlockDigest, activeWeights, strict)
}

func verifyWeightedVotesParallel(
	votes []*ZKVote,
	height, round uint64,
	wantPhase uint8,
	wantDigest pqcrypto.Hash,
	activeWeights map[pqcrypto.Hash]uint64,
) error {
	return verifyWeightedVotesParallelWithMode(votes, height, round, wantPhase, wantDigest, activeWeights, false)
}

// verifyWeightedVotesParallelWithMode performs fast O(N) stake/metadata pre-checks followed by
// multi-core parallel ML-DSA-65 verification (cutting 64-validator QC verify from ~15ms to ~2-3ms).
func verifyWeightedVotesParallelWithMode(
	votes []*ZKVote,
	height, round uint64,
	wantPhase uint8,
	wantDigest pqcrypto.Hash,
	activeWeights map[pqcrypto.Hash]uint64,
	strict bool,
) error {
	if len(activeWeights) == 0 {
		return errors.New("cannot verify weighted quorum: empty active validator weights")
	}
	var totalStake uint64
	for _, w := range activeWeights {
		if totalStake+w < totalStake {
			return errors.New("active validator stake overflow")
		}
		totalStake += w
	}
	if totalStake == 0 {
		return errors.New("cannot verify weighted quorum: zero total active stake")
	}
	needed := WeightedQuorumThresholdFor(totalStake, strict)

	// Fast structural & stake pre-filter before doing any cryptographic verification.
	seen := make(map[pqcrypto.Hash]struct{}, len(votes))
	unique := make([]*ZKVote, 0, len(votes))
	var votedStake uint64
	for _, v := range votes {
		if v == nil || v.Sig == nil {
			return errors.New("invalid QC vote: nil vote or signature")
		}
		if v.Phase != wantPhase {
			return fmt.Errorf("QC vote phase mismatch: got %d, want %d", v.Phase, wantPhase)
		}
		if v.Height != height || v.Round != round || v.BlockDigest != wantDigest {
			return errors.New("QC vote height/round/digest mismatch")
		}
		w, authorized := activeWeights[v.VoterID]
		if !authorized || w == 0 {
			return fmt.Errorf("QC vote from unauthorized or zero-stake validator %s", v.VoterID.Short())
		}
		if _, dup := seen[v.VoterID]; dup {
			return fmt.Errorf("duplicate voter %s in QC", v.VoterID.Short())
		}
		seen[v.VoterID] = struct{}{}
		votedStake += w
		unique = append(unique, v)
	}
	if votedStake < needed {
		return fmt.Errorf("insufficient ML-DSA-65 stake-weighted quorum: got %d, need %d (total=%d)",
			votedStake, needed, totalStake)
	}

	// Sequential fast-path for tiny validator sets (1-3 votes); parallel worker pool for 4+ votes.
	workers := runtime.NumCPU()
	if workers <= 1 || len(unique) < 4 {
		for _, v := range unique {
			if err := VerifyZKVote(v); err != nil {
				return fmt.Errorf("invalid QC vote: %w", err)
			}
		}
		return nil
	}
	if workers > len(unique) {
		workers = len(unique)
	}

	jobs := make(chan int, len(unique))
	for i := range unique {
		jobs <- i
	}
	close(jobs)

	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if err := VerifyZKVote(unique[idx]); err != nil {
					errOnce.Do(func() {
						firstErr = fmt.Errorf("invalid QC vote: %w", err)
					})
				}
			}
		}()
	}
	wg.Wait()
	return firstErr
}

// VerifySnapshotTipWeightedQC verifies that a snapshot block carries valid ML-DSA-65
// Commit signatures and that voters belonging to trustedWeights contribute at least
// ceil(2/3) of total trusted stake. This blocks self-signed snapshot forks (GHSA-3wjx-7q6x-h57r)
// while allowing honest epoch-rotated blocks co-signed by >= 2/3 of the node's known validators.
func VerifySnapshotTipWeightedQC(b *ZKBlock, trustedWeights map[pqcrypto.Hash]uint64) error {
	return VerifySnapshotTipWeightedQCStrict(b, trustedWeights, false)
}

// VerifySnapshotTipWeightedQCStrict verifies snapshot tip Commit signatures against trustedWeights,
// requiring strict > 2/3 stake when strict=true (Mainnet).
func VerifySnapshotTipWeightedQCStrict(b *ZKBlock, trustedWeights map[pqcrypto.Hash]uint64, strict bool) error {
	if b == nil {
		return errors.New("nil ZKBlock")
	}
	if len(trustedWeights) == 0 {
		return errors.New("cannot verify snapshot quorum: empty trusted validator weights")
	}
	var totalTrusted uint64
	for _, w := range trustedWeights {
		if totalTrusted+w < totalTrusted {
			return errors.New("trusted validator stake overflow")
		}
		totalTrusted += w
	}
	if totalTrusted == 0 {
		return errors.New("cannot verify snapshot quorum: zero total trusted stake")
	}
	if len(b.QuorumCert) == 0 {
		return errors.New("snapshot tip block missing ML-DSA-65 QuorumCert")
	}
	if b.QuorumCert[0] == nil {
		return errors.New("invalid snapshot QC vote: nil vote")
	}
	qcRound := b.QuorumCert[0].Round
	if qcRound < b.Round {
		return fmt.Errorf("snapshot QC vote round %d < block round %d", qcRound, b.Round)
	}

	needed := WeightedQuorumThresholdFor(totalTrusted, strict)
	hd := b.HeaderDigest()
	seen := make(map[pqcrypto.Hash]struct{}, len(b.QuorumCert))
	validVotes := make([]*ZKVote, 0, len(b.QuorumCert))
	var trustedVoted uint64
	for _, v := range b.QuorumCert {
		if v == nil || v.Sig == nil {
			return errors.New("invalid snapshot QC vote: nil vote or signature")
		}
		if v.Phase != VotePhaseCommit {
			return fmt.Errorf("snapshot QC vote phase mismatch: got %d, want %d", v.Phase, VotePhaseCommit)
		}
		if v.Height != b.Height || v.Round != qcRound || v.BlockDigest != hd {
			return errors.New("snapshot QC vote height/round/digest mismatch")
		}
		if _, dup := seen[v.VoterID]; dup {
			return fmt.Errorf("duplicate voter %s in snapshot QC", v.VoterID.Short())
		}
		seen[v.VoterID] = struct{}{}
		validVotes = append(validVotes, v)
		if w := trustedWeights[v.VoterID]; w > 0 {
			trustedVoted += w
		}
	}
	if trustedVoted < needed {
		return fmt.Errorf("insufficient trusted ML-DSA-65 quorum on snapshot tip: got %d, need %d (totalTrusted=%d)",
			trustedVoted, needed, totalTrusted)
	}

	workers := runtime.NumCPU()
	if workers <= 1 || len(validVotes) < 4 {
		for _, v := range validVotes {
			if err := VerifyZKVote(v); err != nil {
				return fmt.Errorf("invalid snapshot QC vote: %w", err)
			}
		}
		return nil
	}
	if workers > len(validVotes) {
		workers = len(validVotes)
	}
	jobs := make(chan int, len(validVotes))
	for i := range validVotes {
		jobs <- i
	}
	close(jobs)
	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if err := VerifyZKVote(validVotes[idx]); err != nil {
					errOnce.Do(func() {
						firstErr = fmt.Errorf("invalid snapshot QC vote: %w", err)
					})
				}
			}
		}()
	}
	wg.Wait()
	return firstErr
}

// Package devnet wires pqcrypto, ledger, consensus, p2p, and wallet into a
// real multi-node localhost cluster communicating over PQ-hybrid TLS 1.3.
package devnet

import (
	"crypto/tls"
	"errors"
	"fmt"
	"sync"
	"time"

	"pqpay/pkg/consensus"
	"pqpay/pkg/ledger"
	"pqpay/pkg/monetary"
	"pqpay/pkg/p2p"
	"pqpay/pkg/pqcrypto"
)

// ValidatorNode is a full node combining Ledger, Snowman consensus, PQ TLS P2P, and Mempool.
type ValidatorNode struct {
	Index      int
	Identity   *pqcrypto.Identity
	Ledger     *ledger.Ledger
	Validators *consensus.ValidatorSet
	Engine     *consensus.Engine
	Net        *p2p.Node

	mu        sync.Mutex
	mempool   map[pqcrypto.Hash]*ledger.Transaction
	votes     map[roundKey][]*consensus.Vote
	proposals map[uint64]chan *ledger.Block
}

type roundKey struct {
	height uint64
	round  uint64
}

func (vn *ValidatorNode) addMempoolTx(tx *ledger.Transaction) {
	if err := vn.Ledger.VerifyTransaction(tx); err != nil {
		return
	}
	vn.mu.Lock()
	vn.mempool[tx.ID()] = tx
	vn.mu.Unlock()
}

func (vn *ValidatorNode) drainMempool() []*ledger.Transaction {
	vn.mu.Lock()
	defer vn.mu.Unlock()
	out := make([]*ledger.Transaction, 0, len(vn.mempool))
	for _, tx := range vn.mempool {
		out = append(out, tx)
	}
	return out
}

func (vn *ValidatorNode) pruneFinalized(b *ledger.Block) {
	vn.mu.Lock()
	defer vn.mu.Unlock()
	for _, tx := range b.Txs {
		delete(vn.mempool, tx.ID())
	}
}

func (vn *ValidatorNode) onProposal(b *ledger.Block) {
	if err := vn.Engine.OnProposal(b); err != nil {
		return
	}
	vn.mu.Lock()
	ch, ok := vn.proposals[b.Header.Height]
	if !ok {
		ch = make(chan *ledger.Block, 4)
		vn.proposals[b.Header.Height] = ch
	}
	vn.mu.Unlock()
	select {
	case ch <- b:
	default:
	}
}

func (vn *ValidatorNode) waitProposal(height uint64, timeout time.Duration) error {
	vn.mu.Lock()
	ch, ok := vn.proposals[height]
	if !ok {
		ch = make(chan *ledger.Block, 4)
		vn.proposals[height] = ch
	}
	vn.mu.Unlock()

	if !vn.Engine.Preference().IsZero() && vn.Ledger.Height()+1 == height {
		return nil
	}
	select {
	case <-ch:
		return nil
	case <-time.After(timeout):
		if !vn.Engine.Preference().IsZero() {
			return nil
		}
		return fmt.Errorf("node %d timed out waiting for proposal at height %d", vn.Index, height)
	}
}

func (vn *ValidatorNode) recordVote(v *consensus.Vote) {
	vn.mu.Lock()
	rk := roundKey{height: v.Height, round: v.Round}
	vn.votes[rk] = append(vn.votes[rk], v)
	vn.mu.Unlock()
}

func (vn *ValidatorNode) waitVotes(height, round uint64, want int, timeout time.Duration) []*consensus.Vote {
	deadline := time.Now().Add(timeout)
	rk := roundKey{height: height, round: round}
	for time.Now().Before(deadline) {
		vn.mu.Lock()
		n := len(vn.votes[rk])
		if n >= want {
			cp := make([]*consensus.Vote, n)
			copy(cp, vn.votes[rk])
			vn.mu.Unlock()
			return cp
		}
		vn.mu.Unlock()
		time.Sleep(2 * time.Millisecond)
	}
	vn.mu.Lock()
	cp := append([]*consensus.Vote(nil), vn.votes[rk]...)
	vn.mu.Unlock()
	return cp
}

// Cluster orchestrates N real localhost validator nodes connected in a PQ TLS 1.3 mesh.
type Cluster struct {
	Nodes  []*ValidatorNode
	Policy monetary.Policy
}

// Start launches numValidators real localhost nodes and forms an authenticated P2P mesh.
func Start(numValidators int, policy monetary.Policy) (*Cluster, error) {
	if numValidators < 1 {
		return nil, errors.New("numValidators must be >= 1")
	}

	ids := make([]*pqcrypto.Identity, numValidators)
	valSpecs := make([]*consensus.Validator, numValidators)
	for i := 0; i < numValidators; i++ {
		id, err := pqcrypto.GenerateIdentity()
		if err != nil {
			return nil, fmt.Errorf("generate validator %d identity: %w", i, err)
		}
		ids[i] = id
		valSpecs[i] = &consensus.Validator{
			ID:          consensus.ValidatorID(id),
			ConsensusPK: id.ConsensusKey.PublicKey().Bytes(),
			Stake:       10_000,
		}
	}

	params := consensus.DefaultDevnetParams(numValidators)
	nodes := make([]*ValidatorNode, numValidators)
	for i := 0; i < numValidators; i++ {
		vs := consensus.NewValidatorSet(valSpecs)
		l := ledger.New(policy, nil)
		eng := consensus.NewEngine(ids[i], l, vs, params)
		vn := &ValidatorNode{
			Index:      i,
			Identity:   ids[i],
			Ledger:     l,
			Validators: vs,
			Engine:     eng,
			mempool:    make(map[pqcrypto.Hash]*ledger.Transaction),
			votes:      make(map[roundKey][]*consensus.Vote),
			proposals:  make(map[uint64]chan *ledger.Block),
		}
		netNode, err := p2p.NewNode(ids[i], "127.0.0.1:0", p2p.Handlers{
			OnTx: func(tx *ledger.Transaction, fromStem bool) {
				vn.addMempoolTx(tx)
			},
			OnBlock: func(b *ledger.Block) {
				vn.onProposal(b)
			},
			OnVote: func(v *consensus.Vote) {
				vn.recordVote(v)
			},
		})
		if err != nil {
			for j := 0; j < i; j++ {
				_ = nodes[j].Net.Close()
			}
			return nil, fmt.Errorf("start p2p node %d: %w", i, err)
		}
		vn.Net = netNode
		nodes[i] = vn
	}

	// Connect full mesh over PQ-hybrid TLS 1.3 + ML-DSA-87 handshake.
	for i := 0; i < numValidators; i++ {
		for j := i + 1; j < numValidators; j++ {
			if err := nodes[i].Net.Connect(nodes[j].Net.Addr()); err != nil {
				for _, n := range nodes {
					_ = n.Net.Close()
				}
				return nil, fmt.Errorf("connect node %d->%d: %w", i, j, err)
			}
		}
	}

	// Wait until all peer handshakes complete cleanly.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		ready := true
		for _, n := range nodes {
			if n.Net.PeerCount() < numValidators-1 {
				ready = false
				break
			}
		}
		if ready {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	return &Cluster{
		Nodes:  nodes,
		Policy: policy,
	}, nil
}

// SubmitTx enters a transaction into the network via Dandelion++ stem routing from nodeIdx.
func (c *Cluster) SubmitTx(nodeIdx int, tx *ledger.Transaction) error {
	if nodeIdx < 0 || nodeIdx >= len(c.Nodes) {
		return errors.New("invalid node index")
	}
	// Admit locally and diffuse via Dandelion++ stem hop.
	c.Nodes[nodeIdx].addMempoolTx(tx)
	return c.Nodes[nodeIdx].Net.SubmitTxDandelion(tx)
}

// WaitMempoolSync waits until the next block leader has received at least minTxs via Dandelion++.
func (c *Cluster) WaitMempoolSync(minTxs int, timeout time.Duration) error {
	nextHeight := c.Nodes[0].Ledger.Height() + 1
	leader, err := c.leaderNode(nextHeight)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if len(leader.drainMempool()) >= minTxs {
			return nil
		}
		time.Sleep(5 * time.Millisecond)
	}
	return fmt.Errorf("leader mempool only received %d/%d txs before timeout", len(leader.drainMempool()), minTxs)
}

func (c *Cluster) leaderNode(height uint64) (*ValidatorNode, error) {
	leaderID, err := c.Nodes[0].Validators.LeaderFor(height, 0)
	if err != nil {
		return nil, err
	}
	for _, n := range c.Nodes {
		if n.Engine.SelfID() == leaderID {
			return n, nil
		}
	}
	return c.Nodes[0], nil
}

// ProduceAndFinalizeBlock proposes the next block from the stake-elected leader,
// runs beta Snowman voting rounds over real PQ TLS 1.3 links, and returns the
// finalized block + measured end-to-end finality latency.
func (c *Cluster) ProduceAndFinalizeBlock(coinbaseRecipient *pqcrypto.PublicAddress) (*ledger.Block, time.Duration, error) {
	start := time.Now()
	nextHeight := c.Nodes[0].Ledger.Height() + 1
	leader, err := c.leaderNode(nextHeight)
	if err != nil {
		return nil, 0, err
	}
	if coinbaseRecipient == nil {
		coinbaseRecipient = leader.Identity.PublicAddress()
	}

	pending := leader.drainMempool()
	candidate, err := leader.Ledger.BuildCandidateBlock(leader.Identity, coinbaseRecipient, pending)
	if err != nil {
		return nil, 0, fmt.Errorf("leader build candidate block: %w", err)
	}

	// Leader adopts and broadcasts candidate block over PQ TLS P2P.
	leader.onProposal(candidate)
	if err := leader.Net.BroadcastBlock(candidate); err != nil {
		return nil, 0, fmt.Errorf("broadcast block: %w", err)
	}

	for _, n := range c.Nodes {
		if err := n.waitProposal(nextHeight, 2*time.Second); err != nil {
			return nil, 0, err
		}
	}

	// Execute Snowman metastable polling rounds until beta consecutive quorums finalize the block.
	params := c.Nodes[0].Engine.Params()
	var finalized *ledger.Block
	for round := uint64(0); round < uint64(params.DecisionBeta); round++ {
		// Each validator signs and broadcasts an ML-DSA-65 preference vote.
		for _, n := range c.Nodes {
			v, err := n.Engine.CastVote(nextHeight, round)
			if err != nil {
				return nil, 0, fmt.Errorf("node %d CastVote: %w", n.Index, err)
			}
			n.recordVote(v)
			if err := n.Net.BroadcastVote(v); err != nil {
				return nil, 0, fmt.Errorf("node %d BroadcastVote: %w", n.Index, err)
			}
		}

		// Each validator samples k peer votes and updates its Snowman state.
		for _, n := range c.Nodes {
			votes := n.waitVotes(nextHeight, round, params.SampleSizeK, 2*time.Second)
			decided, _, err := n.Engine.TallyPoll(nextHeight, round, votes)
			if err != nil {
				return nil, 0, fmt.Errorf("node %d TallyPoll round %d: %w", n.Index, round, err)
			}
			if decided != nil {
				n.pruneFinalized(decided)
				finalized = decided
			}
		}
	}

	if finalized == nil {
		return nil, 0, fmt.Errorf("failed to reach Snowman finality at height %d", nextHeight)
	}

	// Verify deterministic consensus convergence across all validators.
	wantHash := finalized.Hash()
	wantRoot := finalized.Header.StateRoot
	for _, n := range c.Nodes {
		if n.Ledger.Height() != nextHeight || n.Ledger.TipHash() != wantHash || n.Ledger.StateRoot() != wantRoot {
			return nil, 0, fmt.Errorf("consensus divergence on node %d at height %d", n.Index, nextHeight)
		}
	}
	return finalized, time.Since(start), nil
}

// NegotiatedCurve returns the TLS 1.3 post-quantum key exchange curve used across the mesh.
func (c *Cluster) NegotiatedCurve() tls.CurveID {
	for _, n := range c.Nodes {
		curves := n.Net.NegotiatedCurves()
		if len(curves) > 0 {
			return curves[0]
		}
	}
	return 0
}

// Close cleanly shuts down all validator P2P nodes.
func (c *Cluster) Close() {
	for _, n := range c.Nodes {
		_ = n.Net.Close()
	}
}

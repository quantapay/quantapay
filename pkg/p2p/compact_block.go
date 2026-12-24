package p2p

import (
	"log"
	"sync"
	"time"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
	"pqpay/pkg/zkpool"
)

const (
	maxCachedFullBlocks     = 64
	maxPendingCompactBlocks = 32
	pendingCompactTTL       = 30 * time.Second
	MaxCompactTxReqBytes    = 64 << 10
)

// CompactZKBlock carries the full ZKBlock header, coinbase outputs, proposer signature,
// QuorumCert, and ONLY the 32-byte SigHash of every shielded transaction (BIP-152 style).
// Because peers already verified & cached those transactions in their mempool via Dandelion++,
// compact blocks cut block propagation bandwidth by 99%+ (~5 KB instead of ~15 MB).
type CompactZKBlock struct {
	HeaderOnly *zkpool.ZKBlock `json:"header_only"`
	TxHashes   []pqcrypto.Hash `json:"tx_hashes"`
}

// CompactBlockTxReq asks the sender of a CompactZKBlock for only the transaction indices
// missing from the receiver's local mempool.
type CompactBlockTxReq struct {
	BlockDigest    pqcrypto.Hash `json:"block_digest"`
	MissingIndices []uint32      `json:"missing_indices"`
	IsProposal     bool          `json:"is_proposal,omitempty"`
}

// CompactBlockTxResp returns only the requested missing transactions for a CompactZKBlock.
type CompactBlockTxResp struct {
	BlockDigest pqcrypto.Hash           `json:"block_digest"`
	Indices     []uint32                `json:"indices"`
	Txs         []*zkpool.ZKTransaction `json:"txs"`
	IsProposal  bool                    `json:"is_proposal,omitempty"`
}

const (
	maxPendingCompactPerPeer   = 4
	compactFallbackDelay       = 500 * time.Millisecond
	maxCompactTxRespBatchBytes = 8 << 20 // 8 MiB batch ceiling (well below MaxCompactTxRespPayloadBytes = 16 MiB)
)

func estimateZKTxWireBytes(tx *zkpool.ZKTransaction) int {
	if tx == nil {
		return 0
	}
	sz := 1024 + len(tx.ProofBytes)
	sz += (len(tx.Nullifiers) + len(tx.AnchorRoots) + len(tx.OutCommitments)) * 32
	for _, note := range tx.EncryptedNotes {
		if note != nil {
			sz += len(note.KEMCiphertext) + len(note.Ciphertext) + len(note.Nonce) + 64
		}
	}
	return sz
}

type pendingCompact struct {
	header            *zkpool.ZKBlock
	headersByPeer     map[pqcrypto.Hash]*zkpool.ZKBlock
	txHashes          []pqcrypto.Hash
	txs               []*zkpool.ZKTransaction
	isProposal        bool
	from              pqcrypto.Hash
	queriedPeers      map[pqcrypto.Hash]struct{}
	altPeers          []pqcrypto.Hash
	fallbackScheduled bool
	createdAt         time.Time
	lastReqAt         time.Time
}

type pendingCompactKey struct {
	digest     pqcrypto.Hash
	isProposal bool
}

type compactBlockState struct {
	mu          sync.Mutex
	recentFull  map[pqcrypto.Hash]*zkpool.ZKBlock
	recentOrder []pqcrypto.Hash
	pending     map[pendingCompactKey]*pendingCompact
}

func newCompactBlockState() *compactBlockState {
	return &compactBlockState{
		recentFull: make(map[pqcrypto.Hash]*zkpool.ZKBlock),
		pending:    make(map[pendingCompactKey]*pendingCompact),
	}
}

func (c *compactBlockState) putFull(b *zkpool.ZKBlock) {
	if b == nil {
		return
	}
	d := b.HeaderDigest()
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.recentFull[d]; exists {
		c.recentFull[d] = b
		return
	}
	if len(c.recentOrder) >= maxCachedFullBlocks {
		evict := c.recentOrder[0]
		c.recentOrder = c.recentOrder[1:]
		delete(c.recentFull, evict)
	}
	c.recentFull[d] = b
	c.recentOrder = append(c.recentOrder, d)
}

func (c *compactBlockState) getFull(d pqcrypto.Hash) *zkpool.ZKBlock {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.recentFull[d]
}

func buildCompactBlock(b *zkpool.ZKBlock) *CompactZKBlock {
	hdr := *b
	hdr.Txs = nil
	hashes := make([]pqcrypto.Hash, len(b.Txs))
	for i, tx := range b.Txs {
		if tx != nil {
			hashes[i] = pqcrypto.Hash(tx.SigHash())
		}
	}
	return &CompactZKBlock{
		HeaderOnly: &hdr,
		TxHashes:   hashes,
	}
}

func estimateTxsBytes(txs []*zkpool.ZKTransaction) uint64 {
	var total uint64
	for _, tx := range txs {
		if tx == nil {
			continue
		}
		total += uint64(len(tx.ProofBytes)) + uint64(len(tx.AnchorRoots)+len(tx.Nullifiers)+len(tx.OutCommitments))*32 + 64
		for _, enc := range tx.EncryptedNotes {
			if enc != nil {
				total += uint64(len(enc.KEMCiphertext) + len(enc.Ciphertext) + 32)
			}
		}
	}
	return total
}

func (n *Node) handleCompactBlock(from pqcrypto.Hash, cb *CompactZKBlock, isProposal bool) {
	if cb == nil || cb.HeaderOnly == nil {
		n.recordPeerMisbehavior(from, StrikeInvalidFrame, "nil compact block header", false)
		return
	}
	if len(cb.TxHashes) > stark.MaxBlockAggTxs {
		n.recordPeerMisbehavior(from, StrikeInvalidFrame, "compact block exceeds MaxBlockAggTxs", false)
		return
	}
	if len(cb.HeaderOnly.Txs) != 0 {
		n.recordPeerMisbehavior(from, StrikeInvalidFrame, "compact block header must not embed full txs", false)
		return
	}
	if err := validateZKBlockWire(cb.HeaderOnly); err != nil {
		n.recordPeerMisbehavior(from, StrikeInvalidFrame, "invalid compact block header: "+err.Error(), false)
		return
	}
	digest := cb.HeaderOnly.HeaderDigestWithTxHashes(cb.TxHashes)
	if !isProposal && n.peekBlockSeen(digest) {
		return
	}
	// Verify any attached proposer signature and finalized QC votes BEFORE inserting into
	// n.compact.pending so a Byzantine peer cannot poison pending[key] and frame honest peers (R8-P2-1).
	if cb.HeaderOnly.ProposerSig != nil {
		if err := pqcrypto.VerifyMessage(cb.HeaderOnly.ProposerSig, pqcrypto.CtxBlockPropose, digest[:]); err != nil {
			n.recordPeerMisbehavior(from, StrikeInvalidSTARK, "invalid compact block proposer signature", true)
			return
		}
		if pqcrypto.PubKeyHash(cb.HeaderOnly.ProposerSig) != cb.HeaderOnly.ProposerPKHash {
			n.recordPeerMisbehavior(from, StrikeInvalidSTARK, "compact block proposer pubkey hash mismatch", true)
			return
		}
	}
	if !isProposal && len(cb.HeaderOnly.QuorumCert) > 0 {
		qcRound := cb.HeaderOnly.Round
		if cb.HeaderOnly.QuorumCert[0] == nil {
			n.recordPeerMisbehavior(from, StrikeInvalidSTARK, "nil vote in compact block QC", true)
			return
		}
		qcRound = cb.HeaderOnly.QuorumCert[0].Round
		for _, v := range cb.HeaderOnly.QuorumCert {
			if v == nil || v.Sig == nil || v.Phase != zkpool.VotePhaseCommit ||
				v.Height != cb.HeaderOnly.Height || v.Round != qcRound || v.BlockDigest != digest {
				n.recordPeerMisbehavior(from, StrikeInvalidSTARK, "invalid compact block QC vote metadata", true)
				return
			}
			if err := zkpool.VerifyZKVote(v); err != nil {
				n.recordPeerMisbehavior(from, StrikeInvalidSTARK, "invalid compact block QC vote signature", true)
				return
			}
		}
	}

	txs := make([]*zkpool.ZKTransaction, len(cb.TxHashes))
	var missing []uint32
	for i, h := range cb.TxHashes {
		var tx *zkpool.ZKTransaction
		if n.handlers.LookupZKTx != nil {
			tx = n.handlers.LookupZKTx(h)
		}
		if tx != nil && pqcrypto.Hash(tx.SigHash()) == h {
			txs[i] = tx
		} else {
			missing = append(missing, uint32(i))
		}
	}

	if len(missing) == 0 {
		n.wire.compactHits.Add(1)
		full := *cb.HeaderOnly
		full.Txs = txs
		n.deliverReconstructedBlock(from, &full, isProposal)
		return
	}

	n.wire.compactMisses.Add(1)
	now := time.Now()
	n.compact.mu.Lock()
	for k, p := range n.compact.pending {
		if now.Sub(p.createdAt) > pendingCompactTTL {
			delete(n.compact.pending, k)
		}
	}
	key := pendingCompactKey{digest: digest, isProposal: isProposal}
	if existing, exists := n.compact.pending[key]; exists {
		if existing.headersByPeer == nil {
			existing.headersByPeer = map[pqcrypto.Hash]*zkpool.ZKBlock{existing.from: existing.header}
		}
		existing.headersByPeer[from] = cb.HeaderOnly
		if !isProposal && len(existing.header.QuorumCert) == 0 && len(cb.HeaderOnly.QuorumCert) > 0 {
			existing.header = cb.HeaderOnly
			existing.from = from
		}
		if existing.queriedPeers == nil {
			existing.queriedPeers = map[pqcrypto.Hash]struct{}{existing.from: {}}
		}
		if _, already := existing.queriedPeers[from]; !already {
			if now.Sub(existing.lastReqAt) >= compactFallbackDelay {
				existing.queriedPeers[from] = struct{}{}
				existing.lastReqAt = now
				missingIdx := make([]uint32, 0, len(existing.txs))
				for idx, tx := range existing.txs {
					if tx == nil {
						missingIdx = append(missingIdx, uint32(idx))
					}
				}
				isProp := existing.isProposal
				n.compact.mu.Unlock()
				n.mu.RLock()
				pc := n.peers[from]
				n.mu.RUnlock()
				if pc != nil && len(missingIdx) > 0 {
					_ = pc.sendTyped(MsgZKBlockTxReq, 0, &CompactBlockTxReq{
						BlockDigest:    digest,
						MissingIndices: missingIdx,
						IsProposal:     isProp,
					}, &n.wire)
				}
				return
			}
			// Record early alternate announcer and schedule fallback retry so a slow/stalling
			// primary peer cannot delay reconstruction for pendingCompactTTL (R6-P2-2).
			foundAlt := false
			for _, ap := range existing.altPeers {
				if ap == from {
					foundAlt = true
					break
				}
			}
			if !foundAlt && len(existing.altPeers) < 8 {
				existing.altPeers = append(existing.altPeers, from)
			}
			if !existing.fallbackScheduled {
				existing.fallbackScheduled = true
				wait := compactFallbackDelay - now.Sub(existing.lastReqAt)
				if wait <= 0 {
					wait = compactFallbackDelay
				}
				time.AfterFunc(wait, func() {
					n.retryPendingCompactFallback(key)
				})
			}
		}
		n.compact.mu.Unlock()
		return
	}
	// If a finalized compact block arrives while its matching proposal is still pending,
	// reuse any already-fetched transaction slots so reconstruction finishes immediately.
	if !isProposal {
		if propPending, hasProp := n.compact.pending[pendingCompactKey{digest: digest, isProposal: true}]; hasProp {
			reused := false
			for i := range txs {
				if txs[i] == nil && i < len(propPending.txs) && propPending.txs[i] != nil && pqcrypto.Hash(propPending.txs[i].SigHash()) == cb.TxHashes[i] {
					txs[i] = propPending.txs[i]
					reused = true
				}
			}
			if reused {
				missing = missing[:0]
				for i, tx := range txs {
					if tx == nil {
						missing = append(missing, uint32(i))
					}
				}
				if len(missing) == 0 {
					n.compact.mu.Unlock()
					full := *cb.HeaderOnly
					full.Txs = txs
					n.deliverReconstructedBlock(from, &full, false)
					return
				}
			}
		}
	}
	perPeer := 0
	for _, p := range n.compact.pending {
		if p.from == from {
			perPeer++
		}
	}
	if perPeer >= maxPendingCompactPerPeer {
		n.compact.mu.Unlock()
		return
	}
	if len(n.compact.pending) >= maxPendingCompactBlocks {
		var oldestKey pendingCompactKey
		var oldestAt time.Time
		for k, p := range n.compact.pending {
			if oldestAt.IsZero() || p.createdAt.Before(oldestAt) {
				oldestKey = k
				oldestAt = p.createdAt
			}
		}
		delete(n.compact.pending, oldestKey)
	}
	n.compact.pending[key] = &pendingCompact{
		header:        cb.HeaderOnly,
		headersByPeer: map[pqcrypto.Hash]*zkpool.ZKBlock{from: cb.HeaderOnly},
		txHashes:      cb.TxHashes,
		txs:           txs,
		isProposal:    isProposal,
		from:          from,
		queriedPeers:  map[pqcrypto.Hash]struct{}{from: {}},
		createdAt:     now,
		lastReqAt:     now,
	}
	n.compact.mu.Unlock()

	n.mu.RLock()
	pc := n.peers[from]
	n.mu.RUnlock()
	if pc != nil {
		_ = pc.sendTyped(MsgZKBlockTxReq, 0, &CompactBlockTxReq{
			BlockDigest:    digest,
			MissingIndices: missing,
			IsProposal:     isProposal,
		}, &n.wire)
	}
}

func (n *Node) retryPendingCompactFallback(key pendingCompactKey) {
	now := time.Now()
	n.compact.mu.Lock()
	existing, exists := n.compact.pending[key]
	if !exists {
		n.compact.mu.Unlock()
		return
	}
	existing.fallbackScheduled = false
	if now.Sub(existing.createdAt) > pendingCompactTTL {
		delete(n.compact.pending, key)
		n.compact.mu.Unlock()
		return
	}
	var nextPeer pqcrypto.Hash
	for len(existing.altPeers) > 0 {
		cand := existing.altPeers[0]
		existing.altPeers = existing.altPeers[1:]
		if _, already := existing.queriedPeers[cand]; already {
			continue
		}
		nextPeer = cand
		break
	}
	if nextPeer.IsZero() {
		n.compact.mu.Unlock()
		return
	}
	existing.queriedPeers[nextPeer] = struct{}{}
	existing.lastReqAt = now
	missingIdx := make([]uint32, 0, len(existing.txs))
	for idx, tx := range existing.txs {
		if tx == nil {
			missingIdx = append(missingIdx, uint32(idx))
		}
	}
	if len(missingIdx) == 0 {
		n.compact.mu.Unlock()
		return
	}
	if len(existing.altPeers) > 0 {
		existing.fallbackScheduled = true
		time.AfterFunc(compactFallbackDelay, func() {
			n.retryPendingCompactFallback(key)
		})
	}
	isProp := existing.isProposal
	n.compact.mu.Unlock()

	n.mu.RLock()
	pc := n.peers[nextPeer]
	n.mu.RUnlock()
	if pc != nil {
		_ = pc.sendTyped(MsgZKBlockTxReq, 0, &CompactBlockTxReq{
			BlockDigest:    key.digest,
			MissingIndices: missingIdx,
			IsProposal:     isProp,
		}, &n.wire)
	}
}

func (n *Node) handleCompactTxReq(from pqcrypto.Hash, req *CompactBlockTxReq) {
	if req == nil || len(req.MissingIndices) == 0 {
		return
	}
	if len(req.MissingIndices) > stark.MaxBlockAggTxs {
		n.recordPeerMisbehavior(from, StrikeInvalidFrame, "compact block tx req exceeds MaxBlockAggTxs", false)
		return
	}
	full := n.compact.getFull(req.BlockDigest)
	if full == nil {
		return
	}
	indices := make([]uint32, 0, len(req.MissingIndices))
	txs := make([]*zkpool.ZKTransaction, 0, len(req.MissingIndices))
	seenIdx := make(map[uint32]struct{}, len(req.MissingIndices))
	for _, idx := range req.MissingIndices {
		if _, dup := seenIdx[idx]; dup {
			continue
		}
		if int(idx) >= len(full.Txs) {
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "compact block tx index out of range", false)
			return
		}
		seenIdx[idx] = struct{}{}
		indices = append(indices, idx)
		txs = append(txs, full.Txs[idx])
	}
	n.mu.RLock()
	pc := n.peers[from]
	n.mu.RUnlock()
	if pc == nil || len(indices) == 0 {
		return
	}
	batchStart := 0
	batchBytes := 0
	for i := 0; i < len(indices); i++ {
		txBytes := estimateZKTxWireBytes(txs[i])
		if i > batchStart && batchBytes+txBytes > maxCompactTxRespBatchBytes {
			if err := pc.sendTyped(MsgZKBlockTxResp, 0, &CompactBlockTxResp{
				BlockDigest: req.BlockDigest,
				Indices:     indices[batchStart:i],
				Txs:         txs[batchStart:i],
				IsProposal:  req.IsProposal,
			}, &n.wire); err != nil {
				log.Printf("[p2p] Failed sending compact block missing txs batch to %s: %v", pc.id.Short(), err)
				return
			}
			batchStart = i
			batchBytes = 0
		}
		batchBytes += txBytes
	}
	if batchStart < len(indices) {
		if err := pc.sendTyped(MsgZKBlockTxResp, 0, &CompactBlockTxResp{
			BlockDigest: req.BlockDigest,
			Indices:     indices[batchStart:],
			Txs:         txs[batchStart:],
			IsProposal:  req.IsProposal,
		}, &n.wire); err != nil {
			log.Printf("[p2p] Failed sending compact block missing txs to %s: %v", pc.id.Short(), err)
		}
	}
}

func (n *Node) handleCompactTxResp(from pqcrypto.Hash, resp *CompactBlockTxResp) {
	if resp == nil || len(resp.Indices) != len(resp.Txs) || len(resp.Indices) > stark.MaxBlockAggTxs {
		n.recordPeerMisbehavior(from, StrikeInvalidFrame, "malformed MsgZKBlockTxResp", false)
		return
	}
	respKey := pendingCompactKey{digest: resp.BlockDigest, isProposal: resp.IsProposal}
	n.compact.mu.Lock()
	pc, ok := n.compact.pending[respKey]
	if !ok {
		n.compact.mu.Unlock()
		return
	}
	if _, ok := pc.queriedPeers[from]; pc.from != from && !ok {
		n.compact.mu.Unlock()
		return
	}
	for i, idx := range resp.Indices {
		tx := resp.Txs[i]
		if int(idx) >= len(pc.txHashes) || tx == nil {
			n.compact.mu.Unlock()
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "invalid tx slot in MsgZKBlockTxResp", false)
			return
		}
		if err := validateZKTxWire(tx); err != nil {
			n.compact.mu.Unlock()
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "invalid tx bounds in MsgZKBlockTxResp", false)
			return
		}
		if pqcrypto.Hash(tx.SigHash()) != pc.txHashes[idx] {
			n.compact.mu.Unlock()
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "compact tx sighash mismatch", false)
			return
		}
		pc.txs[idx] = tx
	}
	complete := true
	for _, tx := range pc.txs {
		if tx == nil {
			complete = false
			break
		}
	}
	if !complete {
		n.compact.mu.Unlock()
		return
	}
	type headerCand struct {
		owner pqcrypto.Hash
		hdr   *zkpool.ZKBlock
	}
	candidates := make([]headerCand, 0, len(pc.headersByPeer)+1)
	seenOwners := make(map[pqcrypto.Hash]struct{}, len(pc.headersByPeer)+1)
	if h, ok := pc.headersByPeer[from]; ok && h != nil {
		candidates = append(candidates, headerCand{owner: from, hdr: h})
		seenOwners[from] = struct{}{}
	} else {
		candidates = append(candidates, headerCand{owner: pc.from, hdr: pc.header})
		seenOwners[pc.from] = struct{}{}
	}
	for owner, h := range pc.headersByPeer {
		if h == nil {
			continue
		}
		if _, seen := seenOwners[owner]; !seen {
			candidates = append(candidates, headerCand{owner: owner, hdr: h})
			seenOwners[owner] = struct{}{}
		}
	}
	txs := pc.txs
	isProposal := pc.isProposal
	delete(n.compact.pending, respKey)
	n.compact.mu.Unlock()

	for _, cand := range candidates {
		full := *cand.hdr
		full.Txs = txs
		if err := validateZKBlockWire(&full); err != nil {
			n.recordPeerMisbehavior(cand.owner, StrikeInvalidFrame, "invalid reconstructed compact block: "+err.Error(), false)
			continue
		}
		if n.deliverReconstructedBlock(cand.owner, &full, isProposal) {
			return
		}
	}
}

func (n *Node) deliverReconstructedBlock(from pqcrypto.Hash, full *zkpool.ZKBlock, isProposal bool) bool {
	digest := full.HeaderDigest()
	if isProposal {
		if n.handlers.ValidateZKProposal != nil {
			valid, relay := n.handlers.ValidateZKProposal(full)
			if !valid {
				n.recordPeerMisbehavior(from, StrikeInvalidSTARK, "forged or invalid MsgZKCompactProposal", true)
				return false
			}
			n.compact.putFull(full)
			if relay && n.markProposalSeen(digest) {
				n.broadcastBlockAdaptive(from, full, true)
			}
			return true
		}
		n.compact.putFull(full)
		if n.handlers.OnZKProposal != nil {
			n.handlers.OnZKProposal(full)
		}
		if n.markProposalSeen(digest) {
			n.broadcastBlockAdaptive(from, full, true)
		}
		return true
	}
	if n.peekBlockSeen(digest) {
		return true
	}
	if n.handlers.ValidateZKBlock != nil {
		valid, relay := n.handlers.ValidateZKBlock(full)
		if !valid {
			n.recordPeerMisbehavior(from, StrikeInvalidSTARK, "forged or invalid MsgZKCompactBlock", true)
			return false
		}
		if !relay {
			return true
		}
		if n.markBlockSeen(digest) {
			n.compact.putFull(full)
			n.broadcastBlockAdaptive(from, full, false)
		}
		return true
	}
	n.compact.putFull(full)
	if !n.markBlockSeen(digest) {
		return true
	}
	if n.handlers.OnZKBlock != nil {
		n.handlers.OnZKBlock(full)
	}
	n.broadcastBlockAdaptive(from, full, false)
	return true
}

// broadcastBlockAdaptive sends a CompactZKBlock (32-byte SigHash references only) to peers
// advertising CapCompactBlocks when the block contains transactions, and falls back seamlessly
// to binary or JSON full-block envelopes for empty blocks or older v0.10.2 peers.
func (n *Node) broadcastBlockAdaptive(exclude pqcrypto.Hash, b *zkpool.ZKBlock, isProposal bool) {
	n.compact.putFull(b)
	n.mu.RLock()
	targets := make([]*peerConn, 0, len(n.peers))
	for id, p := range n.peers {
		if id != exclude {
			targets = append(targets, p)
		}
	}
	n.mu.RUnlock()
	if len(targets) == 0 {
		return
	}

	var compact *CompactZKBlock
	var savedEstimate uint64
	if len(b.Txs) > 0 {
		compact = buildCompactBlock(b)
		savedEstimate = estimateTxsBytes(b.Txs)
	}

	fullMsgType := MsgZKBlock
	compactMsgType := MsgZKCompactBlock
	if isProposal {
		fullMsgType = MsgZKBlockProposal
		compactMsgType = MsgZKCompactProposal
	}

	sendOne := func(p *peerConn) {
		if compact != nil && p.compactBlocks {
			if err := p.sendTyped(compactMsgType, 0, compact, &n.wire); err == nil {
				n.wire.compactSent.Add(1)
				if savedEstimate > uint64(len(compact.TxHashes)*32) {
					n.wire.compactBytesSaved.Add(savedEstimate - uint64(len(compact.TxHashes)*32))
				}
			}
			return
		}
		_ = p.sendTyped(fullMsgType, 0, b, &n.wire)
	}
	for _, p := range targets {
		sendOne(p)
	}
}

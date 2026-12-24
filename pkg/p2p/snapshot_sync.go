package p2p

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"sync"
	"time"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
	"pqpay/pkg/zkpool"
)

const (
	// SnapshotChunkBytes bounds each raw compressed slice carried inside MsgZKSyncSnapshotChunk.
	// 2 MiB raw bytes base64-encode to ~2.67 MiB JSON, well below MaxSnapshotChunkPayloadBytes (4 MiB)
	// and MaxFrameBytes (64 MiB), enabling chains with millions of notes to fast-sync cleanly.
	SnapshotChunkBytes = 2 << 20

	// MaxSnapshotChunkPayloadBytes caps a single MsgZKSyncSnapshotChunk JSON payload before unmarshaling.
	MaxSnapshotChunkPayloadBytes = 4 << 20

	// MaxSnapshotCompressedBytes bounds total compressed snapshot transfer size (512 MiB).
	MaxSnapshotCompressedBytes = 512 << 20

	// MaxSnapshotUncompressedBytes caps gunzip expansion to neutralize gzip-bomb DoS attacks (2 GiB).
	MaxSnapshotUncompressedBytes = 2 << 30

	// MaxSnapshotChunks bounds chunk count so a malicious header cannot allocate massive slices.
	MaxSnapshotChunks = 512

	// snapshotAssemblyTTL evicts stalled/incomplete chunk buffers to keep memory bounded
	// while giving slow Tor streams ample time to reconnect and resume missing chunks.
	snapshotAssemblyTTL = 5 * time.Minute

	// maxConcurrentSnapshotAssemblies limits simultaneous in-flight reassemblies across all peers.
	maxConcurrentSnapshotAssemblies = 4

	// snapshotSendCooldown prevents a spamming peer from triggering back-to-back snapshot streams.
	snapshotSendCooldown = 10 * time.Second

	// snapshotCacheTTL reuses freshly compressed snapshot bytes across reconnecting peers so
	// interrupted Tor transfers resume against the exact same SnapshotID.
	snapshotCacheTTL = 2 * time.Minute

	// maxConcurrentSnapshotSends bounds concurrent snapshot marshaling/compression work.
	maxConcurrentSnapshotSends = 2

	// maxSnapshotCacheBytes caps in-memory compressed snapshot caching (larger snapshots stream uncached).
	maxSnapshotCacheBytes = 32 << 20
)

// ZKSyncSnapshotChunk carries one bounded slice of a gzip-compressed JSON PoolSnapshot.
type ZKSyncSnapshotChunk struct {
	SnapshotID  pqcrypto.Hash   `json:"snapshot_id"`  // SHA3-256 of the full compressed payload
	Height      uint64          `json:"height"`
	TotalChunks uint32          `json:"total_chunks"`
	ChunkIndex  uint32          `json:"chunk_index"`
	TotalBytes  uint64          `json:"total_bytes"`  // Exact total compressed byte length
	Compression string          `json:"compression"`  // "gzip"
	ChunkRoot   pqcrypto.Hash   `json:"chunk_root,omitempty"`
	ChunkProof  []pqcrypto.Hash `json:"chunk_proof,omitempty"`
	Data        []byte          `json:"data"`
}

type snapshotAssembly struct {
	lastPeerID  pqcrypto.Hash
	snapshotID  pqcrypto.Hash
	chunkRoot   pqcrypto.Hash
	height      uint64
	totalChunks uint32
	totalBytes  uint64
	chunks      [][]byte
	received    uint32
	totalGot    uint64
	createdAt   time.Time
	updatedAt   time.Time
}

type cachedCompressedSnapshot struct {
	height     uint64
	stateRoot  stark.Digest
	snapshotID pqcrypto.Hash
	compressed []byte
	createdAt  time.Time
	evictTimer *time.Timer
}

type snapshotSyncState struct {
	mu                 sync.Mutex
	assemblies         map[pqcrypto.Hash]*snapshotAssembly
	lastChunkRecv      time.Time
	lastChunkPeer      pqcrypto.Hash
	applying           bool
	syncRequestedUntil time.Time
	peerRequestedUntil map[pqcrypto.Hash]time.Time
	peerSending        map[pqcrypto.Hash]bool
	peerLastSent       map[pqcrypto.Hash]time.Time
	cache              *cachedCompressedSnapshot
	sendSem            chan struct{}
	chunkSize          int // defaults to SnapshotChunkBytes; overridable in tests
	sendCooldown       time.Duration
	cacheTTL           time.Duration
	maxUncompressed    int64
}

func newSnapshotSyncState() *snapshotSyncState {
	return &snapshotSyncState{
		assemblies:         make(map[pqcrypto.Hash]*snapshotAssembly),
		peerRequestedUntil: make(map[pqcrypto.Hash]time.Time),
		peerSending:        make(map[pqcrypto.Hash]bool),
		peerLastSent:       make(map[pqcrypto.Hash]time.Time),
		sendSem:            make(chan struct{}, maxConcurrentSnapshotSends),
		chunkSize:          SnapshotChunkBytes,
		sendCooldown:       snapshotSendCooldown,
		cacheTTL:           snapshotCacheTTL,
		maxUncompressed:    MaxSnapshotUncompressedBytes,
	}
}

func hashSnapshotChunkLeaf(chunkIdx uint32, data []byte) pqcrypto.Hash {
	var idxBuf [4]byte
	binary.LittleEndian.PutUint32(idxBuf[:], chunkIdx)
	return pqcrypto.HashDomain("pqpay.p2p.snapchunk.leaf.v1", idxBuf[:], data)
}

func hashSnapshotChunkNode(left, right pqcrypto.Hash) pqcrypto.Hash {
	return pqcrypto.HashDomain("pqpay.p2p.snapchunk.node.v1", left[:], right[:])
}

func snapshotChunkTreeGeometry(totalChunks uint32) (pow2 uint32, depth int) {
	pow2 = 1
	depth = 0
	for pow2 < totalChunks {
		pow2 <<= 1
		depth++
	}
	return pow2, depth
}

func buildSnapshotChunkMerkle(compressed []byte, chunkSize int) (pqcrypto.Hash, [][]pqcrypto.Hash) {
	if chunkSize <= 0 || len(compressed) == 0 {
		return pqcrypto.Hash{}, nil
	}
	totalChunks := uint32((len(compressed) + chunkSize - 1) / chunkSize)
	if totalChunks == 0 || totalChunks > MaxSnapshotChunks {
		return pqcrypto.Hash{}, nil
	}
	pow2, depth := snapshotChunkTreeGeometry(totalChunks)
	nodes := make([]pqcrypto.Hash, 2*int(pow2))
	for idx := uint32(0); idx < totalChunks; idx++ {
		start := int(idx) * chunkSize
		end := start + chunkSize
		if end > len(compressed) {
			end = len(compressed)
		}
		nodes[int(pow2)+int(idx)] = hashSnapshotChunkLeaf(idx, compressed[start:end])
	}
	for k := int(pow2) - 1; k >= 1; k-- {
		nodes[k] = hashSnapshotChunkNode(nodes[2*k], nodes[2*k+1])
	}
	proofs := make([][]pqcrypto.Hash, totalChunks)
	for idx := uint32(0); idx < totalChunks; idx++ {
		proof := make([]pqcrypto.Hash, depth)
		pos := int(pow2) + int(idx)
		for lvl := 0; lvl < depth; lvl++ {
			proof[lvl] = nodes[pos^1]
			pos >>= 1
		}
		proofs[idx] = proof
	}
	return nodes[1], proofs
}

func verifySnapshotChunkMerkle(root pqcrypto.Hash, chunkIdx uint32, totalChunks uint32, data []byte, proof []pqcrypto.Hash) bool {
	if root.IsZero() || totalChunks == 0 || totalChunks > MaxSnapshotChunks || chunkIdx >= totalChunks || len(data) == 0 {
		return false
	}
	_, depth := snapshotChunkTreeGeometry(totalChunks)
	if len(proof) != depth || (uint64(chunkIdx)>>depth) != 0 {
		return false
	}
	cur := hashSnapshotChunkLeaf(chunkIdx, data)
	for lvl := 0; lvl < depth; lvl++ {
		if (chunkIdx>>lvl)&1 == 0 {
			cur = hashSnapshotChunkNode(cur, proof[lvl])
		} else {
			cur = hashSnapshotChunkNode(proof[lvl], cur)
		}
	}
	return cur == root
}

func encodeChunkBitmap(indices []uint32) []byte {
	var maxIdx uint32
	hasValid := false
	for _, idx := range indices {
		if idx < 65536 {
			if !hasValid || idx > maxIdx {
				maxIdx = idx
				hasValid = true
			}
		}
	}
	if !hasValid {
		return nil
	}
	bm := make([]byte, int(maxIdx/8)+1)
	for _, idx := range indices {
		if idx < 65536 {
			bm[idx>>3] |= 1 << (idx & 7)
		}
	}
	return bm
}

func decodeChunkBitmap(bitmap []byte, totalChunks uint32) []uint32 {
	if len(bitmap) == 0 || totalChunks == 0 {
		return nil
	}
	var out []uint32
	for byteIdx, b := range bitmap {
		if b == 0 {
			continue
		}
		base := uint32(byteIdx) * 8
		if base >= totalChunks {
			break
		}
		for bit := uint32(0); bit < 8; bit++ {
			if b&(1<<bit) != 0 {
				idx := base + bit
				if idx < totalChunks {
					out = append(out, idx)
				}
			}
		}
	}
	return out
}

func compressSnapshot(snap *zkpool.PoolSnapshot) (pqcrypto.Hash, []byte, error) {
	raw, err := json.Marshal(snap)
	if err != nil {
		return pqcrypto.Hash{}, nil, fmt.Errorf("marshal snapshot: %w", err)
	}
	var buf bytes.Buffer
	gz, err := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
	if err != nil {
		return pqcrypto.Hash{}, nil, fmt.Errorf("gzip writer: %w", err)
	}
	if _, err := gz.Write(raw); err != nil {
		_ = gz.Close()
		return pqcrypto.Hash{}, nil, fmt.Errorf("gzip write: %w", err)
	}
	if err := gz.Close(); err != nil {
		return pqcrypto.Hash{}, nil, fmt.Errorf("gzip close: %w", err)
	}
	compressed := buf.Bytes()
	if len(compressed) == 0 {
		return pqcrypto.Hash{}, nil, errors.New("empty compressed snapshot")
	}
	if len(compressed) > MaxSnapshotCompressedBytes {
		return pqcrypto.Hash{}, nil, fmt.Errorf("compressed snapshot %d exceeds cap %d", len(compressed), MaxSnapshotCompressedBytes)
	}
	return pqcrypto.HashDomain("pqpay.p2p.snapshot.v1", compressed), compressed, nil
}

func decompressSnapshot(compressed []byte, expectedID pqcrypto.Hash, maxUncompressed int64) (*zkpool.PoolSnapshot, error) {
	if pqcrypto.HashDomain("pqpay.p2p.snapshot.v1", compressed) != expectedID {
		return nil, errors.New("compressed snapshot SHA3-256 mismatch")
	}
	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, fmt.Errorf("gzip open: %w", err)
	}
	defer gz.Close()

	if maxUncompressed <= 0 {
		maxUncompressed = MaxSnapshotUncompressedBytes
	}
	limited := io.LimitReader(gz, maxUncompressed+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("gzip read: %w", err)
	}
	if int64(len(raw)) > maxUncompressed {
		return nil, fmt.Errorf("uncompressed snapshot exceeds safety limit %d bytes", maxUncompressed)
	}
	var snap zkpool.PoolSnapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, fmt.Errorf("unmarshal snapshot: %w", err)
	}
	return &snap, nil
}

// snapshotSyncBusy returns true while a chunked snapshot is actively arriving from a still-connected
// peer or being applied, preventing periodic RequestZKSync loops from spamming duplicate streams
// while allowing immediate resumption after a peer disconnect or stall.
func (n *Node) snapshotSyncBusy() bool {
	if n.snapSync == nil {
		return false
	}
	n.snapSync.mu.Lock()
	applying := n.snapSync.applying
	lastRecv := n.snapSync.lastChunkRecv
	lastPeer := n.snapSync.lastChunkPeer
	makingProgress := false
	for _, asm := range n.snapSync.assemblies {
		if asm.lastPeerID == lastPeer {
			elapsed := time.Since(asm.createdAt)
			if elapsed < 15*time.Second || asm.totalGot >= uint64(elapsed.Seconds())*32*1024 {
				makingProgress = true
			}
			break
		}
	}
	n.snapSync.mu.Unlock()

	if applying {
		return true
	}
	if makingProgress && !lastRecv.IsZero() && !lastPeer.IsZero() && time.Since(lastRecv) < 8*time.Second {
		n.mu.RLock()
		_, peerStillConnected := n.peers[lastPeer]
		n.mu.RUnlock()
		if peerStillConnected {
			return true
		}
	}
	return false
}

// notePeerDisconnectedSnapshot clears active-stream busy suppression when the peer
// streaming a partial snapshot disconnects so a reconnect can resume immediately.
func (n *Node) notePeerDisconnectedSnapshot(peerID pqcrypto.Hash) {
	now := time.Now()
	if n.snapSync != nil && !peerID.IsZero() {
		n.snapSync.prunePeer(peerID, now)
	}
	if n.guard != nil && !peerID.IsZero() {
		n.guard.prunePeer(peerID, now)
	}
}

func (s *snapshotSyncState) prunePeer(peerID pqcrypto.Hash, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastChunkPeer == peerID {
		s.lastChunkRecv = time.Time{}
		s.lastChunkPeer = pqcrypto.Hash{}
	}
	delete(s.peerRequestedUntil, peerID)
	if !s.peerSending[peerID] {
		delete(s.peerSending, peerID)
	}
	if last, ok := s.peerLastSent[peerID]; ok && now.Sub(last) >= s.sendCooldown {
		delete(s.peerLastSent, peerID)
	}
	if len(s.peerRequestedUntil) > 256 {
		for pid, exp := range s.peerRequestedUntil {
			if !now.Before(exp) {
				delete(s.peerRequestedUntil, pid)
			}
		}
	}
	if len(s.peerLastSent) > 256 {
		for pid, last := range s.peerLastSent {
			if now.Sub(last) >= s.sendCooldown {
				delete(s.peerLastSent, pid)
			}
		}
	}
}

// incompleteSnapshotResumeInfo returns the highest-height partial snapshot assembly and the
// sorted chunk indices already present locally so interrupted Tor syncs can resume cleanly.
func (n *Node) incompleteSnapshotResumeInfo() (pqcrypto.Hash, []uint32) {
	if n.snapSync == nil {
		return pqcrypto.Hash{}, nil
	}
	now := time.Now()
	n.snapSync.mu.Lock()
	defer n.snapSync.mu.Unlock()

	var best *snapshotAssembly
	for k, asm := range n.snapSync.assemblies {
		if now.Sub(asm.updatedAt) > snapshotAssemblyTTL {
			delete(n.snapSync.assemblies, k)
			continue
		}
		if asm.received == 0 || asm.received >= asm.totalChunks {
			continue
		}
		if best == nil || asm.received > best.received || (asm.received == best.received && asm.updatedAt.After(best.updatedAt)) {
			best = asm
		}
	}
	if best == nil {
		return pqcrypto.Hash{}, nil
	}
	have := make([]uint32, 0, best.received)
	for i, part := range best.chunks {
		if part != nil {
			have = append(have, uint32(i))
		}
	}
	return best.snapshotID, have
}

// startChunkedSnapshotSend streams a gzip-compressed PoolSnapshot in bounded chunks without
// blocking the peer's readLoop, honoring resumeID + haveChunks/haveBitmap to skip already-received slices.
func (n *Node) startChunkedSnapshotSend(pc *peerConn, snap *zkpool.PoolSnapshot, resumeID pqcrypto.Hash, haveChunks []uint32, haveBitmap []byte) {
	if pc == nil || snap == nil || n.snapSync == nil {
		return
	}
	now := time.Now()
	n.snapSync.mu.Lock()
	if n.snapSync.peerSending[pc.id] {
		n.snapSync.mu.Unlock()
		return
	}
	cd := n.snapSync.sendCooldown
	if !resumeID.IsZero() && cd > 2*time.Second {
		cd = 2 * time.Second
	}
	if last, ok := n.snapSync.peerLastSent[pc.id]; ok && now.Sub(last) < cd {
		n.snapSync.mu.Unlock()
		return
	}
	n.snapSync.peerSending[pc.id] = true
	chunkSize := n.snapSync.chunkSize
	if chunkSize <= 0 || chunkSize > SnapshotChunkBytes {
		chunkSize = SnapshotChunkBytes
	}
	ttl := n.snapSync.cacheTTL
	if ttl <= 0 {
		ttl = snapshotCacheTTL
	}
	n.snapSync.mu.Unlock()

	var haveCopy []uint32
	if len(haveChunks) > 0 && len(haveChunks) <= MaxSnapshotChunks {
		haveCopy = append([]uint32(nil), haveChunks...)
	}
	var bitmapCopy []byte
	if len(haveBitmap) > 0 && len(haveBitmap) <= 8192 {
		bitmapCopy = append([]byte(nil), haveBitmap...)
	}

	n.wg.Add(1)
	go func(resID pqcrypto.Hash, have []uint32, bm []byte) {
		defer n.wg.Done()
		defer func() {
			n.snapSync.mu.Lock()
			delete(n.snapSync.peerSending, pc.id)
			n.snapSync.peerLastSent[pc.id] = time.Now()
			n.snapSync.mu.Unlock()
		}()

		select {
		case n.snapSync.sendSem <- struct{}{}:
			defer func() { <-n.snapSync.sendSem }()
		case <-n.stopCh:
			return
		}

		// Reuse freshly compressed bytes when matching resumeID or same height/root.
		var snapID pqcrypto.Hash
		var compressed []byte
		n.snapSync.mu.Lock()
		if c := n.snapSync.cache; c != nil && time.Since(c.createdAt) < ttl &&
			((!resID.IsZero() && c.snapshotID == resID) || (c.height == snap.Height && c.stateRoot == snap.StateRoot)) {
			snapID = c.snapshotID
			compressed = c.compressed
		}
		n.snapSync.mu.Unlock()

		if len(compressed) == 0 {
			var err error
			snapID, compressed, err = compressSnapshot(snap)
			if err != nil {
				log.Printf("[p2p] Failed to compress snapshot #%d for peer %s: %v", snap.Height, pc.id.Short(), err)
				return
			}
			if len(compressed) <= maxSnapshotCacheBytes {
				n.snapSync.mu.Lock()
				if n.snapSync.cache != nil && n.snapSync.cache.evictTimer != nil {
					n.snapSync.cache.evictTimer.Stop()
				}
				entry := &cachedCompressedSnapshot{
					height:     snap.Height,
					stateRoot:  snap.StateRoot,
					snapshotID: snapID,
					compressed: compressed,
					createdAt:  time.Now(),
				}
				entry.evictTimer = time.AfterFunc(ttl, func() {
					n.snapSync.mu.Lock()
					if n.snapSync.cache == entry {
						n.snapSync.cache = nil
					}
					n.snapSync.mu.Unlock()
				})
				n.snapSync.cache = entry
				n.snapSync.mu.Unlock()
			}
		}

		totalBytes := uint64(len(compressed))
		totalChunks := uint32((len(compressed) + chunkSize - 1) / chunkSize)
		if totalChunks == 0 || totalChunks > MaxSnapshotChunks {
			log.Printf("[p2p] Snapshot #%d chunk count %d out of bounds (max %d)", snap.Height, totalChunks, MaxSnapshotChunks)
			return
		}
		chunkRoot, chunkProofs := buildSnapshotChunkMerkle(compressed, chunkSize)

		var skip map[uint32]struct{}
		if !resID.IsZero() && snapID == resID && (len(have) > 0 || len(bm) > 0) {
			bmHave := decodeChunkBitmap(bm, totalChunks)
			skip = make(map[uint32]struct{}, len(have)+len(bmHave))
			for _, idx := range have {
				if idx < totalChunks {
					skip[idx] = struct{}{}
				}
			}
			for _, idx := range bmHave {
				skip[idx] = struct{}{}
			}
		}

		sentChunks := 0
		skippedChunks := 0
		for idx := uint32(0); idx < totalChunks; idx++ {
			if _, ok := skip[idx]; ok {
				skippedChunks++
				continue
			}
			select {
			case <-n.stopCh:
				return
			default:
			}
			start := int(idx) * chunkSize
			end := start + chunkSize
			if end > len(compressed) {
				end = len(compressed)
			}
			payload, err := json.Marshal(&ZKSyncSnapshotChunk{
				SnapshotID:  snapID,
				Height:      snap.Height,
				TotalChunks: totalChunks,
				ChunkIndex:  idx,
				TotalBytes:  totalBytes,
				Compression: "gzip",
				ChunkRoot:   chunkRoot,
				ChunkProof:  chunkProofs[idx],
				Data:        compressed[start:end],
			})
			if err != nil {
				log.Printf("[p2p] Failed to marshal snapshot chunk %d/%d: %v", idx+1, totalChunks, err)
				return
			}
			if err := pc.send(&Envelope{Type: MsgZKSyncSnapshotChunk, Payload: payload}); err != nil {
				log.Printf("[p2p] Failed to send snapshot #%d chunk %d/%d to peer %s: %v",
					snap.Height, idx+1, totalChunks, pc.id.Short(), err)
				return
			}
			sentChunks++
		}
		if skippedChunks > 0 {
			log.Printf("[p2p] Resumed gzipped snapshot #%d to peer %s (sent %d/%d missing chunks, skipped %d)",
				snap.Height, pc.id.Short(), sentChunks, totalChunks, skippedChunks)
		} else {
			log.Printf("[p2p] Streamed gzipped snapshot #%d to peer %s (%d chunks, %.2f MiB compressed)",
				snap.Height, pc.id.Short(), totalChunks, float64(totalBytes)/(1024*1024))
		}
	}(resumeID, haveCopy, bitmapCopy)
}

// handleSnapshotChunk validates, buffers, reassembles, and gunzips incoming snapshot chunks.
func (n *Node) handleSnapshotChunk(from pqcrypto.Hash, rawPayload json.RawMessage) {
	if n.snapSync == nil || n.handlers.OnZKSyncSnapshot == nil {
		return
	}
	var chunk ZKSyncSnapshotChunk
	if err := json.Unmarshal(rawPayload, &chunk); err != nil {
		n.recordPeerMisbehavior(from, StrikeInvalidFrame, "malformed MsgZKSyncSnapshotChunk", false)
		return
	}
	if chunk.Compression != "gzip" ||
		chunk.TotalChunks == 0 || chunk.TotalChunks > MaxSnapshotChunks ||
		chunk.ChunkIndex >= chunk.TotalChunks ||
		len(chunk.Data) == 0 || len(chunk.Data) > SnapshotChunkBytes ||
		chunk.TotalBytes == 0 || chunk.TotalBytes > MaxSnapshotCompressedBytes ||
		chunk.SnapshotID == (pqcrypto.Hash{}) {
		n.recordPeerMisbehavior(from, StrikeInvalidFrame, "invalid MsgZKSyncSnapshotChunk header", false)
		return
	}
	// Pre-bitmap cryptographic verification: require non-zero ChunkRoot and valid Merkle proof
	// BEFORE recording the chunk into the assembly buffer or HaveChunks bitmap.
	if chunk.ChunkRoot.IsZero() || !verifySnapshotChunkMerkle(chunk.ChunkRoot, chunk.ChunkIndex, chunk.TotalChunks, chunk.Data, chunk.ChunkProof) {
		n.recordPeerMisbehavior(from, StrikeInvalidFrame, "missing or invalid snapshot chunk merkle proof", false)
		return
	}

	now := time.Now()
	key := chunk.SnapshotID

	var completed []byte
	var maxUncompressed int64

	n.snapSync.mu.Lock()
	if n.snapSync.applying {
		n.snapSync.mu.Unlock()
		return
	}
	// Reject unsolicited snapshot chunks unless a sync request window is active for this peer
	// (or a legacy global window is set with no per-peer tracking) or this SnapshotID is already being resumed.
	for pid, exp := range n.snapSync.peerRequestedUntil {
		if now.After(exp) {
			delete(n.snapSync.peerRequestedUntil, pid)
		}
	}
	_, existingAsm := n.snapSync.assemblies[key]
	peerAllowed := now.Before(n.snapSync.peerRequestedUntil[from]) ||
		(len(n.snapSync.peerRequestedUntil) == 0 && now.Before(n.snapSync.syncRequestedUntil))
	if !existingAsm && !peerAllowed {
		n.snapSync.mu.Unlock()
		return
	}
	// Evict stale incomplete assemblies.
	for k, a := range n.snapSync.assemblies {
		if now.Sub(a.updatedAt) > snapshotAssemblyTTL {
			delete(n.snapSync.assemblies, k)
		}
	}

	asm, exists := n.snapSync.assemblies[key]
	if !exists {
		// Replace any older incomplete snapshot from the same peer.
		for k, existing := range n.snapSync.assemblies {
			if existing.lastPeerID == from {
				delete(n.snapSync.assemblies, k)
			}
		}
		if len(n.snapSync.assemblies) >= maxConcurrentSnapshotAssemblies {
			// Only evict a stalled assembly from another peer — never trust unauthenticated chunk.Height for eviction priority.
			var evictKey pqcrypto.Hash
			var evictAsm *snapshotAssembly
			for k, a := range n.snapSync.assemblies {
				if now.Sub(a.updatedAt) >= 15*time.Second {
					if evictAsm == nil || a.updatedAt.Before(evictAsm.updatedAt) {
						evictKey = k
						evictAsm = a
					}
				}
			}
			if evictAsm == nil {
				n.snapSync.mu.Unlock()
				return
			}
			delete(n.snapSync.assemblies, evictKey)
		}
		asm = &snapshotAssembly{
			lastPeerID:  from,
			snapshotID:  chunk.SnapshotID,
			chunkRoot:   chunk.ChunkRoot,
			height:      chunk.Height,
			totalChunks: chunk.TotalChunks,
			totalBytes:  chunk.TotalBytes,
			chunks:      make([][]byte, chunk.TotalChunks),
			createdAt:   now,
			updatedAt:   now,
		}
		n.snapSync.assemblies[key] = asm
	} else {
		if asm.height != chunk.Height || asm.totalChunks != chunk.TotalChunks || asm.totalBytes != chunk.TotalBytes ||
			(!asm.chunkRoot.IsZero() && chunk.ChunkRoot != asm.chunkRoot) {
			if asm.lastPeerID == from {
				delete(n.snapSync.assemblies, key)
			}
			n.snapSync.mu.Unlock()
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "inconsistent snapshot chunk metadata", false)
			return
		}
	}

	addedNew := false
	if asm.chunks[chunk.ChunkIndex] == nil {
		if asm.totalGot+uint64(len(chunk.Data)) > asm.totalBytes {
			if asm.lastPeerID == from {
				delete(n.snapSync.assemblies, key)
			}
			n.snapSync.mu.Unlock()
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "snapshot chunk bytes exceed declared total", false)
			return
		}
		cp := make([]byte, len(chunk.Data))
		copy(cp, chunk.Data)
		asm.chunks[chunk.ChunkIndex] = cp
		asm.received++
		asm.totalGot += uint64(len(cp))
		addedNew = true
	}
	if addedNew {
		if peerAllowed {
			asm.lastPeerID = from
		}
		asm.updatedAt = now
		n.snapSync.lastChunkRecv = now
		n.snapSync.lastChunkPeer = from
	}

	if asm.received == asm.totalChunks {
		if asm.totalGot != asm.totalBytes {
			delete(n.snapSync.assemblies, key)
			n.snapSync.mu.Unlock()
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "snapshot reassembled length mismatch", false)
			return
		}
		completed = make([]byte, 0, asm.totalBytes)
		for _, part := range asm.chunks {
			completed = append(completed, part...)
		}
		// Clear all assemblies and mark applying so peer readLoops stay responsive during Depth-32 rebuild.
		n.snapSync.assemblies = make(map[pqcrypto.Hash]*snapshotAssembly)
		n.snapSync.applying = true
		maxUncompressed = n.snapSync.maxUncompressed
	}
	n.snapSync.mu.Unlock()

	if completed == nil {
		return
	}

	n.wg.Add(1)
	go func(comp []byte, snapID pqcrypto.Hash, height uint64, maxUncomp int64) {
		defer n.wg.Done()
		defer func() {
			n.snapSync.mu.Lock()
			n.snapSync.applying = false
			n.snapSync.mu.Unlock()
		}()

		snap, err := decompressSnapshot(comp, snapID, maxUncomp)
		if err != nil {
			log.Printf("[p2p] Rejected chunked snapshot #%d from peer %s: %v", height, from.Short(), err)
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "corrupt or oversized gzipped snapshot", false)
			return
		}
		for i, b := range snap.RecentBlocks {
			if err := validateZKBlockWire(b); err != nil {
				log.Printf("[p2p] Rejected chunked snapshot #%d from peer %s (invalid block %d): %v", height, from.Short(), i, err)
				n.recordPeerMisbehavior(from, StrikeInvalidFrame, "snapshot contains invalid block", false)
				return
			}
		}
		for _, b := range snap.RecentBlocks {
			n.markBlockSeen(b.HeaderDigest())
		}
		if n.handlers.OnZKSyncSnapshot != nil {
			n.handlers.OnZKSyncSnapshot(snap)
		}
	}(completed, chunk.SnapshotID, chunk.Height, maxUncompressed)
}

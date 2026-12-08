package p2p

import (
	"bytes"
	"compress/gzip"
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

	// snapshotAssemblyTTL evicts stalled/incomplete chunk buffers to keep memory bounded.
	snapshotAssemblyTTL = 2 * time.Minute

	// maxConcurrentSnapshotAssemblies limits simultaneous in-flight reassemblies across all peers.
	maxConcurrentSnapshotAssemblies = 2

	// snapshotSendCooldown prevents a spamming peer from triggering back-to-back snapshot streams.
	snapshotSendCooldown = 10 * time.Second

	// snapshotCacheTTL reuses freshly compressed snapshot bytes when multiple new peers sync together.
	snapshotCacheTTL = 15 * time.Second

	// maxConcurrentSnapshotSends bounds concurrent snapshot marshaling/compression work.
	maxConcurrentSnapshotSends = 2
)

// ZKSyncSnapshotChunk carries one bounded slice of a gzip-compressed JSON PoolSnapshot.
type ZKSyncSnapshotChunk struct {
	SnapshotID  pqcrypto.Hash `json:"snapshot_id"`  // SHA3-256 of the full compressed payload
	Height      uint64        `json:"height"`
	TotalChunks uint32        `json:"total_chunks"`
	ChunkIndex  uint32        `json:"chunk_index"`
	TotalBytes  uint64        `json:"total_bytes"`  // Exact total compressed byte length
	Compression string        `json:"compression"`  // "gzip"
	Data        []byte        `json:"data"`
}

type snapshotAssemblyKey struct {
	peerID     pqcrypto.Hash
	snapshotID pqcrypto.Hash
}

type snapshotAssembly struct {
	peerID      pqcrypto.Hash
	snapshotID  pqcrypto.Hash
	height      uint64
	totalChunks uint32
	totalBytes  uint64
	chunks      [][]byte
	received    uint32
	totalGot    uint64
	updatedAt   time.Time
}

type cachedCompressedSnapshot struct {
	height     uint64
	stateRoot  stark.Digest
	snapshotID pqcrypto.Hash
	compressed []byte
	createdAt  time.Time
}

type snapshotSyncState struct {
	mu              sync.Mutex
	assemblies      map[snapshotAssemblyKey]*snapshotAssembly
	lastChunkRecv   time.Time
	applying        bool
	peerSending     map[pqcrypto.Hash]bool
	peerLastSent    map[pqcrypto.Hash]time.Time
	cache           *cachedCompressedSnapshot
	sendSem         chan struct{}
	chunkSize       int // defaults to SnapshotChunkBytes; overridable in tests
	sendCooldown    time.Duration
	maxUncompressed int64
}

func newSnapshotSyncState() *snapshotSyncState {
	return &snapshotSyncState{
		assemblies:      make(map[snapshotAssemblyKey]*snapshotAssembly),
		peerSending:     make(map[pqcrypto.Hash]bool),
		peerLastSent:    make(map[pqcrypto.Hash]time.Time),
		sendSem:         make(chan struct{}, maxConcurrentSnapshotSends),
		chunkSize:       SnapshotChunkBytes,
		sendCooldown:    snapshotSendCooldown,
		maxUncompressed: MaxSnapshotUncompressedBytes,
	}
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

// snapshotSyncBusy returns true while a chunked snapshot is actively arriving or being applied,
// preventing periodic RequestZKSync loops from spamming duplicate snapshot streams.
func (n *Node) snapshotSyncBusy() bool {
	if n.snapSync == nil {
		return false
	}
	n.snapSync.mu.Lock()
	defer n.snapSync.mu.Unlock()
	if n.snapSync.applying {
		return true
	}
	if !n.snapSync.lastChunkRecv.IsZero() && time.Since(n.snapSync.lastChunkRecv) < 15*time.Second && len(n.snapSync.assemblies) > 0 {
		return true
	}
	return false
}

// startChunkedSnapshotSend streams a gzip-compressed PoolSnapshot in bounded chunks without
// blocking the peer's readLoop or allowing a peer to amplify memory/CPU via rapid sync requests.
func (n *Node) startChunkedSnapshotSend(pc *peerConn, snap *zkpool.PoolSnapshot) {
	if pc == nil || snap == nil || n.snapSync == nil {
		return
	}
	now := time.Now()
	n.snapSync.mu.Lock()
	if n.snapSync.peerSending[pc.id] {
		n.snapSync.mu.Unlock()
		return
	}
	if last, ok := n.snapSync.peerLastSent[pc.id]; ok && now.Sub(last) < n.snapSync.sendCooldown {
		n.snapSync.mu.Unlock()
		return
	}
	n.snapSync.peerSending[pc.id] = true
	chunkSize := n.snapSync.chunkSize
	if chunkSize <= 0 || chunkSize > SnapshotChunkBytes {
		chunkSize = SnapshotChunkBytes
	}
	n.snapSync.mu.Unlock()

	n.wg.Add(1)
	go func() {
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

		// Reuse freshly compressed bytes if another peer just synced the exact same height/root.
		var snapID pqcrypto.Hash
		var compressed []byte
		n.snapSync.mu.Lock()
		if c := n.snapSync.cache; c != nil &&
			c.height == snap.Height &&
			c.stateRoot == snap.StateRoot &&
			time.Since(c.createdAt) < snapshotCacheTTL {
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
			n.snapSync.mu.Lock()
			n.snapSync.cache = &cachedCompressedSnapshot{
				height:     snap.Height,
				stateRoot:  snap.StateRoot,
				snapshotID: snapID,
				compressed: compressed,
				createdAt:  time.Now(),
			}
			n.snapSync.mu.Unlock()
		}

		totalBytes := uint64(len(compressed))
		totalChunks := uint32((len(compressed) + chunkSize - 1) / chunkSize)
		if totalChunks == 0 || totalChunks > MaxSnapshotChunks {
			log.Printf("[p2p] Snapshot #%d chunk count %d out of bounds (max %d)", snap.Height, totalChunks, MaxSnapshotChunks)
			return
		}

		for idx := uint32(0); idx < totalChunks; idx++ {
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
		}
		log.Printf("[p2p] Streamed gzipped snapshot #%d to peer %s (%d chunks, %.2f MiB compressed)",
			snap.Height, pc.id.Short(), totalChunks, float64(totalBytes)/(1024*1024))
	}()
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

	now := time.Now()
	key := snapshotAssemblyKey{peerID: from, snapshotID: chunk.SnapshotID}

	var completed []byte
	var maxUncompressed int64

	n.snapSync.mu.Lock()
	if n.snapSync.applying {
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
		for k := range n.snapSync.assemblies {
			if k.peerID == from {
				delete(n.snapSync.assemblies, k)
			}
		}
		if len(n.snapSync.assemblies) >= maxConcurrentSnapshotAssemblies {
			n.snapSync.mu.Unlock()
			return
		}
		asm = &snapshotAssembly{
			peerID:      from,
			snapshotID:  chunk.SnapshotID,
			height:      chunk.Height,
			totalChunks: chunk.TotalChunks,
			totalBytes:  chunk.TotalBytes,
			chunks:      make([][]byte, chunk.TotalChunks),
			updatedAt:   now,
		}
		n.snapSync.assemblies[key] = asm
	} else {
		if asm.height != chunk.Height || asm.totalChunks != chunk.TotalChunks || asm.totalBytes != chunk.TotalBytes {
			delete(n.snapSync.assemblies, key)
			n.snapSync.mu.Unlock()
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "inconsistent snapshot chunk metadata", false)
			return
		}
	}

	if asm.chunks[chunk.ChunkIndex] == nil {
		if asm.totalGot+uint64(len(chunk.Data)) > asm.totalBytes {
			delete(n.snapSync.assemblies, key)
			n.snapSync.mu.Unlock()
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "snapshot chunk bytes exceed declared total", false)
			return
		}
		cp := make([]byte, len(chunk.Data))
		copy(cp, chunk.Data)
		asm.chunks[chunk.ChunkIndex] = cp
		asm.received++
		asm.totalGot += uint64(len(cp))
	}
	asm.updatedAt = now
	n.snapSync.lastChunkRecv = now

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
		n.snapSync.assemblies = make(map[snapshotAssemblyKey]*snapshotAssembly)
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
		for _, b := range snap.RecentBlocks {
			if b != nil {
				n.markBlockSeen(b.HeaderDigest())
			}
		}
		n.handlers.OnZKSyncSnapshot(snap)
	}(completed, chunk.SnapshotID, chunk.Height, maxUncompressed)
}

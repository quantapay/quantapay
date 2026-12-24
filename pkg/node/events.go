package node

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
	"pqpay/pkg/zkpool"
)

const (
	maxSSEClients    = 256
	sseClientBufSize = 32
	sseKeepalive     = 20 * time.Second
)

// eventHub fans out real-time finalized block & mempool tx SSE frames to connected wallets
// and POS terminals without ever seeing any client ViewKey, SpendKey, or stealth address.
type eventHub struct {
	mu      sync.Mutex
	clients map[chan []byte]struct{}
	closed  bool
}

func newEventHub() *eventHub {
	return &eventHub{
		clients: make(map[chan []byte]struct{}),
	}
}

func (h *eventHub) ClientCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.clients)
}

func (h *eventHub) subscribe() (chan []byte, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed || len(h.clients) >= maxSSEClients {
		return nil, false
	}
	ch := make(chan []byte, sseClientBufSize)
	h.clients[ch] = struct{}{}
	return ch, true
}

func (h *eventHub) unsubscribe(ch chan []byte) {
	h.mu.Lock()
	if _, ok := h.clients[ch]; ok {
		delete(h.clients, ch)
		close(ch)
	}
	h.mu.Unlock()
}

func (h *eventHub) Close() {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.closed = true
	for ch := range h.clients {
		close(ch)
		delete(h.clients, ch)
	}
	h.mu.Unlock()
}

// publish encodes one SSE event once and non-blockingly delivers it to all connected clients.
// Slow clients never block BFT consensus or block commits.
func (h *eventHub) publish(eventName string, payload any) {
	h.mu.Lock()
	if h.closed || len(h.clients) == 0 {
		h.mu.Unlock()
		return
	}
	h.mu.Unlock()

	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	frame := []byte(fmt.Sprintf("event: %s\ndata: %s\n\n", eventName, raw))

	h.mu.Lock()
	for ch := range h.clients {
		select {
		case ch <- frame:
		default:
			// Drop oldest buffered event to stay live on slow links without blocking consensus.
			select {
			case <-ch:
			default:
			}
			select {
			case ch <- frame:
			default:
			}
		}
	}
	h.mu.Unlock()
}

type sseBlockEvent struct {
	Height          uint64             `json:"height"`
	Round           uint64             `json:"round"`
	TimestampUnix   int64              `json:"timestamp_unix"`
	StateRoot       string             `json:"state_root"`
	MinTxFee        uint64             `json:"min_tx_fee"`
	TxCount         int                `json:"tx_count"`
	NextLeafIndex   uint64             `json:"next_leaf_index"`
	Outputs         []compactOutputDTO `json:"outputs"`
	SpentNullifiers []string           `json:"spent_nullifiers,omitempty"`
}

type sseMempoolTxEvent struct {
	SigHash     string             `json:"sighash"`
	Fee         uint64             `json:"fee"`
	Unconfirmed bool               `json:"unconfirmed"`
	Outputs     []compactOutputDTO `json:"outputs"`
}

func (d *Daemon) publishBlockEvent(b *zkpool.ZKBlock) {
	if ev := d.prepareBlockEventLocked(b); ev != nil {
		d.emitBlockEvent(ev)
	}
}

func (d *Daemon) prepareBlockEventLocked(b *zkpool.ZKBlock) *sseBlockEvent {
	if b == nil || d.events == nil || d.events.ClientCount() == 0 {
		return nil
	}
	// Count exact outputs produced by this block (including swap EscrowReleases, R8-P1-1)
	// while caller holds d.syncMu so OutputCount() cannot advance mid-read.
	blockOutCount := 0
	if b.ValOutput != nil {
		blockOutCount++
	}
	if b.FounderOutput != nil {
		blockOutCount++
	}
	var spent []string
	for _, tx := range b.Txs {
		if tx == nil {
			continue
		}
		blockOutCount += len(tx.OutCommitments)
		for _, nf := range tx.Nullifiers {
			spent = append(spent, nf.Hex())
		}
	}
	blockOutCount += len(b.EscrowReleases)

	nextLeaf := d.pool.OutputCount()
	var since uint64
	if nextLeaf >= uint64(blockOutCount) {
		since = nextLeaf - uint64(blockOutCount)
	}
	recs := d.pool.OutputsSince(since)
	compact := make([]compactOutputDTO, 0, len(recs))
	for _, rec := range recs {
		if rec.Encrypted == nil || rec.BlockHeight != b.Height {
			continue
		}
		compact = append(compact, compactOutputDTO{
			H:   rec.BlockHeight,
			I:   rec.LeafIndex,
			C:   rec.Commitment,
			VT:  rec.Encrypted.ViewTag,
			Alg: uint8(rec.Encrypted.KEMAlg),
			KEM: rec.Encrypted.KEMCiphertext,
			N:   rec.Encrypted.Nonce,
			CT:  rec.Encrypted.Ciphertext,
		})
	}

	return &sseBlockEvent{
		Height:          b.Height,
		Round:           b.Round,
		TimestampUnix:   b.TimestampUnix,
		StateRoot:       b.NewRoot.Hex(),
		MinTxFee:        d.EffectiveMinFee(),
		TxCount:         len(b.Txs),
		NextLeafIndex:   nextLeaf,
		Outputs:         compact,
		SpentNullifiers: spent,
	}
}

func (d *Daemon) emitBlockEvent(ev *sseBlockEvent) {
	if ev == nil || d.events == nil {
		return
	}
	d.events.publish("block", ev)
}

func (d *Daemon) publishMempoolTxEvent(tx *zkpool.ZKTransaction) {
	if tx == nil || d.events == nil || d.events.ClientCount() == 0 {
		return
	}
	outs := make([]compactOutputDTO, 0, len(tx.OutCommitments))
	for i, cm := range tx.OutCommitments {
		if i >= len(tx.EncryptedNotes) || tx.EncryptedNotes[i] == nil {
			continue
		}
		enc := tx.EncryptedNotes[i]
		outs = append(outs, compactOutputDTO{
			H:   0,
			I:   uint64(i),
			C:   cm,
			VT:  enc.ViewTag,
			Alg: uint8(enc.KEMAlg),
			KEM: enc.KEMCiphertext,
			N:   enc.Nonce,
			CT:  enc.Ciphertext,
		})
	}
	if len(outs) == 0 {
		return
	}
	sh := pqcrypto.Hash(tx.SigHash())
	d.events.publish("mempool_tx", &sseMempoolTxEvent{
		SigHash:     sh.Hex(),
		Fee:         tx.Fee,
		Unconfirmed: true,
		Outputs:     outs,
	})
}

// handleEvents streams real-time Server-Sent Events (SSE) for finalized blocks and verified
// mempool transactions so Web Wallets and Merchant POS terminals update in real time (~2s
// finality) with zero polling and zero ViewKey exposure.
func (d *Daemon) handleEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "streaming unsupported"})
		return
	}
	ch, ok := d.events.subscribe()
	if !ok {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "SSE stream capacity reached"})
		return
	}
	defer d.events.unsubscribe(ch)

	// Clear per-request write deadline so long-lived SSE connections stay open indefinitely.
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	// Send immediate connected handshake so browsers & Cloudflare Tunnel flush headers right away.
	initPayload, _ := json.Marshal(map[string]any{
		"height":          d.pool.Height(),
		"state_root":      d.pool.Root().Hex(),
		"min_tx_fee":      d.EffectiveMinFee(),
		"next_leaf_index": d.pool.OutputCount(),
		"zk_tree_depth":   stark.ZKTreeDepth,
		"sse_clients":     d.events.ClientCount(),
	})
	_, _ = fmt.Fprintf(w, "event: connected\ndata: %s\n\n", initPayload)
	flusher.Flush()

	ticker := time.NewTicker(sseKeepalive)
	defer ticker.Stop()

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case frame, open := <-ch:
			if !open {
				return
			}
			if _, err := w.Write(frame); err != nil {
				return
			}
			flusher.Flush()
		case <-ticker.C:
			if _, err := w.Write([]byte(": keepalive\n\n")); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

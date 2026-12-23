package p2p

import (
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync/atomic"
	"time"

	"pqpay/pkg/zkpool"
)

const (
	// Binary wire magic header: "QP" + version 0x01. Because every legacy JSON envelope
	// begins with '{' (0x7B), receivers unambiguously auto-detect binary vs JSON frames
	// during rolling upgrades with zero downtime.
	wireMagic0   = 'Q'
	wireMagic1   = 'P'
	wireVersion1 = 1
	wireHeaderSz = 6 // [magic0, magic1, version, msgType, ttl, flags]

	wireFlagJSON    uint8 = 0
	wireFlagGob     uint8 = 1
	wireFlagGobGzip uint8 = 2

	// compressThresholdBytes enables fast gzip on structured binary payloads only when
	// compression shrinks them by >= 15% (skipping already-incompressible PQ ciphertexts).
	compressThresholdBytes = 4096

	// Peer capability bits advertised in PeerAuthMessage.Capabilities.
	CapBinaryWire     uint32 = 1 << 0
	CapCompactBlocks  uint32 = 1 << 1
	CapHotStuffLinear uint32 = 1 << 2 // Phase 10.1: O(N) leader-aggregated unicast voting & QC fan-out

	// LocalCapabilities lists all P2P protocol upgrades supported by this binary.
	LocalCapabilities = CapBinaryWire | CapCompactBlocks | CapHotStuffLinear
)

// WireStats exposes live Phase 9.2 binary framing, Compact Block, and Phase 10.1
// HotStuff linear O(N) consensus bandwidth metrics (/api/status).
type WireStats struct {
	BinaryWireEnabled      bool   `json:"binary_wire_enabled"`
	CompactBlocksEnabled   bool   `json:"compact_blocks_enabled"`
	HotStuffLinearEnabled  bool   `json:"hotstuff_linear_enabled"`
	BinaryPeers            int    `json:"binary_peers"`
	CompactPeers           int    `json:"compact_peers"`
	HotStuffPeers          int    `json:"hotstuff_peers"`
	BinaryFramesSent       uint64 `json:"binary_frames_sent"`
	BinaryFramesRecv       uint64 `json:"binary_frames_recv"`
	JSONFramesSent         uint64 `json:"json_frames_sent"`
	JSONFramesRecv         uint64 `json:"json_frames_recv"`
	CompactBlocksSent      uint64 `json:"compact_blocks_sent"`
	CompactBlockHits       uint64 `json:"compact_block_hits"`
	CompactBlockMisses     uint64 `json:"compact_block_misses"`
	CompactBytesSaved      uint64 `json:"compact_bytes_saved"`
	UnicastVotesSent       uint64 `json:"unicast_votes_sent"`
	BroadcastVotesFallback uint64 `json:"broadcast_votes_fallback"`
	LinearQCsSent          uint64 `json:"linear_qcs_sent"`
	LinearQCsRecv          uint64 `json:"linear_qcs_recv"`
}

type wireCounters struct {
	binarySent             atomic.Uint64
	binaryRecv             atomic.Uint64
	jsonSent               atomic.Uint64
	jsonRecv               atomic.Uint64
	compactSent            atomic.Uint64
	compactHits            atomic.Uint64
	compactMisses          atomic.Uint64
	compactBytesSaved      atomic.Uint64
	unicastVotesSent       atomic.Uint64
	broadcastVotesFallback atomic.Uint64
	linearQCsSent          atomic.Uint64
	linearQCsRecv          atomic.Uint64
}

func encodeGobPayload(v any) ([]byte, uint8, error) {
	var rawBuf bytes.Buffer
	if err := gob.NewEncoder(&rawBuf).Encode(v); err != nil {
		return nil, 0, fmt.Errorf("gob encode: %w", err)
	}
	raw := rawBuf.Bytes()
	if len(raw) >= compressThresholdBytes {
		var gzBuf bytes.Buffer
		gz, err := gzip.NewWriterLevel(&gzBuf, gzip.BestSpeed)
		if err == nil {
			if _, werr := gz.Write(raw); werr == nil && gz.Close() == nil {
				if gzBuf.Len() < (len(raw)*85)/100 {
					return gzBuf.Bytes(), wireFlagGobGzip, nil
				}
			}
		}
	}
	return raw, wireFlagGob, nil
}

func decodeEnvelopePayload(env *Envelope, dst any) error {
	if env == nil {
		return errors.New("nil envelope")
	}
	switch env.wireFlags {
	case wireFlagGob:
		return gob.NewDecoder(bytes.NewReader(env.Payload)).Decode(dst)
	case wireFlagGobGzip:
		gz, err := gzip.NewReader(bytes.NewReader(env.Payload))
		if err != nil {
			return fmt.Errorf("gunzip binary payload: %w", err)
		}
		defer gz.Close()
		limit := payloadLimitFor(env.Type)
		if limit <= 0 || limit > MaxFrameBytes {
			limit = MaxFrameBytes
		}
		raw, err := io.ReadAll(io.LimitReader(gz, int64(limit)+1))
		if err != nil {
			return fmt.Errorf("read gunzipped binary payload: %w", err)
		}
		if len(raw) > limit {
			return fmt.Errorf("gunzipped binary payload exceeds limit (%d)", limit)
		}
		return gob.NewDecoder(bytes.NewReader(raw)).Decode(dst)
	default:
		return json.Unmarshal(env.Payload, dst)
	}
}

func validateZKTxWire(tx *zkpool.ZKTransaction) error {
	return zkpool.ValidateZKTxBasic(tx)
}

func validateZKBlockWire(b *zkpool.ZKBlock) error {
	return zkpool.ValidateZKBlockBasic(b)
}

func marshalBinaryFrame(msgType MsgType, ttl uint8, flags uint8, payload []byte) ([]byte, error) {
	total := wireHeaderSz + len(payload)
	if total > MaxFrameBytes {
		return nil, fmt.Errorf("binary frame size %d exceeds limit %d", total, MaxFrameBytes)
	}
	frame := make([]byte, total)
	frame[0] = wireMagic0
	frame[1] = wireMagic1
	frame[2] = wireVersion1
	frame[3] = byte(msgType)
	frame[4] = ttl
	frame[5] = flags
	copy(frame[wireHeaderSz:], payload)
	return frame, nil
}

func (p *peerConn) sendRawFrame(frame []byte) error {
	if len(frame) == 0 || len(frame) > MaxFrameBytes {
		return fmt.Errorf("frame size %d out of bounds [1, %d]", len(frame), MaxFrameBytes)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(frame)))

	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	_ = p.conn.SetWriteDeadline(time.Now().Add(peerWriteDeadline(len(frame))))
	if _, err := p.conn.Write(hdr[:]); err != nil {
		return err
	}
	_, err := p.conn.Write(frame)
	return err
}

func (p *peerConn) sendTyped(msgType MsgType, ttl uint8, v any, counters *wireCounters) error {
	if p.binaryWire {
		payload, flags, err := encodeGobPayload(v)
		if err != nil {
			return err
		}
		frame, err := marshalBinaryFrame(msgType, ttl, flags, payload)
		if err != nil {
			return err
		}
		if err := p.sendRawFrame(frame); err != nil {
			return err
		}
		if counters != nil {
			counters.binarySent.Add(1)
		}
		return nil
	}
	payload, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := p.send(&Envelope{Type: msgType, TTL: ttl, Payload: payload}); err != nil {
		return err
	}
	if counters != nil {
		counters.jsonSent.Add(1)
	}
	return nil
}

// sendEnvelopeFrame sends an already-decoded Envelope using binary framing when the peer
// supports CapBinaryWire (zero JSON re-encoding for binary-to-binary relays!).
func (p *peerConn) sendEnvelopeFrame(env *Envelope, counters *wireCounters) error {
	if p.binaryWire && env.wireFlags != wireFlagJSON {
		frame, err := marshalBinaryFrame(env.Type, env.TTL, env.wireFlags, env.Payload)
		if err != nil {
			return err
		}
		if err := p.sendRawFrame(frame); err != nil {
			return err
		}
		if counters != nil {
			counters.binarySent.Add(1)
		}
		return nil
	}
	if err := p.send(env); err != nil {
		return err
	}
	if counters != nil {
		counters.jsonSent.Add(1)
	}
	return nil
}

// WireStats returns live binary-framing, Compact Block, and HotStuff linear BFT counters.
func (n *Node) WireStats() WireStats {
	n.mu.RLock()
	binPeers, cmpPeers, hsPeers := 0, 0, 0
	for _, p := range n.peers {
		if p.binaryWire {
			binPeers++
		}
		if p.compactBlocks {
			cmpPeers++
		}
		if p.hotstuffLinear {
			hsPeers++
		}
	}
	n.mu.RUnlock()
	return WireStats{
		BinaryWireEnabled:      true,
		CompactBlocksEnabled:   true,
		HotStuffLinearEnabled:  true,
		BinaryPeers:            binPeers,
		CompactPeers:           cmpPeers,
		HotStuffPeers:          hsPeers,
		BinaryFramesSent:       n.wire.binarySent.Load(),
		BinaryFramesRecv:       n.wire.binaryRecv.Load(),
		JSONFramesSent:         n.wire.jsonSent.Load(),
		JSONFramesRecv:         n.wire.jsonRecv.Load(),
		CompactBlocksSent:      n.wire.compactSent.Load(),
		CompactBlockHits:       n.wire.compactHits.Load(),
		CompactBlockMisses:     n.wire.compactMisses.Load(),
		CompactBytesSaved:      n.wire.compactBytesSaved.Load(),
		UnicastVotesSent:       n.wire.unicastVotesSent.Load(),
		BroadcastVotesFallback: n.wire.broadcastVotesFallback.Load(),
		LinearQCsSent:          n.wire.linearQCsSent.Load(),
		LinearQCsRecv:          n.wire.linearQCsRecv.Load(),
	}
}

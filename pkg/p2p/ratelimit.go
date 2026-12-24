package p2p

import (
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

const (
	// Per-message payload size ceilings enforced BEFORE JSON unmarshaling to prevent
	// memory-exhaustion attacks using MaxFrameBytes (64 MiB is reserved for blocks/snapshots).
	MaxZKTxPayloadBytes        = 2 << 20   // 2 MiB (depth-32 1-in/2-out ZK tx JSON is ~250 KiB)
	MaxVotePayloadBytes        = 64 << 10  // 64 KiB (ML-DSA-65/87 vote is ~6 KiB)
	MaxQCPayloadBytes          = 1 << 20   // 1 MiB (up to 150+ ML-DSA-65 votes in one aggregated QC)
	MaxSyncReqPayloadBytes     = 8 << 10   // 8 KiB (carries optional ResumeSnapshotID + HaveChunks)
	MaxPeerAuthPayloadBytes    = 64 << 10  // 64 KiB pre-authentication handshake ceiling
	MaxCompactBlockPayloadBytes = 2 << 20  // 2 MiB (header + QC + 32B tx hashes)
	MaxCompactTxRespPayloadBytes = 16 << 20 // 16 MiB (missing compact block transactions)
	MaxQCVotesPerCert          = 256       // Hard upper bound on votes inside a single ZKQuorumCert

	// MaxInboundPeers bounds total concurrent P2P sockets to resist connection-exhaustion DoS.
	MaxInboundPeers = 128

	// maxSeenEntries caps each gossip deduplication map to prevent unbounded memory growth.
	maxSeenEntries = 65536

	// Misbehavior strike weights.
	StrikeInvalidFrame = 15 // Malformed JSON or oversized payload for message type
	StrikeRateExceeded = 10 // Per-peer rate limit violation
	StrikeInvalidSTARK = 25 // Invalid zk-STARK proof or cryptographic payload forgery (4 strikes = ban)

	// DefaultBanThreshold is the cumulative decayed misbehavior score that triggers disconnect & ban.
	DefaultBanThreshold = 100

	// DefaultBanDuration is how long a misbehaving peer ID (and non-loopback IP) stays banned.
	DefaultBanDuration = 10 * time.Minute

	// DefaultStrikeDecayPerSec decays strikes smoothly (6 strikes/min) so rare honest races never accumulate.
	DefaultStrikeDecayPerSec = 0.1
)

// RateLimitConfig tunes per-peer token-bucket rates and misbehavior scoring.
type RateLimitConfig struct {
	ZKTxRate          float64       // Sustained ZK/legacy tx frames per second per peer
	ZKTxBurst         float64       // Burst allowance for tx frames per peer
	ConsensusRate     float64       // Sustained BFT proposal/vote/block frames per second per peer
	ConsensusBurst    float64       // Burst allowance for consensus frames per peer
	SyncRate          float64       // Sustained sync req/resp frames per second per peer
	SyncBurst         float64       // Burst allowance for sync frames per peer
	BanThreshold      int           // Strike score threshold triggering disconnect + ban
	BanDuration       time.Duration // Duration of temporary peer ban
	StrikeDecayPerSec float64       // Linear strike decay per second
	MaxPeers          int           // Maximum simultaneous peer connections
}

// DefaultRateLimitConfig returns production-safe DoS limits that never throttle honest BFT consensus.
func DefaultRateLimitConfig() RateLimitConfig {
	return RateLimitConfig{
		ZKTxRate:          50.0,
		ZKTxBurst:         120.0,
		ConsensusRate:     300.0,
		ConsensusBurst:    600.0,
		SyncRate:          100.0,
		SyncBurst:         256.0,
		BanThreshold:      DefaultBanThreshold,
		BanDuration:       DefaultBanDuration,
		StrikeDecayPerSec: DefaultStrikeDecayPerSec,
		MaxPeers:          MaxInboundPeers,
	}
}

// GuardStats reports live P2P DoS protection counters for observability (/api/status).
type GuardStats struct {
	BannedPeers       int    `json:"banned_peers"`
	BannedIPs         int    `json:"banned_ips"`
	RateLimitedFrames uint64 `json:"rate_limited_frames"`
	OversizedFrames   uint64 `json:"oversized_frames"`
	InvalidSTARKDrops uint64 `json:"invalid_stark_drops"`
	MisbehaviorBans   uint64 `json:"misbehavior_bans"`
}

type tokenBucket struct {
	tokens float64
	last   time.Time
}

func (b *tokenBucket) allow(rate, burst float64, now time.Time) bool {
	if b.last.IsZero() {
		b.tokens = burst
		b.last = now
	} else {
		elapsed := now.Sub(b.last).Seconds()
		if elapsed > 0 {
			b.tokens += elapsed * rate
			if b.tokens > burst {
				b.tokens = burst
			}
			b.last = now
		}
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens -= 1.0
	return true
}

type peerTrack struct {
	zktx      tokenBucket
	consensus tokenBucket
	sync      tokenBucket
	strikes   float64
	lastDecay time.Time
}

type peerGuard struct {
	mu                sync.Mutex
	cfg               RateLimitConfig
	peers             map[pqcrypto.Hash]*peerTrack
	bannedPeers       map[pqcrypto.Hash]time.Time
	bannedIPs         map[string]time.Time
	rateLimitedFrames uint64
	oversizedFrames   uint64
	invalidSTARKDrops uint64
	misbehaviorBans   uint64
}

func newPeerGuard(cfg RateLimitConfig) *peerGuard {
	return &peerGuard{
		cfg:         cfg,
		peers:       make(map[pqcrypto.Hash]*peerTrack),
		bannedPeers: make(map[pqcrypto.Hash]time.Time),
		bannedIPs:   make(map[string]time.Time),
	}
}

func (g *peerGuard) setConfig(cfg RateLimitConfig) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if cfg.BanThreshold <= 0 {
		cfg.BanThreshold = DefaultBanThreshold
	}
	if cfg.BanDuration <= 0 {
		cfg.BanDuration = DefaultBanDuration
	}
	if cfg.MaxPeers <= 0 {
		cfg.MaxPeers = MaxInboundPeers
	}
	g.cfg = cfg
	// Reset existing peer buckets so new limits take effect immediately.
	g.peers = make(map[pqcrypto.Hash]*peerTrack)
}

func (g *peerGuard) maxPeers() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.cfg.MaxPeers
}

func extractRemoteHost(remoteAddr string) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err != nil {
		return strings.TrimSpace(remoteAddr)
	}
	return host
}

func isLoopbackHost(host string) bool {
	if host == "" || strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func payloadLimitFor(msgType MsgType) int {
	switch msgType {
	case MsgPeerAuth:
		return MaxPeerAuthPayloadBytes
	case MsgZKTxStem, MsgZKTxFluff, MsgTxStem, MsgTxFluff:
		return MaxZKTxPayloadBytes
	case MsgZKBlockVote, MsgZKVoteDirect, MsgPollVote:
		return MaxVotePayloadBytes
	case MsgZKQuorumCert:
		return MaxQCPayloadBytes
	case MsgZKSyncReq:
		return MaxSyncReqPayloadBytes
	case MsgZKCompactBlock, MsgZKCompactProposal:
		return MaxCompactBlockPayloadBytes
	case MsgZKBlockTxReq:
		return MaxCompactTxReqBytes
	case MsgZKBlockTxResp:
		return MaxCompactTxRespPayloadBytes
	case MsgStateOp:
		return zkpool.MaxStateOpPayloadBytes + 1024
	case MsgZKSyncSnapshotChunk:
		return MaxSnapshotChunkPayloadBytes
	case MsgPing, MsgPong:
		return 256
	default:
		return MaxFrameBytes
	}
}

func (g *peerGuard) trackLocked(peerID pqcrypto.Hash, now time.Time) *peerTrack {
	pt, ok := g.peers[peerID]
	if !ok {
		pt = &peerTrack{lastDecay: now}
		g.peers[peerID] = pt
	}
	return pt
}

func (g *peerGuard) addStrikeLocked(peerID pqcrypto.Hash, remoteAddr string, points int, isInvalidSTARK bool, now time.Time) (bool, float64) {
	if isInvalidSTARK {
		g.invalidSTARKDrops++
	}
	if points <= 0 {
		return false, 0
	}
	pt := g.trackLocked(peerID, now)
	if !pt.lastDecay.IsZero() && g.cfg.StrikeDecayPerSec > 0 {
		elapsed := now.Sub(pt.lastDecay).Seconds()
		// Apply decay only after >= 1s of quiet so rapid sub-second attack bursts
		// (e.g., 4 forged zk-STARKs in 1ms) hit exact BanThreshold without float drift.
		if elapsed >= 1.0 {
			pt.strikes -= elapsed * g.cfg.StrikeDecayPerSec
			if pt.strikes < 0 {
				pt.strikes = 0
			}
			pt.lastDecay = now
		}
	}
	pt.strikes += float64(points)
	if pt.strikes >= float64(g.cfg.BanThreshold) {
		until := now.Add(g.cfg.BanDuration)
		g.bannedPeers[peerID] = until
		host := extractRemoteHost(remoteAddr)
		if host != "" && !isLoopbackHost(host) {
			g.bannedIPs[host] = until
		}
		delete(g.peers, peerID)
		g.misbehaviorBans++
		return true, pt.strikes
	}
	return false, pt.strikes
}

func (g *peerGuard) allowFrame(peerID pqcrypto.Hash, remoteAddr string, msgType MsgType, payloadLen int, now time.Time) (allowed bool, banned bool, reason string) {
	g.mu.Lock()
	defer g.mu.Unlock()

	if until, ok := g.bannedPeers[peerID]; ok {
		if now.Before(until) {
			return false, true, "peer is banned"
		}
		delete(g.bannedPeers, peerID)
	}

	if limit := payloadLimitFor(msgType); payloadLen > limit {
		g.oversizedFrames++
		isBanned, _ := g.addStrikeLocked(peerID, remoteAddr, StrikeInvalidFrame, false, now)
		return false, isBanned, "payload exceeds per-message DoS limit"
	}

	pt := g.trackLocked(peerID, now)
	var ok bool
	switch msgType {
	case MsgZKTxStem, MsgZKTxFluff, MsgTxStem, MsgTxFluff:
		ok = pt.zktx.allow(g.cfg.ZKTxRate, g.cfg.ZKTxBurst, now)
	case MsgZKSyncReq, MsgZKSyncResp, MsgZKSyncSnapshotChunk, MsgPing, MsgPong:
		ok = pt.sync.allow(g.cfg.SyncRate, g.cfg.SyncBurst, now)
	default:
		ok = pt.consensus.allow(g.cfg.ConsensusRate, g.cfg.ConsensusBurst, now)
	}
	if !ok {
		g.rateLimitedFrames++
		isBanned, _ := g.addStrikeLocked(peerID, remoteAddr, StrikeRateExceeded, false, now)
		return false, isBanned, "per-peer rate limit exceeded"
	}
	return true, false, ""
}

func (g *peerGuard) recordMisbehavior(peerID pqcrypto.Hash, remoteAddr string, points int, isInvalidSTARK bool, now time.Time) (bool, float64, time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	banned, score := g.addStrikeLocked(peerID, remoteAddr, points, isInvalidSTARK, now)
	return banned, score, g.cfg.BanDuration
}

func (g *peerGuard) isPeerBanned(peerID pqcrypto.Hash, now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	until, ok := g.bannedPeers[peerID]
	if !ok {
		return false
	}
	if now.After(until) {
		delete(g.bannedPeers, peerID)
		return false
	}
	return true
}

func (g *peerGuard) isIPBanned(remoteAddr string, now time.Time) bool {
	host := extractRemoteHost(remoteAddr)
	if host == "" || isLoopbackHost(host) {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	until, ok := g.bannedIPs[host]
	if !ok {
		return false
	}
	if now.After(until) {
		delete(g.bannedIPs, host)
		return false
	}
	return true
}

func (g *peerGuard) stats(now time.Time) GuardStats {
	g.mu.Lock()
	defer g.mu.Unlock()
	for id, until := range g.bannedPeers {
		if now.After(until) {
			delete(g.bannedPeers, id)
		}
	}
	for ip, until := range g.bannedIPs {
		if now.After(until) {
			delete(g.bannedIPs, ip)
		}
	}
	return GuardStats{
		BannedPeers:       len(g.bannedPeers),
		BannedIPs:         len(g.bannedIPs),
		RateLimitedFrames: g.rateLimitedFrames,
		OversizedFrames:   g.oversizedFrames,
		InvalidSTARKDrops: g.invalidSTARKDrops,
		MisbehaviorBans:   g.misbehaviorBans,
	}
}

// SetRateLimitConfig overrides the node's per-peer DoS rate limit and ban policy.
func (n *Node) SetRateLimitConfig(cfg RateLimitConfig) {
	n.guard.setConfig(cfg)
}

// GuardStats returns live P2P DoS protection counters for this node.
func (n *Node) GuardStats() GuardStats {
	return n.guard.stats(time.Now())
}

// IsPeerBanned reports whether peerID is currently banned by the DoS misbehavior guard.
func (n *Node) IsPeerBanned(peerID pqcrypto.Hash) bool {
	return n.guard.isPeerBanned(peerID, time.Now())
}

// RecordPeerMisbehavior adds strikes to peerID and disconnects/bans the peer if it reaches
// BanThreshold. Returns true if the peer was banned.
func (n *Node) RecordPeerMisbehavior(peerID pqcrypto.Hash, strikes int, reason string) bool {
	return n.recordPeerMisbehavior(peerID, strikes, reason, strikes >= StrikeInvalidSTARK)
}

func (n *Node) recordPeerMisbehavior(peerID pqcrypto.Hash, strikes int, reason string, isInvalidSTARK bool) bool {
	if peerID.IsZero() {
		return false
	}
	n.mu.RLock()
	pc := n.peers[peerID]
	var remoteAddr string
	if pc != nil {
		remoteAddr = pc.addr
	}
	n.mu.RUnlock()

	banned, score, banDur := n.guard.recordMisbehavior(peerID, remoteAddr, strikes, isInvalidSTARK, time.Now())
	if banned {
		log.Printf("[p2p] BANNED peer %s (score=%.0f, reason=%s) for %v",
			peerID.Short(), score, reason, banDur)
		n.disconnectPeer(peerID)
	}
	return banned
}

// prunePeer releases idle rate-limit tracking state for a disconnected peer that has zero active
// strikes, and opportunistically sweeps expired strike/ban entries when the table grows beyond 256.
func (g *peerGuard) prunePeer(peerID pqcrypto.Hash, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if pt, ok := g.peers[peerID]; ok && pt.strikes <= 0 {
		delete(g.peers, peerID)
	}
	if len(g.peers) > 256 {
		for id, pt := range g.peers {
			if pt.strikes <= 0 && now.Sub(pt.lastDecay) > 5*time.Minute {
				delete(g.peers, id)
			}
		}
	}
	if len(g.bannedPeers) > 256 {
		for id, until := range g.bannedPeers {
			if now.After(until) {
				delete(g.bannedPeers, id)
			}
		}
	}
	if len(g.bannedIPs) > 256 {
		for ip, until := range g.bannedIPs {
			if now.After(until) {
				delete(g.bannedIPs, ip)
			}
		}
	}
}

func (n *Node) disconnectPeer(peerID pqcrypto.Hash) {
	n.mu.Lock()
	pc, ok := n.peers[peerID]
	if ok {
		delete(n.peers, peerID)
		if pc != nil && !pc.validatorID.IsZero() {
			if cur, exists := n.peersByValidator[pc.validatorID]; exists && cur == pc {
				delete(n.peersByValidator, pc.validatorID)
			}
		}
	}
	n.mu.Unlock()
	if ok && pc != nil {
		pc.closeQueue()
		_ = pc.conn.Close()
		n.notePeerDisconnectedSnapshot(peerID)
	}
}

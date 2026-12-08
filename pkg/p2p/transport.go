// Package p2p implements a lightweight post-quantum TLS 1.3 peer-to-peer transport
// (SecP384r1MLKEM1024 / X25519MLKEM768) with ML-DSA-87 peer identity binding and
// Dandelion++ stem/fluff transaction diffusion to resist IP-to-transaction correlation.
package p2p

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"

	"pqpay/pkg/consensus"
	"pqpay/pkg/ledger"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

const (
	// MaxFrameBytes bounds P2P frames to prevent memory exhaustion DoS (64 MiB for state snapshot sync).
	MaxFrameBytes = 64 << 20

	// MaxSyncBatchBlocks caps blocks per paginated MsgZKSyncResp so long chains never exceed MaxFrameBytes.
	MaxSyncBatchBlocks = 50

	// MaxSyncBatchBytes soft-caps serialized MsgZKSyncResp payloads well under MaxFrameBytes.
	MaxSyncBatchBytes = 4 << 20

	// DefaultStemTTL bounds maximum stem hops before guaranteed fluff transition.
	DefaultStemTTL = 3
)

// MsgType tags length-prefixed wire envelopes.
type MsgType uint8

const (
	MsgPeerAuth      MsgType = 1
	MsgTxStem        MsgType = 2
	MsgTxFluff       MsgType = 3
	MsgBlockProposal MsgType = 4
	MsgPollVote      MsgType = 5
	MsgZKTxStem      MsgType = 6
	MsgZKTxFluff     MsgType = 7
	MsgZKBlock         MsgType = 8
	MsgZKSyncReq           MsgType = 9
	MsgZKSyncResp          MsgType = 10
	MsgZKBlockProposal     MsgType = 11
	MsgZKBlockVote         MsgType = 12
	MsgZKSyncSnapshotChunk MsgType = 13
)

// ZKSyncRequest asks a peer for finalized ZKBlocks strictly above AfterHeight.
type ZKSyncRequest struct {
	AfterHeight uint64 `json:"after_height"`
}

// ZKSyncResponse returns a bounded page of ordered finalized ZKBlocks or a verified state snapshot.
type ZKSyncResponse struct {
	Blocks   []*zkpool.ZKBlock    `json:"blocks,omitempty"`
	HasMore  bool                 `json:"has_more,omitempty"`
	Snapshot *zkpool.PoolSnapshot `json:"snapshot,omitempty"`
}

// Envelope is the top-level framed message sent over PQ-hybrid TLS 1.3 links.
type Envelope struct {
	Type    MsgType         `json:"type"`
	TTL     uint8           `json:"ttl,omitempty"`
	Payload json.RawMessage `json:"payload"`
}

// PeerAuthMessage cryptographically binds a node's ML-DSA-87 identity to the TLS 1.3 channel.
type PeerAuthMessage struct {
	PeerID    pqcrypto.Hash               `json:"peer_id"`
	Validator pqcrypto.Hash               `json:"validator_id"`
	Sig       *pqcrypto.SignatureEnvelope `json:"sig"`
}

// Handlers receives validated network events from connected peers.
type Handlers struct {
	OnTx                func(tx *ledger.Transaction, fromStem bool)
	OnBlock             func(b *ledger.Block)
	OnVote              func(v *consensus.Vote)
	// ValidateZKTx, when non-nil, verifies an incoming ZKTransaction BEFORE it is
	// admitted or relayed via Dandelion++ (preventing invalid-STARK amplification).
	// Returns (admit, penaltyStrikes, reason).
	ValidateZKTx        func(tx *zkpool.ZKTransaction) (admit bool, penalty int, reason string)
	OnZKTx              func(tx *zkpool.ZKTransaction, fromStem bool)
	OnZKBlock           func(b *zkpool.ZKBlock)
	OnZKSyncReq         func(afterHeight uint64) []*zkpool.ZKBlock
	OnZKSyncBatch       func(blocks []*zkpool.ZKBlock, hasMore bool)
	OnZKSyncSnapshotReq func() *zkpool.PoolSnapshot
	OnZKSyncSnapshot    func(snap *zkpool.PoolSnapshot)
	OnZKProposal        func(b *zkpool.ZKBlock)
	OnZKVote            func(v *zkpool.ZKVote)
}

type peerConn struct {
	id          pqcrypto.Hash
	validatorID pqcrypto.Hash
	addr        string
	conn        *tls.Conn
	writeMu     sync.Mutex
	curveID     tls.CurveID
}

func (p *peerConn) send(env *Envelope) error {
	raw, err := json.Marshal(env)
	if err != nil {
		return err
	}
	if len(raw) > MaxFrameBytes {
		return fmt.Errorf("frame size %d exceeds limit %d", len(raw), MaxFrameBytes)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(raw)))

	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	_ = p.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
	if _, err := p.conn.Write(hdr[:]); err != nil {
		return err
	}
	_, err = p.conn.Write(raw)
	return err
}

func readEnvelope(r io.Reader) (*Envelope, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > MaxFrameBytes {
		return nil, fmt.Errorf("invalid frame length: %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	var env Envelope
	if err := json.Unmarshal(buf, &env); err != nil {
		return nil, fmt.Errorf("decode envelope: %w", err)
	}
	return &env, nil
}

// Node is a P2P networking host supporting PQ TLS 1.3 and Dandelion++ diffusion.
type Node struct {
	id           *pqcrypto.Identity
	peerID       pqcrypto.Hash
	validatorID  pqcrypto.Hash
	tlsServerCfg *tls.Config
	tlsClientCfg *tls.Config
	listener     net.Listener
	handlers     Handlers
	guard        *peerGuard
	snapSync     *snapshotSyncState

	mu          sync.RWMutex
	peers       map[pqcrypto.Hash]*peerConn
	seenStem      map[pqcrypto.Hash]struct{}
	seenFluff     map[pqcrypto.Hash]struct{}
	seenBlocks    map[pqcrypto.Hash]struct{}
	seenProposals map[pqcrypto.Hash]struct{}
	seenVotes     map[pqcrypto.Hash]struct{}
	stemPeerID    pqcrypto.Hash
	stemProbPct   int // 0..100 probability of continuing stem phase
	socks5Proxy   string
	socks5All     bool
	closed        bool
	stopCh      chan struct{}
	wg          sync.WaitGroup
}

// NewNode starts listening on listenAddr (e.g. "127.0.0.1:0") using TLS 1.3 with
// post-quantum hybrid ML-KEM key exchange.
func NewNode(id *pqcrypto.Identity, listenAddr string, handlers Handlers) (*Node, error) {
	cert, err := generateEphemeralTLSCert()
	if err != nil {
		return nil, fmt.Errorf("generate TLS cert: %w", err)
	}

	pqCurves := []tls.CurveID{
		tls.SecP384r1MLKEM1024,
		tls.X25519MLKEM768,
	}
	serverCfg := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert},
		CurvePreferences: pqCurves,
	}
	// Peer authentication is enforced via post-quantum ML-DSA-87 handshake bound
	// to TLS ExportKeyingMaterial, so ephemeral self-signed X.509 transport certs
	// skip CA chain checks.
	clientCfg := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
		CurvePreferences:   pqCurves,
	}

	ln, err := tls.Listen("tcp", listenAddr, serverCfg)
	if err != nil {
		return nil, fmt.Errorf("tls listen %s: %w", listenAddr, err)
	}

	n := &Node{
		id:           id,
		peerID:       id.SpendPKHash,
		validatorID:  consensus.ValidatorID(id),
		tlsServerCfg: serverCfg,
		tlsClientCfg: clientCfg,
		listener:      ln,
		handlers:      handlers,
		guard:         newPeerGuard(DefaultRateLimitConfig()),
		snapSync:      newSnapshotSyncState(),
		peers:         make(map[pqcrypto.Hash]*peerConn),
		seenStem:      make(map[pqcrypto.Hash]struct{}),
		seenFluff:     make(map[pqcrypto.Hash]struct{}),
		seenBlocks:    make(map[pqcrypto.Hash]struct{}),
		seenProposals: make(map[pqcrypto.Hash]struct{}),
		seenVotes:     make(map[pqcrypto.Hash]struct{}),
		stemProbPct:  75,
		stopCh:       make(chan struct{}),
	}

	n.wg.Add(1)
	go n.acceptLoop()
	return n, nil
}

// Addr returns the bound TCP address (host:port).
func (n *Node) Addr() string {
	return n.listener.Addr().String()
}

// PeerID returns this node's ML-DSA-87 spend PK hash.
func (n *Node) PeerID() pqcrypto.Hash {
	return n.peerID
}

// PeerCount returns the number of authenticated peers.
func (n *Node) PeerCount() int {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return len(n.peers)
}

// NegotiatedCurves returns the TLS CurveIDs negotiated with currently connected peers.
func (n *Node) NegotiatedCurves() []tls.CurveID {
	n.mu.RLock()
	defer n.mu.RUnlock()
	out := make([]tls.CurveID, 0, len(n.peers))
	for _, p := range n.peers {
		out = append(out, p.curveID)
	}
	return out
}

// SetSOCKS5Proxy configures an optional RFC 1928 SOCKS5 proxy (such as Tor on 127.0.0.1:9050).
// When set, all .onion peers automatically dial through the proxy; if routeAll is true,
// every outbound P2P peer connection (including clearnet IPs/hostnames) routes through it.
func (n *Node) SetSOCKS5Proxy(proxyAddr string, routeAll bool) {
	n.mu.Lock()
	n.socks5Proxy = strings.TrimSpace(proxyAddr)
	n.socks5All = routeAll
	n.mu.Unlock()
}

// Connect dials a remote peer over PQ TLS 1.3 (directly or via Tor SOCKS5 for .onion / --tor-all)
// and performs ML-DSA-87 mutual auth.
func (n *Node) Connect(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid peer address %s: %w", addr, err)
	}
	n.mu.RLock()
	proxyAddr := n.socks5Proxy
	routeAll := n.socks5All
	n.mu.RUnlock()

	onion := isOnionHost(host)
	if onion && proxyAddr == "" {
		return fmt.Errorf("cannot dial .onion peer %s without --tor-proxy (e.g. 127.0.0.1:9050)", addr)
	}

	var conn *tls.Conn
	if proxyAddr != "" && (onion || routeAll) {
		rawConn, err := dialSOCKS5(proxyAddr, addr, 15*time.Second)
		if err != nil {
			return fmt.Errorf("socks5 dial %s: %w", addr, err)
		}
		tc := tls.Client(rawConn, n.tlsClientCfg.Clone())
		_ = tc.SetDeadline(time.Now().Add(15 * time.Second))
		if err := tc.Handshake(); err != nil {
			_ = tc.Close()
			return fmt.Errorf("tls handshake over socks5 %s: %w", addr, err)
		}
		_ = tc.SetDeadline(time.Time{})
		conn = tc
	} else {
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, n.tlsClientCfg)
		if err != nil {
			return fmt.Errorf("tls dial %s: %w", addr, err)
		}
	}
	return n.handshakeAndRegister(conn, addr)
}

func (n *Node) acceptLoop() {
	defer n.wg.Done()
	for {
		rawConn, err := n.listener.Accept()
		if err != nil {
			select {
			case <-n.stopCh:
				return
			default:
				continue
			}
		}
		tc, ok := rawConn.(*tls.Conn)
		if !ok {
			_ = rawConn.Close()
			continue
		}
		if n.guard.isIPBanned(rawConn.RemoteAddr().String(), time.Now()) || n.PeerCount() >= n.guard.maxPeers() {
			_ = rawConn.Close()
			continue
		}
		n.wg.Add(1)
		go func(c *tls.Conn) {
			defer n.wg.Done()
			if err := c.Handshake(); err != nil {
				_ = c.Close()
				return
			}
			_ = n.handshakeAndRegister(c, c.RemoteAddr().String())
		}(tc)
	}
}

func (n *Node) handshakeAndRegister(conn *tls.Conn, remoteAddr string) error {
	state := conn.ConnectionState()
	ekm, err := state.ExportKeyingMaterial("pqpay.peer.binding.v1", nil, 32)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("export TLS keying material: %w", err)
	}

	// Sign channel binding + our PeerID + ValidatorID with ML-DSA-87.
	authDigest := pqcrypto.HashDomain("pqpay.peer.auth.v1", ekm, n.peerID[:], n.validatorID[:])
	sig, err := pqcrypto.SignMessage(n.id.SpendKey, pqcrypto.CtxPeerAuth, authDigest[:])
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("sign peer auth: %w", err)
	}
	authPayload, err := json.Marshal(&PeerAuthMessage{
		PeerID:    n.peerID,
		Validator: n.validatorID,
		Sig:       sig,
	})
	if err != nil {
		_ = conn.Close()
		return err
	}

	pc := &peerConn{
		addr:    remoteAddr,
		conn:    conn,
		curveID: state.CurveID,
	}

	// Exchange PeerAuth concurrently so neither side deadlocks on socket buffers.
	sendErrCh := make(chan error, 1)
	go func() {
		sendErrCh <- pc.send(&Envelope{Type: MsgPeerAuth, Payload: authPayload})
	}()

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	env, err := readEnvelope(conn)
	sendErr := <-sendErrCh
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("read peer auth: %w", err)
	}
	if sendErr != nil {
		_ = conn.Close()
		return fmt.Errorf("send peer auth: %w", sendErr)
	}
	if env.Type != MsgPeerAuth {
		_ = conn.Close()
		return errors.New("expected MsgPeerAuth during handshake")
	}

	var remoteAuth PeerAuthMessage
	if err := json.Unmarshal(env.Payload, &remoteAuth); err != nil {
		_ = conn.Close()
		return fmt.Errorf("decode peer auth: %w", err)
	}
	if remoteAuth.PeerID == n.peerID {
		_ = conn.Close()
		return errors.New("refusing self-connection")
	}
	if n.guard.isPeerBanned(remoteAuth.PeerID, time.Now()) {
		_ = conn.Close()
		return errors.New("peer is temporarily banned for misbehavior")
	}
	if remoteAuth.Sig == nil || pqcrypto.PubKeyHash(remoteAuth.Sig) != remoteAuth.PeerID {
		_ = conn.Close()
		return errors.New("peer auth pubkey hash mismatch")
	}
	expectedDigest := pqcrypto.HashDomain("pqpay.peer.auth.v1", ekm, remoteAuth.PeerID[:], remoteAuth.Validator[:])
	if err := pqcrypto.VerifyMessage(remoteAuth.Sig, pqcrypto.CtxPeerAuth, expectedDigest[:]); err != nil {
		_ = conn.Close()
		return fmt.Errorf("peer ML-DSA-87 auth failed: %w", err)
	}

	pc.id = remoteAuth.PeerID
	pc.validatorID = remoteAuth.Validator
	_ = conn.SetReadDeadline(time.Time{})

	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		_ = conn.Close()
		return errors.New("node closed")
	}
	if existing, dup := n.peers[pc.id]; dup {
		n.mu.Unlock()
		_ = conn.Close()
		_ = existing
		return nil
	}
	if len(n.peers) >= n.guard.maxPeers() {
		n.mu.Unlock()
		_ = conn.Close()
		return errors.New("max peer connections reached")
	}
	n.peers[pc.id] = pc
	n.mu.Unlock()

	n.wg.Add(1)
	go n.readLoop(pc)
	return nil
}

func (n *Node) readLoop(pc *peerConn) {
	defer n.wg.Done()
	defer func() {
		n.mu.Lock()
		if cur, ok := n.peers[pc.id]; ok && cur == pc {
			delete(n.peers, pc.id)
		}
		n.mu.Unlock()
		_ = pc.conn.Close()
	}()

	for {
		env, err := readEnvelope(pc.conn)
		if err != nil {
			return
		}
		allowed, banned, reason := n.guard.allowFrame(pc.id, pc.addr, env.Type, len(env.Payload), time.Now())
		if !allowed {
			if banned {
				log.Printf("[p2p] BANNED peer %s (%s)", pc.id.Short(), reason)
				return
			}
			continue
		}
		n.handleEnvelope(pc.id, env)
	}
}

func (n *Node) handleEnvelope(from pqcrypto.Hash, env *Envelope) {
	switch env.Type {
	case MsgTxStem:
		var tx ledger.Transaction
		if err := json.Unmarshal(env.Payload, &tx); err != nil {
			return
		}
		txID := tx.ID()
		firstStem, alreadyFluffed := n.recordStem(txID)
		if alreadyFluffed {
			return
		}
		if !firstStem {
			// Stem cycle detected: immediately transition to Fluff phase so the tx
			// cannot be blackholed in a loop.
			if n.markFluffSeen(txID) {
				n.broadcastExcept(pqcrypto.Hash{}, &Envelope{Type: MsgTxFluff, Payload: env.Payload})
			}
			return
		}
		if n.handlers.OnTx != nil {
			n.handlers.OnTx(&tx, true)
		}
		// Dandelion++ stem decision: continue stem with probability stemProbPct if TTL > 1.
		if env.TTL > 1 && n.shouldContinueStem() {
			if next := n.pickStemPeer(from); next != nil {
				_ = next.send(&Envelope{Type: MsgTxStem, TTL: env.TTL - 1, Payload: env.Payload})
				return
			}
		}
		// Transition to Fluff phase (broadcast to all peers so entire mesh receives it).
		if n.markFluffSeen(txID) {
			n.broadcastExcept(pqcrypto.Hash{}, &Envelope{Type: MsgTxFluff, Payload: env.Payload})
		}

	case MsgTxFluff:
		var tx ledger.Transaction
		if err := json.Unmarshal(env.Payload, &tx); err != nil {
			return
		}
		txID := tx.ID()
		firstFluff, firstOverall := n.recordFluff(txID)
		if !firstFluff {
			return
		}
		if firstOverall && n.handlers.OnTx != nil {
			n.handlers.OnTx(&tx, false)
		}
		n.broadcastExcept(from, env)

	case MsgBlockProposal:
		var b ledger.Block
		if err := json.Unmarshal(env.Payload, &b); err != nil {
			return
		}
		if !n.markBlockSeen(b.Hash()) {
			return
		}
		if n.handlers.OnBlock != nil {
			n.handlers.OnBlock(&b)
		}
		n.broadcastExcept(from, env)

	case MsgPollVote:
		var v consensus.Vote
		if err := json.Unmarshal(env.Payload, &v); err != nil {
			return
		}
		if n.handlers.OnVote != nil {
			n.handlers.OnVote(&v)
		}

	case MsgZKTxStem:
		var tx zkpool.ZKTransaction
		if err := json.Unmarshal(env.Payload, &tx); err != nil {
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "malformed MsgZKTxStem payload", false)
			return
		}
		txID := pqcrypto.Hash(tx.SigHash())
		alreadyStem, alreadyFluffed := n.peekTxSeen(txID)
		if alreadyFluffed {
			return
		}
		if alreadyStem {
			if n.markFluffSeen(txID) {
				n.broadcastExcept(pqcrypto.Hash{}, &Envelope{Type: MsgZKTxFluff, Payload: env.Payload})
			}
			return
		}
		if n.handlers.ValidateZKTx != nil {
			admit, penalty, reason := n.handlers.ValidateZKTx(&tx)
			if penalty > 0 {
				n.recordPeerMisbehavior(from, penalty, reason, penalty >= StrikeInvalidSTARK)
			}
			if !admit {
				return
			}
		}
		firstStem, fluffedNow := n.recordStem(txID)
		if fluffedNow || !firstStem {
			return
		}
		if n.handlers.OnZKTx != nil {
			n.handlers.OnZKTx(&tx, true)
		}
		if env.TTL > 1 && n.shouldContinueStem() {
			if next := n.pickStemPeer(from); next != nil {
				_ = next.send(&Envelope{Type: MsgZKTxStem, TTL: env.TTL - 1, Payload: env.Payload})
				return
			}
		}
		if n.markFluffSeen(txID) {
			n.broadcastExcept(pqcrypto.Hash{}, &Envelope{Type: MsgZKTxFluff, Payload: env.Payload})
		}

	case MsgZKTxFluff:
		var tx zkpool.ZKTransaction
		if err := json.Unmarshal(env.Payload, &tx); err != nil {
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "malformed MsgZKTxFluff payload", false)
			return
		}
		txID := pqcrypto.Hash(tx.SigHash())
		alreadyStem, alreadyFluffed := n.peekTxSeen(txID)
		if alreadyFluffed {
			return
		}
		if !alreadyStem && n.handlers.ValidateZKTx != nil {
			admit, penalty, reason := n.handlers.ValidateZKTx(&tx)
			if penalty > 0 {
				n.recordPeerMisbehavior(from, penalty, reason, penalty >= StrikeInvalidSTARK)
			}
			if !admit {
				return
			}
		}
		firstFluff, firstOverall := n.recordFluff(txID)
		if !firstFluff {
			return
		}
		if firstOverall && n.handlers.OnZKTx != nil {
			n.handlers.OnZKTx(&tx, false)
		}
		n.broadcastExcept(from, env)

	case MsgZKBlock:
		var b zkpool.ZKBlock
		if err := json.Unmarshal(env.Payload, &b); err != nil {
			return
		}
		if !n.markBlockSeen(b.HeaderDigest()) {
			return
		}
		if n.handlers.OnZKBlock != nil {
			n.handlers.OnZKBlock(&b)
		}
		n.broadcastExcept(from, env)

	case MsgZKSyncReq:
		var req ZKSyncRequest
		if err := json.Unmarshal(env.Payload, &req); err != nil || n.handlers.OnZKSyncReq == nil {
			return
		}
		blocks := n.handlers.OnZKSyncReq(req.AfterHeight)
		if len(blocks) == 0 {
			return
		}
		// If earliest retained block is ahead of the requester's next needed height (pruned history),
		// stream a gzip-compressed, bounded-chunk state snapshot so arbitrarily large chains fast-sync
		// cleanly over PQ TLS 1.3 and Tor without ever hitting MaxFrameBytes.
		if blocks[0].Height > req.AfterHeight+1 && n.handlers.OnZKSyncSnapshotReq != nil {
			n.mu.RLock()
			pc := n.peers[from]
			n.mu.RUnlock()
			if pc != nil {
				if snap := n.handlers.OnZKSyncSnapshotReq(); snap != nil {
					n.startChunkedSnapshotSend(pc, snap)
				}
			}
			return
		}
		var respPayload []byte
		var err error
		limit := len(blocks)
		if limit > MaxSyncBatchBlocks {
			limit = MaxSyncBatchBlocks
		}
		for limit >= 1 {
			respPayload, err = json.Marshal(&ZKSyncResponse{
				Blocks:  blocks[:limit],
				HasMore: limit < len(blocks),
			})
			if err == nil && (len(respPayload) <= MaxSyncBatchBytes || limit == 1) {
				break
			}
			limit /= 2
		}
		if err != nil || len(respPayload) == 0 {
			return
		}
		n.mu.RLock()
		pc := n.peers[from]
		n.mu.RUnlock()
		if pc != nil {
			if err := pc.send(&Envelope{Type: MsgZKSyncResp, Payload: respPayload}); err != nil {
				log.Printf("[p2p] Failed to send sync batch to peer %s: %v", pc.id.Short(), err)
			}
		}

	case MsgZKSyncSnapshotChunk:
		n.handleSnapshotChunk(from, env.Payload)

	case MsgZKSyncResp:
		var resp ZKSyncResponse
		if err := json.Unmarshal(env.Payload, &resp); err != nil {
			return
		}
		if resp.Snapshot != nil && n.handlers.OnZKSyncSnapshot != nil {
			for _, b := range resp.Snapshot.RecentBlocks {
				if b != nil {
					n.markBlockSeen(b.HeaderDigest())
				}
			}
			n.handlers.OnZKSyncSnapshot(resp.Snapshot)
			return
		}
		for _, b := range resp.Blocks {
			if b != nil {
				n.markBlockSeen(b.HeaderDigest())
			}
		}
		if n.handlers.OnZKSyncBatch != nil {
			n.handlers.OnZKSyncBatch(resp.Blocks, resp.HasMore)
			return
		}
		if n.handlers.OnZKBlock == nil {
			return
		}
		for _, b := range resp.Blocks {
			if b != nil {
				n.handlers.OnZKBlock(b)
			}
		}

	case MsgZKBlockProposal:
		var b zkpool.ZKBlock
		if err := json.Unmarshal(env.Payload, &b); err != nil {
			return
		}
		// Always deliver to local BFT handler (supports locked-block re-broadcast after catch-up),
		// while still deduplicating gossip re-forwarding to prevent broadcast storms.
		if n.handlers.OnZKProposal != nil {
			n.handlers.OnZKProposal(&b)
		}
		if n.markProposalSeen(b.HeaderDigest()) {
			n.broadcastExcept(from, env)
		}

	case MsgZKBlockVote:
		var v zkpool.ZKVote
		if err := json.Unmarshal(env.Payload, &v); err != nil {
			return
		}
		if n.handlers.OnZKVote != nil {
			n.handlers.OnZKVote(&v)
		}
		if n.markVoteSeen(v.VoteDigest()) {
			n.broadcastExcept(from, env)
		}
	}
}

// SubmitZKTxDandelion originates a Phase 2 ZK-STARK transaction via Dandelion++ stem routing.
func (n *Node) SubmitZKTxDandelion(tx *zkpool.ZKTransaction) error {
	payload, err := json.Marshal(tx)
	if err != nil {
		return err
	}
	n.recordStem(pqcrypto.Hash(tx.SigHash()))
	if stem := n.pickStemPeer(pqcrypto.Hash{}); stem != nil {
		return stem.send(&Envelope{
			Type:    MsgZKTxStem,
			TTL:     DefaultStemTTL,
			Payload: payload,
		})
	}
	return nil
}

// BroadcastZKBlock gossips a finalized Phase 2 ZKBlock to all connected peers.
func (n *Node) BroadcastZKBlock(b *zkpool.ZKBlock) error {
	payload, err := json.Marshal(b)
	if err != nil {
		return err
	}
	n.markBlockSeen(b.HeaderDigest())
	n.broadcastExcept(pqcrypto.Hash{}, &Envelope{
		Type:    MsgZKBlock,
		Payload: payload,
	})
	return nil
}

// BroadcastZKProposal gossips a candidate ZKBlock proposal to peers for ML-DSA-65 BFT voting.
func (n *Node) BroadcastZKProposal(b *zkpool.ZKBlock) error {
	payload, err := json.Marshal(b)
	if err != nil {
		return err
	}
	n.markProposalSeen(b.HeaderDigest())
	n.broadcastExcept(pqcrypto.Hash{}, &Envelope{
		Type:    MsgZKBlockProposal,
		Payload: payload,
	})
	return nil
}

// BroadcastZKVote gossips an ML-DSA-65 validator finality vote to all connected peers.
func (n *Node) BroadcastZKVote(v *zkpool.ZKVote) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return err
	}
	n.markVoteSeen(v.VoteDigest())
	n.broadcastExcept(pqcrypto.Hash{}, &Envelope{
		Type:    MsgZKBlockVote,
		Payload: payload,
	})
	return nil
}

// RequestZKSync asks connected peers for any finalized ZKBlocks above afterHeight.
// It suppresses redundant broadcasts while a chunked snapshot transfer or rebuild is actively underway.
func (n *Node) RequestZKSync(afterHeight uint64) error {
	if n.snapshotSyncBusy() {
		return nil
	}
	payload, err := json.Marshal(&ZKSyncRequest{AfterHeight: afterHeight})
	if err != nil {
		return err
	}
	n.broadcastExcept(pqcrypto.Hash{}, &Envelope{
		Type:    MsgZKSyncReq,
		Payload: payload,
	})
	return nil
}

// PeerAddrs returns currently connected peer network addresses.
func (n *Node) PeerAddrs() []string {
	n.mu.RLock()
	defer n.mu.RUnlock()
	out := make([]string, 0, len(n.peers))
	for _, p := range n.peers {
		out = append(out, p.addr)
	}
	return out
}

// SubmitTxDandelion originates a local transaction via Dandelion++ stem phase
// (single outbound peer) rather than immediately broadcasting from the sender's IP.
func (n *Node) SubmitTxDandelion(tx *ledger.Transaction) error {
	payload, err := json.Marshal(tx)
	if err != nil {
		return err
	}
	n.recordStem(tx.ID())
	if stem := n.pickStemPeer(pqcrypto.Hash{}); stem != nil {
		return stem.send(&Envelope{
			Type:    MsgTxStem,
			TTL:     DefaultStemTTL,
			Payload: payload,
		})
	}
	return nil
}

// BroadcastBlock gossips a candidate block to all connected peers.
func (n *Node) BroadcastBlock(b *ledger.Block) error {
	payload, err := json.Marshal(b)
	if err != nil {
		return err
	}
	n.markBlockSeen(b.Hash())
	n.broadcastExcept(pqcrypto.Hash{}, &Envelope{
		Type:    MsgBlockProposal,
		Payload: payload,
	})
	return nil
}

// BroadcastVote sends a signed Snowman vote to connected peers (or sampled peers).
func (n *Node) BroadcastVote(v *consensus.Vote) error {
	payload, err := json.Marshal(v)
	if err != nil {
		return err
	}
	n.broadcastExcept(pqcrypto.Hash{}, &Envelope{
		Type:    MsgPollVote,
		Payload: payload,
	})
	return nil
}

func (n *Node) broadcastExcept(exclude pqcrypto.Hash, env *Envelope) {
	n.mu.RLock()
	targets := make([]*peerConn, 0, len(n.peers))
	for id, p := range n.peers {
		if id != exclude {
			targets = append(targets, p)
		}
	}
	n.mu.RUnlock()

	for _, p := range targets {
		_ = p.send(env)
	}
}

func (n *Node) pickStemPeer(exclude pqcrypto.Hash) *peerConn {
	n.mu.Lock()
	defer n.mu.Unlock()

	// Reuse current epoch's stem relay if connected and distinct from sender.
	if !n.stemPeerID.IsZero() && n.stemPeerID != exclude {
		if p, ok := n.peers[n.stemPeerID]; ok {
			return p
		}
	}
	candidates := make([]*peerConn, 0, len(n.peers))
	for id, p := range n.peers {
		if id != exclude {
			candidates = append(candidates, p)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	idxBig, err := rand.Int(rand.Reader, big.NewInt(int64(len(candidates))))
	if err != nil {
		return candidates[0]
	}
	chosen := candidates[idxBig.Int64()]
	n.stemPeerID = chosen.id
	return chosen
}

func (n *Node) shouldContinueStem() bool {
	r, err := rand.Int(rand.Reader, big.NewInt(100))
	if err != nil {
		return false
	}
	return int(r.Int64()) < n.stemProbPct
}

func (n *Node) peekTxSeen(id pqcrypto.Hash) (seenStem bool, seenFluff bool) {
	n.mu.RLock()
	defer n.mu.RUnlock()
	_, seenStem = n.seenStem[id]
	_, seenFluff = n.seenFluff[id]
	return seenStem, seenFluff
}

func (n *Node) recordStem(id pqcrypto.Hash) (firstStem bool, alreadyFluffed bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, ok := n.seenFluff[id]; ok {
		return false, true
	}
	if _, ok := n.seenStem[id]; ok {
		return false, false
	}
	if len(n.seenStem) >= maxSeenEntries {
		n.seenStem = make(map[pqcrypto.Hash]struct{})
	}
	n.seenStem[id] = struct{}{}
	return true, false
}

func (n *Node) markFluffSeen(id pqcrypto.Hash) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, ok := n.seenFluff[id]; ok {
		return false
	}
	if len(n.seenFluff) >= maxSeenEntries {
		n.seenFluff = make(map[pqcrypto.Hash]struct{})
	}
	n.seenFluff[id] = struct{}{}
	return true
}

func (n *Node) recordFluff(id pqcrypto.Hash) (firstFluff bool, firstOverall bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, ok := n.seenFluff[id]; ok {
		return false, false
	}
	if len(n.seenFluff) >= maxSeenEntries {
		n.seenFluff = make(map[pqcrypto.Hash]struct{})
	}
	n.seenFluff[id] = struct{}{}
	_, wasStem := n.seenStem[id]
	return true, !wasStem
}

func (n *Node) markBlockSeen(id pqcrypto.Hash) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, ok := n.seenBlocks[id]; ok {
		return false
	}
	if len(n.seenBlocks) >= maxSeenEntries {
		n.seenBlocks = make(map[pqcrypto.Hash]struct{})
	}
	n.seenBlocks[id] = struct{}{}
	return true
}

func (n *Node) markProposalSeen(id pqcrypto.Hash) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, ok := n.seenProposals[id]; ok {
		return false
	}
	if len(n.seenProposals) >= maxSeenEntries {
		n.seenProposals = make(map[pqcrypto.Hash]struct{})
	}
	n.seenProposals[id] = struct{}{}
	return true
}

func (n *Node) markVoteSeen(id pqcrypto.Hash) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, ok := n.seenVotes[id]; ok {
		return false
	}
	if len(n.seenVotes) >= maxSeenEntries {
		n.seenVotes = make(map[pqcrypto.Hash]struct{})
	}
	n.seenVotes[id] = struct{}{}
	return true
}

// Close shuts down the listener and all active peer connections cleanly.
func (n *Node) Close() error {
	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		return nil
	}
	n.closed = true
	close(n.stopCh)
	peers := make([]*peerConn, 0, len(n.peers))
	for _, p := range n.peers {
		peers = append(peers, p)
	}
	n.peers = make(map[pqcrypto.Hash]*peerConn)
	n.mu.Unlock()

	err := n.listener.Close()
	for _, p := range peers {
		_ = p.conn.Close()
	}
	n.wg.Wait()
	return err
}

func generateEphemeralTLSCert() (tls.Certificate, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "pqpay-node"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, nil
}

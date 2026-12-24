// Package p2p implements a lightweight post-quantum TLS 1.3 peer-to-peer transport
// (SecP384r1MLKEM1024 / X25519MLKEM768) with ML-DSA-87 peer identity binding and
// Dandelion++ stem/fluff transaction diffusion to resist IP-to-transaction correlation.
package p2p

import (
	"bytes"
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
	"sync/atomic"
	"time"

	"pqpay/pkg/buildinfo"
	"pqpay/pkg/consensus"
	"pqpay/pkg/ledger"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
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
	MsgZKCompactProposal   MsgType = 14
	MsgZKCompactBlock      MsgType = 15
	MsgZKBlockTxReq        MsgType = 16
	MsgZKBlockTxResp       MsgType = 17
	MsgStateOp             MsgType = 18
	MsgZKVoteDirect        MsgType = 19 // Phase 10.1 HotStuff O(N) unicast vote -> round leader (no mesh re-gossip!)
	MsgZKQuorumCert        MsgType = 20 // Phase 10.1 HotStuff O(N) leader-aggregated PolkaQC / CommitQC fan-out
	MsgPing                MsgType = 21 // Keepalive ping for Tor/WAN idle circuit liveness
	MsgPong                MsgType = 22 // Keepalive pong refreshing idle read deadline

	DefaultKeepaliveInterval = 30 * time.Second
	DefaultIdleReadTimeout   = 95 * time.Second
)

// ZKSyncRequest asks a peer for finalized ZKBlocks strictly above AfterHeight,
// optionally resuming an interrupted chunked state snapshot via HaveChunksBitmap (or legacy HaveChunks).
type ZKSyncRequest struct {
	AfterHeight      uint64        `json:"after_height"`
	ResumeSnapshotID pqcrypto.Hash `json:"resume_snapshot_id,omitempty"`
	HaveChunks       []uint32      `json:"have_chunks,omitempty"`
	HaveChunksBitmap []byte        `json:"have_chunks_bitmap,omitempty"`
}

// ZKSyncResponse returns a bounded page of ordered finalized ZKBlocks or a verified state snapshot.
type ZKSyncResponse struct {
	Blocks   []*zkpool.ZKBlock    `json:"blocks,omitempty"`
	HasMore  bool                 `json:"has_more,omitempty"`
	Snapshot *zkpool.PoolSnapshot `json:"snapshot,omitempty"`
}

// Envelope is the top-level framed message sent over PQ-hybrid TLS 1.3 links.
type Envelope struct {
	Type      MsgType         `json:"type"`
	TTL       uint8           `json:"ttl,omitempty"`
	Payload   json.RawMessage `json:"payload"`
	wireFlags uint8           // unexported: 0=JSON, 1=gob, 2=gzip+gob
}

// PeerAuthMessage cryptographically binds a node's ML-DSA-87 peer identity and ML-DSA-65
// validator identity to the PQ TLS 1.3 channel (preventing HotStuff validator-ID spoofing).
type PeerAuthMessage struct {
	PeerID          pqcrypto.Hash               `json:"peer_id"`
	Validator       pqcrypto.Hash               `json:"validator_id"`
	Sig             *pqcrypto.SignatureEnvelope `json:"sig"`
	ValidatorSig    *pqcrypto.SignatureEnvelope `json:"validator_sig,omitempty"`
	Capabilities    uint32                      `json:"caps,omitempty"`
	SoftwareVersion string                      `json:"software_version,omitempty"`
	ChainID         string                      `json:"chain_id,omitempty"`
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
	// LookupZKTx looks up a cached ZKTransaction by SigHash for BIP-152 Compact Block reconstruction.
	LookupZKTx          func(sigHash pqcrypto.Hash) *zkpool.ZKTransaction
	OnZKTx              func(tx *zkpool.ZKTransaction, fromStem bool)
	// ValidateZKBlock, when non-nil, verifies an incoming ZKBlock (QC, AppStateRoot, StateOps,
	// apply) BEFORE markBlockSeen or relay so forged blocks cannot shadow valid HeaderDigests.
	ValidateZKBlock     func(b *zkpool.ZKBlock) (valid bool, relay bool)
	OnZKBlock           func(b *zkpool.ZKBlock)
	OnZKSyncReq         func(afterHeight uint64) []*zkpool.ZKBlock
	OnZKSyncBatch       func(blocks []*zkpool.ZKBlock, hasMore bool)
	OnZKSyncSnapshotReq func() *zkpool.PoolSnapshot
	OnZKSyncSnapshot    func(snap *zkpool.PoolSnapshot)
	// ValidateZKProposal, when non-nil, validates an incoming BFT proposal BEFORE marking seen or relaying.
	ValidateZKProposal  func(b *zkpool.ZKBlock) (valid bool, relay bool)
	OnZKProposal        func(b *zkpool.ZKBlock)
	OnZKVote            func(v *zkpool.ZKVote)
	// OnZKQuorumCert verifies and processes a HotStuff O(N) leader-aggregated QC.
	// Returns valid=false for cryptographically forged QCs (triggers misbehavior strike & blocks relay);
	// relay=true when the QC is active and may be forwarded if TTL > 0 (partial-mesh / Tor hops).
	OnZKQuorumCert      func(qc *zkpool.ZKQuorumCert) (valid bool, relay bool)
	// OnStateOp validates & admits an ML-DSA-signed consensus state op (e.g., staking registration/delegation).
	// Return true to relay across the PQ TLS 1.3 mesh.
	OnStateOp           func(op zkpool.StateOp) bool
}

type peerConn struct {
	id              pqcrypto.Hash
	validatorID     pqcrypto.Hash
	addr            string
	aliases         []string
	conn            *tls.Conn
	writeMu         sync.Mutex
	sendCh          chan []byte
	closeCh         chan struct{}
	closeOnce       sync.Once
	curveID         tls.CurveID
	binaryWire      bool
	compactBlocks   bool
	hotstuffLinear  bool
	softwareVersion string
	outbound        bool
	connectedAt     time.Time
}

const (
	peerSendQueueSize    = 128
	maxPendingHandshakes = 32
	peerHandshakeTimeout = 10 * time.Second
)

func (p *peerConn) closeQueue() {
	if p.closeCh != nil {
		p.closeOnce.Do(func() { close(p.closeCh) })
	}
}

func (p *peerConn) enqueueFrame(frame []byte) error {
	pkt := make([]byte, 4+len(frame))
	binary.BigEndian.PutUint32(pkt[:4], uint32(len(frame)))
	copy(pkt[4:], frame)
	if p.sendCh == nil {
		p.writeMu.Lock()
		defer p.writeMu.Unlock()
		_ = p.conn.SetWriteDeadline(time.Now().Add(peerWriteDeadline(len(frame))))
		_, err := p.conn.Write(pkt)
		return err
	}
	select {
	case <-p.closeCh:
		return errors.New("peer closed")
	case p.sendCh <- pkt:
		return nil
	default:
		p.closeQueue()
		_ = p.conn.Close()
		return errors.New("peer outbound queue full")
	}
}

func (n *Node) writeLoop(pc *peerConn) {
	defer n.wg.Done()
	for {
		select {
		case <-pc.closeCh:
			return
		case pkt := <-pc.sendCh:
			pc.writeMu.Lock()
			_ = pc.conn.SetWriteDeadline(time.Now().Add(peerWriteDeadline(len(pkt))))
			_, err := pc.conn.Write(pkt)
			pc.writeMu.Unlock()
			if err != nil {
				pc.closeQueue()
				_ = pc.conn.Close()
				return
			}
		}
	}
}

const maxPeerAliases = 8

func (p *peerConn) addAlias(addr string) {
	if addr == "" || addr == p.addr {
		return
	}
	for _, existing := range p.aliases {
		if existing == addr {
			return
		}
	}
	if len(p.aliases) >= maxPeerAliases {
		return
	}
	p.aliases = append(p.aliases, addr)
}

func peerWriteDeadline(payloadBytes int) time.Duration {
	if payloadBytes <= 64*1024 {
		return 5 * time.Second
	}
	return 15 * time.Second
}

func (p *peerConn) send(env *Envelope) error {
	raw, err := json.Marshal(env)
	if err != nil {
		return err
	}
	if len(raw) > MaxFrameBytes {
		return fmt.Errorf("frame size %d exceeds limit %d", len(raw), MaxFrameBytes)
	}
	return p.enqueueFrame(raw)
}

type oversizedFrameError struct {
	msgType MsgType
	size    int
	limit   int
}

func (e oversizedFrameError) Error() string {
	return fmt.Sprintf("oversized frame for msgType=%d: %d > %d", e.msgType, e.size, e.limit)
}

func readEnvelope(r io.Reader) (*Envelope, error) {
	return readEnvelopeMax(r, MaxFrameBytes)
}

func readEnvelopeMax(r io.Reader, maxBytes int) (*Envelope, error) {
	if maxBytes <= 0 || maxBytes > MaxFrameBytes {
		maxBytes = MaxFrameBytes
	}
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || int(n) > maxBytes {
		return nil, fmt.Errorf("invalid frame length: %d (max %d)", n, maxBytes)
	}
	// Pre-allocation binary header check: enforce per-message payloadLimitFor BEFORE allocating n bytes.
	if int(n) >= wireHeaderSz {
		var prefix [wireHeaderSz]byte
		if _, err := io.ReadFull(r, prefix[:]); err != nil {
			return nil, err
		}
		if prefix[0] == wireMagic0 && prefix[1] == wireMagic1 && prefix[2] == wireVersion1 {
			mt := MsgType(prefix[3])
			payloadLen := int(n) - wireHeaderSz
			if limit := payloadLimitFor(mt); payloadLen > limit {
				return nil, oversizedFrameError{msgType: mt, size: payloadLen, limit: limit}
			}
			payload := make([]byte, payloadLen)
			if _, err := io.ReadFull(r, payload); err != nil {
				return nil, err
			}
			return &Envelope{
				Type:      mt,
				TTL:       prefix[4],
				wireFlags: prefix[5],
				Payload:   payload,
			}, nil
		}
		// Pre-allocation guard for large JSON envelopes: reject non-QP non-JSON oversized frames
		// even if prefixed with JSON whitespace (R8-P2-3), and sniff `"type"` within the first 128 bytes.
		if int(n) > MaxVotePayloadBytes {
			firstNonWS := bytes.TrimLeft(prefix[:], " \t\r\n")
			if len(firstNonWS) > 0 && firstNonWS[0] != '{' {
				return nil, oversizedFrameError{msgType: 0, size: int(n), limit: MaxVotePayloadBytes}
			}
			peekLen := 128
			if peekLen > int(n) {
				peekLen = int(n)
			}
			var peek [128]byte
			copy(peek[:], prefix[:])
			if peekLen > wireHeaderSz {
				if _, err := io.ReadFull(r, peek[wireHeaderSz:peekLen]); err != nil {
					return nil, err
				}
			}
			trimmed := bytes.TrimLeft(peek[:peekLen], " \t\r\n")
			if len(trimmed) == 0 || trimmed[0] != '{' {
				return nil, oversizedFrameError{msgType: 0, size: int(n), limit: MaxVotePayloadBytes}
			}
			if mt, ok := sniffJSONEnvelopeType(peek[:peekLen]); ok {
				if limit := payloadLimitFor(mt); limit > 0 {
					maxLen := limit + 128
					if maxLen > MaxFrameBytes {
						maxLen = MaxFrameBytes
					}
					if int(n) > maxLen {
						return nil, oversizedFrameError{msgType: mt, size: int(n), limit: limit}
					}
				}
			} else {
				return nil, oversizedFrameError{msgType: 0, size: int(n), limit: MaxVotePayloadBytes}
			}
			buf := make([]byte, n)
			copy(buf, peek[:peekLen])
			if int(n) > peekLen {
				if _, err := io.ReadFull(r, buf[peekLen:]); err != nil {
					return nil, err
				}
			}
			var env Envelope
			if err := json.Unmarshal(buf, &env); err != nil {
				return nil, fmt.Errorf("decode envelope: %w", err)
			}
			env.wireFlags = wireFlagJSON
			return &env, nil
		}
		buf := make([]byte, n)
		copy(buf, prefix[:])
		if _, err := io.ReadFull(r, buf[wireHeaderSz:]); err != nil {
			return nil, err
		}
		var env Envelope
		if err := json.Unmarshal(buf, &env); err != nil {
			return nil, fmt.Errorf("decode envelope: %w", err)
		}
		env.wireFlags = wireFlagJSON
		return &env, nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	var env Envelope
	if err := json.Unmarshal(buf, &env); err != nil {
		return nil, fmt.Errorf("decode envelope: %w", err)
	}
	env.wireFlags = wireFlagJSON
	return &env, nil
}

func sniffJSONEnvelopeType(prefix []byte) (MsgType, bool) {
	idx := bytes.Index(prefix, []byte(`"type"`))
	if idx < 0 {
		return 0, false
	}
	rest := prefix[idx+len(`"type"`):]
	colon := bytes.IndexByte(rest, ':')
	if colon < 0 {
		return 0, false
	}
	rest = bytes.TrimLeft(rest[colon+1:], " \t\r\n")
	if len(rest) == 0 || rest[0] < '0' || rest[0] > '9' {
		return 0, false
	}
	var val int
	for _, ch := range rest {
		if ch < '0' || ch > '9' {
			break
		}
		val = val*10 + int(ch-'0')
		if val > 255 {
			return 0, false
		}
	}
	return MsgType(val), true
}

// Node is a P2P networking host supporting PQ TLS 1.3 and Dandelion++ diffusion.
type pendingSyncTracker struct {
	count     int
	expiresAt time.Time
}

const maxPendingSyncReqsPerPeer = 64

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
	compact      *compactBlockState
	wire         wireCounters
	chaosDrop    atomic.Pointer[func(fromValidator pqcrypto.Hash, msgType MsgType) bool]

	mu               sync.RWMutex
	peers            map[pqcrypto.Hash]*peerConn
	peersByValidator map[pqcrypto.Hash]*peerConn
	seenStem         map[pqcrypto.Hash]struct{}
	seenFluff        map[pqcrypto.Hash]struct{}
	seenBlocks       map[pqcrypto.Hash]struct{}
	seenProposals    map[pqcrypto.Hash]struct{}
	seenVotes        map[pqcrypto.Hash]struct{}
	seenQCs          map[pqcrypto.Hash]struct{}
	seenStateOps     map[pqcrypto.Hash]struct{}
	pendingSyncReq   map[pqcrypto.Hash]pendingSyncTracker
	stemPeerID    pqcrypto.Hash
	stemProbPct   int // 0..100 probability of continuing stem phase
	socks5Proxy       string
	socks5All         bool
	chainID           string
	keepaliveInterval time.Duration
	idleReadTimeout   time.Duration
	keepaliveResetCh  chan struct{}
	closed            bool
	stopCh            chan struct{}
	pendingHandshakes chan struct{}
	pendingMu         sync.Mutex
	pendingConns      map[net.Conn]struct{}
	wg                sync.WaitGroup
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
		compact:       newCompactBlockState(),
		peers:            make(map[pqcrypto.Hash]*peerConn),
		peersByValidator: make(map[pqcrypto.Hash]*peerConn),
		seenStem:         make(map[pqcrypto.Hash]struct{}),
		seenFluff:        make(map[pqcrypto.Hash]struct{}),
		seenBlocks:       make(map[pqcrypto.Hash]struct{}),
		seenProposals:    make(map[pqcrypto.Hash]struct{}),
		seenVotes:        make(map[pqcrypto.Hash]struct{}),
		seenQCs:          make(map[pqcrypto.Hash]struct{}),
		seenStateOps:     make(map[pqcrypto.Hash]struct{}),
		pendingSyncReq:   make(map[pqcrypto.Hash]pendingSyncTracker),
		stemProbPct:       75,
		keepaliveInterval: DefaultKeepaliveInterval,
		idleReadTimeout:   DefaultIdleReadTimeout,
		keepaliveResetCh:  make(chan struct{}, 1),
		stopCh:            make(chan struct{}),
		pendingHandshakes: make(chan struct{}, maxPendingHandshakes),
		pendingConns:      make(map[net.Conn]struct{}),
	}

	n.wg.Add(2)
	go n.acceptLoop()
	go n.keepaliveLoop()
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

// SetChainID pins the P2P network identifier (e.g. "quantapay-mainnet-1" or "quantapay-testnet-1").
// Strict non-testnet networks (Mainnet) cryptographically bind ChainID into the PQ TLS 1.3
// PeerAuth digest and reject any peer whose ChainID does not match exactly. Testnet retains
// backward compatibility with legacy peers omitting ChainID while rejecting Mainnet/foreign peers.
func (n *Node) SetChainID(id string) {
	n.mu.Lock()
	n.chainID = strings.TrimSpace(id)
	n.mu.Unlock()
}

// ChainID returns the configured P2P network identifier (defaults to zkpool.TestnetChainID).
func (n *Node) ChainID() string {
	n.mu.RLock()
	id := n.chainID
	n.mu.RUnlock()
	if id == "" {
		return zkpool.TestnetChainID
	}
	return id
}

func (n *Node) isStrictChainID(id string) bool {
	return id != "" && id != zkpool.TestnetChainID
}

// SetChaosDropFilter installs an optional inbound message drop filter for Phase 11.3
// network-partition and packet-loss Chaos tests. Nil (production default) has zero overhead.
func (n *Node) SetChaosDropFilter(fn func(fromValidator pqcrypto.Hash, msgType MsgType) bool) {
	if fn == nil {
		n.chaosDrop.Store(nil)
		return
	}
	n.chaosDrop.Store(&fn)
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
	return n.handshakeAndRegister(conn, addr, true)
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
		select {
		case n.pendingHandshakes <- struct{}{}:
		default:
			_ = tc.Close()
			continue
		}
		n.pendingMu.Lock()
		n.mu.RLock()
		isClosed := n.closed
		n.mu.RUnlock()
		if isClosed {
			n.pendingMu.Unlock()
			<-n.pendingHandshakes
			_ = tc.Close()
			return
		}
		n.pendingConns[tc] = struct{}{}
		n.pendingMu.Unlock()
		n.wg.Add(1)
		go func(c *tls.Conn) {
			defer func() {
				n.pendingMu.Lock()
				delete(n.pendingConns, c)
				n.pendingMu.Unlock()
				<-n.pendingHandshakes
				n.wg.Done()
			}()
			_ = c.SetDeadline(time.Now().Add(peerHandshakeTimeout))
			if err := c.Handshake(); err != nil {
				_ = c.Close()
				return
			}
			_ = c.SetDeadline(time.Time{})
			_ = n.handshakeAndRegister(c, c.RemoteAddr().String(), false)
		}(tc)
	}
}

func (n *Node) handshakeAndRegister(conn *tls.Conn, remoteAddr string, outbound bool) error {
	state := conn.ConnectionState()
	ekm, err := state.ExportKeyingMaterial("pqpay.peer.binding.v1", nil, 32)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("export TLS keying material: %w", err)
	}

	localChain := n.ChainID()
	strictChain := n.isStrictChainID(localChain)

	// Sign channel binding + our PeerID + ValidatorID (and ChainID on strict networks like Mainnet)
	// with ML-DSA-87 AND ML-DSA-65 so no Sybil or cross-network peer can connect or spoof a validator.
	var authDigest pqcrypto.Hash
	if strictChain {
		authDigest = pqcrypto.HashDomain("pqpay.peer.auth.v2", ekm, n.peerID[:], n.validatorID[:], []byte(localChain))
	} else {
		authDigest = pqcrypto.HashDomain("pqpay.peer.auth.v1", ekm, n.peerID[:], n.validatorID[:])
	}
	sig, err := pqcrypto.SignMessage(n.id.SpendKey, pqcrypto.CtxPeerAuth, authDigest[:])
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("sign peer auth: %w", err)
	}
	valSig, err := pqcrypto.SignMessage(n.id.ConsensusKey, pqcrypto.CtxPeerAuth, authDigest[:])
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("sign validator auth: %w", err)
	}
	authPayload, err := json.Marshal(&PeerAuthMessage{
		PeerID:          n.peerID,
		Validator:       n.validatorID,
		Sig:             sig,
		ValidatorSig:    valSig,
		Capabilities:    LocalCapabilities,
		SoftwareVersion: buildinfo.Version,
		ChainID:         localChain,
	})
	if err != nil {
		_ = conn.Close()
		return err
	}

	pc := &peerConn{
		addr:        remoteAddr,
		conn:        conn,
		curveID:     state.CurveID,
		outbound:    outbound,
		connectedAt: time.Now(),
	}

	// Exchange PeerAuth concurrently so neither side deadlocks on socket buffers.
	sendErrCh := make(chan error, 1)
	go func() {
		sendErrCh <- pc.send(&Envelope{Type: MsgPeerAuth, Payload: authPayload})
	}()

	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	env, err := readEnvelopeMax(conn, MaxPeerAuthPayloadBytes)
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
	if len(remoteAuth.ChainID) > 64 {
		_ = conn.Close()
		return errors.New("peer auth chain_id exceeds max length")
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
	// Enforce strict cross-network ChainID isolation before accepting any P2P messages!
	remoteChain := strings.TrimSpace(remoteAuth.ChainID)
	if strictChain {
		if remoteChain != localChain {
			_ = conn.Close()
			return fmt.Errorf("peer chain_id mismatch: got %q, want %q", remoteChain, localChain)
		}
	} else if remoteChain != "" && remoteChain != zkpool.TestnetChainID {
		_ = conn.Close()
		return fmt.Errorf("foreign chain_id %q rejected on %s", remoteChain, zkpool.TestnetChainID)
	}
	var expectedDigest pqcrypto.Hash
	if strictChain {
		expectedDigest = pqcrypto.HashDomain("pqpay.peer.auth.v2", ekm, remoteAuth.PeerID[:], remoteAuth.Validator[:], []byte(localChain))
	} else {
		expectedDigest = pqcrypto.HashDomain("pqpay.peer.auth.v1", ekm, remoteAuth.PeerID[:], remoteAuth.Validator[:])
	}
	if err := pqcrypto.VerifyMessage(remoteAuth.Sig, pqcrypto.CtxPeerAuth, expectedDigest[:]); err != nil {
		_ = conn.Close()
		return fmt.Errorf("peer ML-DSA-87 auth failed: %w", err)
	}

	// Cryptographically verify ML-DSA-65 ownership of ValidatorID before trusting HotStuff
	// unicast routing (legacy v0.11.4 peers omit ValidatorSig and cleanly stay in fallback mode).
	validatorAuthed := false
	if remoteAuth.ValidatorSig != nil {
		if remoteAuth.ValidatorSig.Alg != pqcrypto.SigAlgMLDSA65 ||
			pqcrypto.PubKeyHash(remoteAuth.ValidatorSig) != remoteAuth.Validator {
			_ = conn.Close()
			return errors.New("peer validator ML-DSA-65 pubkey hash mismatch")
		}
		if err := pqcrypto.VerifyMessage(remoteAuth.ValidatorSig, pqcrypto.CtxPeerAuth, expectedDigest[:]); err != nil {
			_ = conn.Close()
			return fmt.Errorf("peer ML-DSA-65 validator auth failed: %w", err)
		}
		validatorAuthed = true
	}

	pc.id = remoteAuth.PeerID
	if validatorAuthed {
		pc.validatorID = remoteAuth.Validator
	}
	pc.binaryWire = (remoteAuth.Capabilities & CapBinaryWire) != 0
	pc.compactBlocks = (remoteAuth.Capabilities & CapCompactBlocks) != 0
	pc.hotstuffLinear = validatorAuthed && (remoteAuth.Capabilities&CapHotStuffLinear) != 0
	pc.softwareVersion = sanitizePeerVersion(remoteAuth.SoftwareVersion)
	_ = conn.SetReadDeadline(time.Time{})

	n.mu.Lock()
	if n.closed {
		n.mu.Unlock()
		_ = conn.Close()
		return errors.New("node closed")
	}
	var replacedPeer *peerConn
	if existing, dup := n.peers[pc.id]; dup {
		if existing.softwareVersion == pc.softwareVersion && !existing.connectedAt.IsZero() && time.Since(existing.connectedAt) < 2*time.Second {
			keepExisting := true
			if existing.outbound != pc.outbound {
				// Deterministic simultaneous mutual-dial tie-break (R6-P2-1):
				// both peers agree to retain the connection initiated by the smaller PeerID.
				preferOutbound := bytes.Compare(n.peerID[:], pc.id[:]) < 0
				keepExisting = existing.outbound == preferOutbound
			}
			if keepExisting {
				existing.addAlias(remoteAddr)
				n.mu.Unlock()
				_ = conn.Close()
				return nil
			}
		}
		// Peer reconnected after a restart or stale half-open TCP/Tor socket drop:
		// promote the fresh authenticated connection cleanly instead of stalling for idle timeout.
		pc.addAlias(existing.addr)
		for _, a := range existing.aliases {
			pc.addAlias(a)
		}
		replacedPeer = existing
	}
	if replacedPeer == nil && len(n.peers) >= n.guard.maxPeers() {
		n.mu.Unlock()
		_ = conn.Close()
		return errors.New("max peer connections reached")
	}
	pc.sendCh = make(chan []byte, peerSendQueueSize)
	pc.closeCh = make(chan struct{})
	n.peers[pc.id] = pc
	if validatorAuthed && !pc.validatorID.IsZero() {
		n.peersByValidator[pc.validatorID] = pc
	}
	n.mu.Unlock()
	if replacedPeer != nil {
		replacedPeer.closeQueue()
		_ = replacedPeer.conn.Close()
	}

	n.wg.Add(2)
	go n.writeLoop(pc)
	go n.readLoop(pc)
	return nil
}

// SetKeepaliveConfig tunes periodic MsgPing keepalive interval and idle read timeout.
// Passing non-positive values disables the respective mechanism.
func (n *Node) SetKeepaliveConfig(interval, idleTimeout time.Duration) {
	n.mu.Lock()
	n.keepaliveInterval = interval
	n.idleReadTimeout = idleTimeout
	peers := make([]*peerConn, 0, len(n.peers))
	for _, p := range n.peers {
		peers = append(peers, p)
	}
	n.mu.Unlock()

	for _, p := range peers {
		if idleTimeout > 0 {
			_ = p.conn.SetReadDeadline(time.Now().Add(idleTimeout))
		} else {
			_ = p.conn.SetReadDeadline(time.Time{})
		}
	}
	select {
	case n.keepaliveResetCh <- struct{}{}:
	default:
	}
}

// DisconnectPeer closes and removes any active connection to peerID cleanly.
func (n *Node) DisconnectPeer(peerID pqcrypto.Hash) {
	n.mu.Lock()
	pc := n.peers[peerID]
	if pc != nil {
		delete(n.peers, peerID)
		if !pc.validatorID.IsZero() {
			if cur, ok := n.peersByValidator[pc.validatorID]; ok && cur == pc {
				delete(n.peersByValidator, pc.validatorID)
			}
		}
	}
	n.mu.Unlock()
	if pc != nil {
		pc.closeQueue()
		_ = pc.conn.Close()
		n.notePeerDisconnectedSnapshot(peerID)
	}
}

func (n *Node) keepaliveLoop() {
	defer n.wg.Done()
	for {
		n.mu.RLock()
		interval := n.keepaliveInterval
		n.mu.RUnlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if interval > 0 {
			timer = time.NewTimer(interval)
			timerCh = timer.C
		}

		select {
		case <-n.stopCh:
			if timer != nil {
				timer.Stop()
			}
			return
		case <-n.keepaliveResetCh:
			if timer != nil {
				timer.Stop()
			}
			continue
		case <-timerCh:
			n.mu.RLock()
			peers := make([]*peerConn, 0, len(n.peers))
			for _, p := range n.peers {
				peers = append(peers, p)
			}
			n.mu.RUnlock()
			if len(peers) > 0 {
				payload := []byte(fmt.Sprintf(`{"t":%d}`, time.Now().UnixMilli()))
				env := &Envelope{Type: MsgPing, Payload: payload}
				for _, p := range peers {
					_ = p.send(env)
				}
			}
		}
	}
}

func (n *Node) readLoop(pc *peerConn) {
	defer n.wg.Done()
	defer func() {
		n.mu.Lock()
		if cur, ok := n.peers[pc.id]; ok && cur == pc {
			delete(n.peers, pc.id)
		}
		if !pc.validatorID.IsZero() {
			if cur, ok := n.peersByValidator[pc.validatorID]; ok && cur == pc {
				delete(n.peersByValidator, pc.validatorID)
			}
		}
		delete(n.pendingSyncReq, pc.id)
		n.mu.Unlock()
		pc.closeQueue()
		_ = pc.conn.Close()
		n.notePeerDisconnectedSnapshot(pc.id)
	}()

	for {
		n.mu.RLock()
		idleTO := n.idleReadTimeout
		n.mu.RUnlock()
		if idleTO > 0 {
			_ = pc.conn.SetReadDeadline(time.Now().Add(idleTO))
		} else {
			_ = pc.conn.SetReadDeadline(time.Time{})
		}
		env, err := readEnvelope(pc.conn)
		if err != nil {
			var ovf oversizedFrameError
			if errors.As(err, &ovf) {
				n.recordPeerMisbehavior(pc.id, StrikeInvalidFrame, ovf.Error(), false)
			}
			return
		}
		if env.wireFlags != wireFlagJSON {
			n.wire.binaryRecv.Add(1)
		} else {
			n.wire.jsonRecv.Add(1)
		}
		allowed, banned, reason := n.guard.allowFrame(pc.id, pc.addr, env.Type, len(env.Payload), time.Now())
		if !allowed {
			if banned {
				log.Printf("[p2p] BANNED peer %s (%s)", pc.id.Short(), reason)
				return
			}
			continue
		}
		if dropFn := n.chaosDrop.Load(); dropFn != nil && (*dropFn)(pc.validatorID, env.Type) {
			continue
		}
		func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("[p2p] RECOVERED panic handling frame from peer %s (type=%d): %v", pc.id.Short(), env.Type, r)
					n.recordPeerMisbehavior(pc.id, StrikeInvalidFrame, "peer frame caused panic", true)
				}
			}()
			n.handleEnvelope(pc.id, env)
		}()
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
		if err := decodeEnvelopePayload(env, &tx); err != nil {
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "malformed MsgZKTxStem payload", false)
			return
		}
		if len(tx.Nullifiers) > stark.MaxShieldedSpends ||
			len(tx.AnchorRoots) > stark.MaxShieldedSpends ||
			len(tx.OutCommitments) > stark.MaxShieldedOutputs ||
			len(tx.EncryptedNotes) > stark.MaxShieldedOutputs ||
			tx.Fee > stark.MaxShieldedValue {
			n.recordPeerMisbehavior(from, StrikeInvalidSTARK, "MsgZKTxStem exceeds shielded spend/output/fee limits", true)
			return
		}
		if n.handlers.ValidateZKTx == nil {
			if err := validateZKTxWire(&tx); err != nil {
				n.recordPeerMisbehavior(from, StrikeInvalidFrame, "invalid MsgZKTxStem bounds: "+err.Error(), false)
				return
			}
		}
		txID := pqcrypto.Hash(tx.SigHash())
		alreadyStem, alreadyFluffed := n.peekTxSeen(txID)
		if alreadyFluffed {
			return
		}
		if alreadyStem {
			if n.markFluffSeen(txID) {
				n.broadcastTypedExcept(pqcrypto.Hash{}, MsgZKTxFluff, 0, &tx)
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
				_ = next.sendTyped(MsgZKTxStem, env.TTL-1, &tx, &n.wire)
				return
			}
		}
		if n.markFluffSeen(txID) {
			n.broadcastTypedExcept(pqcrypto.Hash{}, MsgZKTxFluff, 0, &tx)
		}

	case MsgZKTxFluff:
		var tx zkpool.ZKTransaction
		if err := decodeEnvelopePayload(env, &tx); err != nil {
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "malformed MsgZKTxFluff payload", false)
			return
		}
		if len(tx.Nullifiers) > stark.MaxShieldedSpends ||
			len(tx.AnchorRoots) > stark.MaxShieldedSpends ||
			len(tx.OutCommitments) > stark.MaxShieldedOutputs ||
			len(tx.EncryptedNotes) > stark.MaxShieldedOutputs ||
			tx.Fee > stark.MaxShieldedValue {
			n.recordPeerMisbehavior(from, StrikeInvalidSTARK, "MsgZKTxFluff exceeds shielded spend/output/fee limits", true)
			return
		}
		if n.handlers.ValidateZKTx == nil {
			if err := validateZKTxWire(&tx); err != nil {
				n.recordPeerMisbehavior(from, StrikeInvalidFrame, "invalid MsgZKTxFluff bounds: "+err.Error(), false)
				return
			}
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
		n.broadcastTypedExcept(from, MsgZKTxFluff, 0, &tx)

	case MsgZKBlock:
		var b zkpool.ZKBlock
		if err := decodeEnvelopePayload(env, &b); err != nil {
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "malformed MsgZKBlock payload", false)
			return
		}
		if err := validateZKBlockWire(&b); err != nil {
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "invalid MsgZKBlock: "+err.Error(), false)
			return
		}
		digest := b.HeaderDigest()
		if n.peekBlockSeen(digest) {
			return
		}
		if n.handlers.ValidateZKBlock != nil {
			valid, relay := n.handlers.ValidateZKBlock(&b)
			if !valid {
				n.recordPeerMisbehavior(from, StrikeInvalidSTARK, "forged or invalid MsgZKBlock", true)
				return
			}
			if !relay {
				return
			}
			if n.markBlockSeen(digest) {
				n.compact.putFull(&b)
				n.broadcastBlockAdaptive(from, &b, false)
			}
			return
		}
		if !n.markBlockSeen(digest) {
			return
		}
		n.compact.putFull(&b)
		if n.handlers.OnZKBlock != nil {
			n.handlers.OnZKBlock(&b)
		}
		n.broadcastBlockAdaptive(from, &b, false)

	case MsgZKCompactBlock:
		var cb CompactZKBlock
		if err := decodeEnvelopePayload(env, &cb); err != nil {
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "malformed MsgZKCompactBlock payload", false)
			return
		}
		n.handleCompactBlock(from, &cb, false)

	case MsgZKSyncReq:
		var req ZKSyncRequest
		if err := decodeEnvelopePayload(env, &req); err != nil || n.handlers.OnZKSyncReq == nil {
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
					n.startChunkedSnapshotSend(pc, snap, req.ResumeSnapshotID, req.HaveChunks, req.HaveChunksBitmap)
				}
			}
			return
		}
		n.mu.RLock()
		pc := n.peers[from]
		n.mu.RUnlock()
		if pc == nil {
			return
		}
		limit := len(blocks)
		if limit > MaxSyncBatchBlocks {
			limit = MaxSyncBatchBlocks
		}
		var chosenResp *ZKSyncResponse
		for limit >= 1 {
			cand := &ZKSyncResponse{
				Blocks:  blocks[:limit],
				HasMore: limit < len(blocks),
			}
			var sz int
			if pc.binaryWire {
				if raw, _, err := encodeGobPayload(cand); err == nil {
					sz = len(raw)
				}
			} else {
				if raw, err := json.Marshal(cand); err == nil {
					sz = len(raw)
				}
			}
			if sz > 0 && (sz <= MaxSyncBatchBytes || limit == 1) {
				chosenResp = cand
				break
			}
			limit /= 2
		}
		if chosenResp == nil {
			return
		}
		if err := pc.sendTyped(MsgZKSyncResp, 0, chosenResp, &n.wire); err != nil {
			log.Printf("[p2p] Failed to send sync batch to peer %s: %v", pc.id.Short(), err)
		}

	case MsgZKSyncSnapshotChunk:
		n.handleSnapshotChunk(from, env.Payload)

	case MsgZKSyncResp:
		if !n.consumeSyncReq(from) {
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "unsolicited MsgZKSyncResp", false)
			return
		}
		var resp ZKSyncResponse
		if err := decodeEnvelopePayload(env, &resp); err != nil {
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "malformed MsgZKSyncResp payload", false)
			return
		}
		if len(resp.Blocks) > MaxSyncBatchBlocks {
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "MsgZKSyncResp exceeds MaxSyncBatchBlocks", false)
			return
		}
		if resp.Snapshot != nil && len(resp.Snapshot.RecentBlocks) > zkpool.MaxInMemoryBlocks {
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "MsgZKSyncResp snapshot RecentBlocks exceeds limit", false)
			return
		}
		if resp.Snapshot != nil && n.handlers.OnZKSyncSnapshot != nil {
			for i, b := range resp.Snapshot.RecentBlocks {
				if err := validateZKBlockWire(b); err != nil {
					n.recordPeerMisbehavior(from, StrikeInvalidFrame, fmt.Sprintf("invalid sync snapshot block %d: %v", i, err), false)
					return
				}
			}
			// Mark seen only AFTER Daemon validates and applies the snapshot (R8-P2-2).
			n.handlers.OnZKSyncSnapshot(resp.Snapshot)
			return
		}
		for i, b := range resp.Blocks {
			if err := validateZKBlockWire(b); err != nil {
				n.recordPeerMisbehavior(from, StrikeInvalidFrame, fmt.Sprintf("invalid sync block %d: %v", i, err), false)
				return
			}
		}
		if n.handlers.OnZKSyncBatch != nil {
			// Mark seen only AFTER OnZKSyncBatch validates and applies each block (R8-P2-2).
			n.handlers.OnZKSyncBatch(resp.Blocks, resp.HasMore)
			return
		}
		if n.handlers.OnZKBlock == nil {
			return
		}
		for _, b := range resp.Blocks {
			n.markBlockSeen(b.HeaderDigest())
			n.handlers.OnZKBlock(b)
		}

	case MsgZKBlockProposal:
		var b zkpool.ZKBlock
		if err := decodeEnvelopePayload(env, &b); err != nil {
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "malformed MsgZKBlockProposal payload", false)
			return
		}
		if err := validateZKBlockWire(&b); err != nil {
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "invalid MsgZKBlockProposal: "+err.Error(), false)
			return
		}
		digest := b.HeaderDigest()
		if n.handlers.ValidateZKProposal != nil {
			valid, relay := n.handlers.ValidateZKProposal(&b)
			if !valid {
				n.recordPeerMisbehavior(from, StrikeInvalidSTARK, "forged or invalid MsgZKBlockProposal", true)
				return
			}
			n.compact.putFull(&b)
			if relay && n.markProposalSeen(digest) {
				n.broadcastBlockAdaptive(from, &b, true)
			}
			return
		}
		n.compact.putFull(&b)
		// Always deliver to local BFT handler (supports locked-block re-broadcast after catch-up),
		// while still deduplicating gossip re-forwarding to prevent broadcast storms.
		if n.handlers.OnZKProposal != nil {
			n.handlers.OnZKProposal(&b)
		}
		if n.markProposalSeen(digest) {
			n.broadcastBlockAdaptive(from, &b, true)
		}

	case MsgZKCompactProposal:
		var cb CompactZKBlock
		if err := decodeEnvelopePayload(env, &cb); err != nil {
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "malformed MsgZKCompactProposal payload", false)
			return
		}
		n.handleCompactBlock(from, &cb, true)

	case MsgZKBlockTxReq:
		var req CompactBlockTxReq
		if err := decodeEnvelopePayload(env, &req); err != nil {
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "malformed MsgZKBlockTxReq payload", false)
			return
		}
		n.handleCompactTxReq(from, &req)

	case MsgZKBlockTxResp:
		var resp CompactBlockTxResp
		if err := decodeEnvelopePayload(env, &resp); err != nil {
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "malformed MsgZKBlockTxResp payload", false)
			return
		}
		n.handleCompactTxResp(from, &resp)

	case MsgZKBlockVote:
		var v zkpool.ZKVote
		if err := decodeEnvelopePayload(env, &v); err != nil {
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "malformed MsgZKBlockVote payload", false)
			return
		}
		if v.Phase != zkpool.VotePhasePrevote && v.Phase != zkpool.VotePhaseCommit {
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "invalid vote phase in MsgZKBlockVote", false)
			return
		}
		if n.peekVoteSeen(v.VoteDigest()) {
			return
		}
		if v.Sig == nil || zkpool.VerifyZKVote(&v) != nil {
			n.recordPeerMisbehavior(from, StrikeInvalidSTARK, "forged or unsigned MsgZKBlockVote", true)
			return
		}
		if n.handlers.OnZKVote != nil {
			n.handlers.OnZKVote(&v)
		}
		if n.markVoteSeen(v.VoteDigest()) {
			n.broadcastTypedExcept(from, MsgZKBlockVote, 0, &v)
		}

	case MsgZKVoteDirect:
		// Phase 10.1 HotStuff O(N) direct unicast vote -> leader ONLY (zero mesh re-gossip!).
		var v zkpool.ZKVote
		if err := decodeEnvelopePayload(env, &v); err != nil {
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "malformed MsgZKVoteDirect payload", false)
			return
		}
		if v.Phase != zkpool.VotePhasePrevote && v.Phase != zkpool.VotePhaseCommit {
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "invalid vote phase in MsgZKVoteDirect", false)
			return
		}
		if n.peekVoteSeen(v.VoteDigest()) {
			return
		}
		if v.Sig == nil || zkpool.VerifyZKVote(&v) != nil {
			n.recordPeerMisbehavior(from, StrikeInvalidSTARK, "forged or unsigned MsgZKVoteDirect", true)
			return
		}
		n.markVoteSeen(v.VoteDigest())
		if n.handlers.OnZKVote != nil {
			n.handlers.OnZKVote(&v)
		}

	case MsgZKQuorumCert:
		// Phase 10.1 HotStuff O(N) leader-aggregated QC fan-out (1 -> N):
		// Verify cryptographic ML-DSA-65 quorum BEFORE marking seen or relaying so a
		// Byzantine peer can neither shadow an honest QC nor amplify forged QCs.
		var qc zkpool.ZKQuorumCert
		if err := decodeEnvelopePayload(env, &qc); err != nil {
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "malformed MsgZKQuorumCert payload", false)
			return
		}
		if len(qc.Votes) == 0 || len(qc.Votes) > MaxQCVotesPerCert {
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "MsgZKQuorumCert vote count out of bounds", false)
			return
		}
		for _, qv := range qc.Votes {
			if qv == nil || qv.Sig == nil {
				n.recordPeerMisbehavior(from, StrikeInvalidFrame, "MsgZKQuorumCert contains nil or unsigned vote", false)
				return
			}
		}
		if n.peekQCSeen(qc.QCDigest()) {
			return
		}
		valid, relay := true, true
		if n.handlers.OnZKQuorumCert != nil {
			valid, relay = n.handlers.OnZKQuorumCert(&qc)
		}
		if !valid {
			n.recordPeerMisbehavior(from, StrikeInvalidSTARK, "forged or invalid ZKQuorumCert", true)
			return
		}
		if !relay {
			return
		}
		if n.markQCSeen(qc.QCDigest()) {
			n.wire.linearQCsRecv.Add(1)
			if env.TTL > 0 {
				n.broadcastQCAdaptive(from, &qc, env.TTL-1)
			}
		}

	case MsgStateOp:
		var op zkpool.StateOp
		if err := decodeEnvelopePayload(env, &op); err != nil {
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "malformed MsgStateOp payload", false)
			return
		}
		if err := op.ValidateBasic(); err != nil {
			n.recordPeerMisbehavior(from, StrikeInvalidFrame, "invalid MsgStateOp bounds", false)
			return
		}
		if !n.markStateOpSeen(op.OpID()) {
			return
		}
		admit := true
		if n.handlers.OnStateOp != nil {
			admit = n.handlers.OnStateOp(op)
		}
		if admit {
			n.broadcastTypedExcept(from, MsgStateOp, 0, &op)
		}

	case MsgPing:
		if len(env.Payload) <= 64 {
			n.mu.RLock()
			pc := n.peers[from]
			n.mu.RUnlock()
			if pc != nil {
				_ = pc.send(&Envelope{Type: MsgPong, Payload: env.Payload})
			}
		}

	case MsgPong:
		// Receiving Pong refreshes the peer connection's idle read deadline in readLoop.
	}
}

// SubmitZKTxDandelion originates a Phase 2 ZK-STARK transaction via Dandelion++ stem routing.
func (n *Node) SubmitZKTxDandelion(tx *zkpool.ZKTransaction) error {
	if tx == nil {
		return errors.New("nil transaction")
	}
	n.recordStem(pqcrypto.Hash(tx.SigHash()))
	if stem := n.pickStemPeer(pqcrypto.Hash{}); stem != nil {
		return stem.sendTyped(MsgZKTxStem, DefaultStemTTL, tx, &n.wire)
	}
	return nil
}

// BroadcastZKBlock gossips a finalized Phase 2 ZKBlock to all connected peers,
// using BIP-152 Compact Blocks + binary framing for upgraded peers and JSON fallback for legacy peers.
func (n *Node) BroadcastZKBlock(b *zkpool.ZKBlock) error {
	if b == nil {
		return errors.New("nil block")
	}
	n.markBlockSeen(b.HeaderDigest())
	n.broadcastBlockAdaptive(pqcrypto.Hash{}, b, false)
	return nil
}

// BroadcastZKProposal gossips a candidate ZKBlock proposal to peers for ML-DSA-65 BFT voting,
// using Compact Blocks + binary framing whenever transactions are already in peers' mempools.
func (n *Node) BroadcastZKProposal(b *zkpool.ZKBlock) error {
	if b == nil {
		return errors.New("nil block proposal")
	}
	n.markProposalSeen(b.HeaderDigest())
	n.broadcastBlockAdaptive(pqcrypto.Hash{}, b, true)
	return nil
}

// BroadcastZKVote gossips an ML-DSA-65 validator finality vote to all connected peers.
func (n *Node) BroadcastZKVote(v *zkpool.ZKVote) error {
	if v == nil {
		return errors.New("nil vote")
	}
	n.markVoteSeen(v.VoteDigest())
	n.broadcastTypedExcept(pqcrypto.Hash{}, MsgZKBlockVote, 0, v)
	return nil
}

// SendZKVoteLinear implements Phase 10.1 HotStuff O(N) vote-to-leader routing:
//   - If leaderID is directly connected AND advertises CapHotStuffLinear, sends ONE direct
//     unicast MsgZKVoteDirect frame to the leader (zero O(N^2) mesh gossip!).
//   - Otherwise (partial mesh / multi-hop Tor or legacy v0.11.4 leader), seamlessly falls back
//     to BroadcastZKVote so liveness is preserved across mixed topologies & rolling upgrades.
func (n *Node) SendZKVoteLinear(leaderID pqcrypto.Hash, v *zkpool.ZKVote) (unicast bool, err error) {
	if v == nil {
		return false, nil
	}
	if !leaderID.IsZero() && leaderID != n.validatorID {
		n.mu.RLock()
		pc := n.peersByValidator[leaderID]
		n.mu.RUnlock()
		if pc != nil && pc.hotstuffLinear {
			if serr := pc.sendTyped(MsgZKVoteDirect, 0, v, &n.wire); serr == nil {
				n.wire.unicastVotesSent.Add(1)
				return true, nil
			}
		}
	}
	n.wire.broadcastVotesFallback.Add(1)
	return false, n.BroadcastZKVote(v)
}

// BroadcastZKVoteToLegacyOnly delivers an individual vote ONLY to legacy peers that do not
// yet advertise CapHotStuffLinear (avoiding redundant gossip to upgraded linear-BFT peers).
func (n *Node) BroadcastZKVoteToLegacyOnly(v *zkpool.ZKVote) {
	if v == nil {
		return
	}
	n.mu.RLock()
	var legacy []*peerConn
	for _, p := range n.peers {
		if !p.hotstuffLinear {
			legacy = append(legacy, p)
		}
	}
	n.mu.RUnlock()
	if len(legacy) == 0 {
		return
	}
	n.markVoteSeen(v.VoteDigest())
	for _, p := range legacy {
		_ = p.sendTyped(MsgZKBlockVote, 0, v, &n.wire)
	}
}

// HasAllDirectHotStuffPeers reports whether every active validator in validatorIDs
// (excluding this node itself) is directly connected with an ML-DSA-65 authenticated
// CapHotStuffLinear link. When true, the round leader sets relayTTL=0 on PolkaQC so
// followers perform ZERO redundant QC re-gossip (true mathematical O(N) traffic!).
func (n *Node) HasAllDirectHotStuffPeers(validatorIDs []pqcrypto.Hash) bool {
	n.mu.RLock()
	defer n.mu.RUnlock()
	for _, id := range validatorIDs {
		if id.IsZero() || id == n.validatorID {
			continue
		}
		pc := n.peersByValidator[id]
		if pc == nil || !pc.hotstuffLinear {
			return false
		}
	}
	return true
}

// BroadcastZKQuorumCert fans out a leader-aggregated PolkaQC or CommitQC once (1 -> N) to all
// CapHotStuffLinear peers (with relayTTL=0 in full meshes for zero re-gossip, or relayTTL>0
// for partial-mesh / multi-hop Tor topologies), and expands individual votes for legacy peers.
func (n *Node) BroadcastZKQuorumCert(qc *zkpool.ZKQuorumCert, relayTTL uint8) error {
	if qc == nil || len(qc.Votes) == 0 {
		return nil
	}
	n.markQCSeen(qc.QCDigest())
	n.broadcastQCAdaptive(pqcrypto.Hash{}, qc, relayTTL)
	return nil
}

func (n *Node) broadcastQCAdaptive(exclude pqcrypto.Hash, qc *zkpool.ZKQuorumCert, relayTTL uint8) {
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

	var binFrame []byte
	for _, p := range targets {
		if p.hotstuffLinear && p.binaryWire {
			if payload, flags, err := encodeGobPayload(qc); err == nil {
				binFrame, _ = marshalBinaryFrame(MsgZKQuorumCert, relayTTL, flags, payload)
			}
			break
		}
	}
	sendOne := func(p *peerConn) {
		if p.hotstuffLinear {
			if p.binaryWire && len(binFrame) > 0 {
				if err := p.sendRawFrame(binFrame); err == nil {
					n.wire.binarySent.Add(1)
					n.wire.linearQCsSent.Add(1)
				}
				return
			}
			if err := p.sendTyped(MsgZKQuorumCert, relayTTL, qc, &n.wire); err == nil {
				n.wire.linearQCsSent.Add(1)
			}
			return
		}
		// Backward-compatible rolling upgrade fallback for pre-10.1 peers: send individual votes.
		for _, v := range qc.Votes {
			if v != nil {
				_ = p.sendTyped(MsgZKBlockVote, 0, v, &n.wire)
			}
		}
	}
	for _, p := range targets {
		sendOne(p)
	}
}

func (n *Node) peekQCSeen(id pqcrypto.Hash) bool {
	n.mu.RLock()
	_, ok := n.seenQCs[id]
	n.mu.RUnlock()
	return ok
}

func (n *Node) markQCSeen(id pqcrypto.Hash) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, ok := n.seenQCs[id]; ok {
		return false
	}
	if len(n.seenQCs) >= maxSeenEntries {
		n.seenQCs = make(map[pqcrypto.Hash]struct{})
	}
	n.seenQCs[id] = struct{}{}
	return true
}

// BroadcastStateOp gossips an ML-DSA-signed consensus state op (e.g., staking registration/delegation)
// across the PQ TLS 1.3 mesh so every validator includes and replicates it identically.
func (n *Node) BroadcastStateOp(op zkpool.StateOp) error {
	if err := op.ValidateBasic(); err != nil {
		return err
	}
	n.markStateOpSeen(op.OpID())
	n.broadcastTypedExcept(pqcrypto.Hash{}, MsgStateOp, 0, &op)
	return nil
}

func (n *Node) markStateOpSeen(id pqcrypto.Hash) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if _, ok := n.seenStateOps[id]; ok {
		return false
	}
	if len(n.seenStateOps) >= maxSeenEntries {
		n.seenStateOps = make(map[pqcrypto.Hash]struct{})
	}
	n.seenStateOps[id] = struct{}{}
	return true
}

// RequestZKSync asks connected peers for any finalized ZKBlocks above afterHeight,
// automatically attaching resume hints if a partial chunked snapshot transfer is buffered.
func (n *Node) RequestZKSync(afterHeight uint64) error {
	if n.snapshotSyncBusy() {
		return nil
	}
	now := time.Now()
	exp := now.Add(60 * time.Second)
	n.mu.Lock()
	for id, st := range n.pendingSyncReq {
		if now.After(st.expiresAt) || st.count <= 0 {
			delete(n.pendingSyncReq, id)
		}
	}
	reqPeers := make([]pqcrypto.Hash, 0, len(n.peers))
	for id := range n.peers {
		reqPeers = append(reqPeers, id)
		st := n.pendingSyncReq[id]
		if now.After(st.expiresAt) {
			st.count = 0
		}
		if st.count < maxPendingSyncReqsPerPeer {
			st.count++
		}
		st.expiresAt = exp
		n.pendingSyncReq[id] = st
	}
	n.mu.Unlock()
	if n.snapSync != nil {
		snapExp := now.Add(2 * time.Minute)
		n.snapSync.mu.Lock()
		n.snapSync.syncRequestedUntil = snapExp
		for _, pid := range reqPeers {
			n.snapSync.peerRequestedUntil[pid] = snapExp
		}
		n.snapSync.mu.Unlock()
	}

	resumeID, have := n.incompleteSnapshotResumeInfo()
	var legacyHave []uint32
	if len(have) > 0 && len(have) <= 64 {
		legacyHave = have
	}
	n.broadcastTypedExcept(pqcrypto.Hash{}, MsgZKSyncReq, 0, &ZKSyncRequest{
		AfterHeight:      afterHeight,
		ResumeSnapshotID: resumeID,
		HaveChunks:       legacyHave,
		HaveChunksBitmap: encodeChunkBitmap(have),
	})
	return nil
}

func (n *Node) consumeSyncReq(from pqcrypto.Hash) bool {
	now := time.Now()
	n.mu.Lock()
	defer n.mu.Unlock()
	st, ok := n.pendingSyncReq[from]
	if !ok || !now.Before(st.expiresAt) || st.count <= 0 {
		delete(n.pendingSyncReq, from)
		return false
	}
	st.count--
	if st.count <= 0 {
		delete(n.pendingSyncReq, from)
	} else {
		n.pendingSyncReq[from] = st
	}
	return true
}

// PeerAddrs returns currently connected peer network addresses.
func (n *Node) PeerAddrs() []string {
	n.mu.RLock()
	defer n.mu.RUnlock()
	out := make([]string, 0, len(n.peers))
	for _, p := range n.peers {
		out = append(out, p.addr)
		out = append(out, p.aliases...)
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
	if len(targets) == 0 {
		return
	}
	for _, p := range targets {
		_ = p.sendEnvelopeFrame(env, &n.wire)
	}
}

// broadcastTypedExcept encodes v ONCE in binary (for CapBinaryWire peers) and ONCE in JSON
// (only if legacy v0.10.2 peers are connected), eliminating redundant serialization across peers.
func (n *Node) broadcastTypedExcept(exclude pqcrypto.Hash, msgType MsgType, ttl uint8, v any) {
	n.mu.RLock()
	targets := make([]*peerConn, 0, len(n.peers))
	needBin, needJSON := false, false
	for id, p := range n.peers {
		if id != exclude {
			targets = append(targets, p)
			if p.binaryWire {
				needBin = true
			} else {
				needJSON = true
			}
		}
	}
	n.mu.RUnlock()
	if len(targets) == 0 {
		return
	}

	var binFrame []byte
	if needBin {
		if payload, flags, err := encodeGobPayload(v); err == nil {
			if f, ferr := marshalBinaryFrame(msgType, ttl, flags, payload); ferr == nil {
				binFrame = f
			}
		}
	}
	var jsonEnv *Envelope
	if needJSON {
		if raw, err := json.Marshal(v); err == nil {
			jsonEnv = &Envelope{Type: msgType, TTL: ttl, Payload: raw}
		}
	}

	sendOne := func(p *peerConn) {
		if p.binaryWire && len(binFrame) > 0 {
			if err := p.sendRawFrame(binFrame); err == nil {
				n.wire.binarySent.Add(1)
			}
		} else if jsonEnv != nil {
			if err := p.send(jsonEnv); err == nil {
				n.wire.jsonSent.Add(1)
			}
		}
	}
	for _, p := range targets {
		sendOne(p)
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

func (n *Node) peekBlockSeen(id pqcrypto.Hash) bool {
	n.mu.RLock()
	defer n.mu.RUnlock()
	_, ok := n.seenBlocks[id]
	return ok
}

// MarkBlockSeen records a validated block's HeaderDigest in the P2P deduplication cache.
func (n *Node) MarkBlockSeen(id pqcrypto.Hash) {
	n.markBlockSeen(id)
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

func (n *Node) peekVoteSeen(id pqcrypto.Hash) bool {
	n.mu.RLock()
	defer n.mu.RUnlock()
	_, ok := n.seenVotes[id]
	return ok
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

func sanitizePeerVersion(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return "<=v0.13.0"
	}
	if len(v) > 64 {
		v = v[:64]
	}
	clean := make([]byte, 0, len(v))
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c >= 0x21 && c <= 0x7E {
			clean = append(clean, c)
		}
	}
	if len(clean) == 0 {
		return "<=v0.13.0"
	}
	return string(clean)
}

// ValidatorPeerVersions returns a map of cryptographically authenticated ML-DSA-65 ValidatorID
// to reported binary SoftwareVersion across all currently connected validator peers.
func (n *Node) ValidatorPeerVersions() map[pqcrypto.Hash]string {
	n.mu.RLock()
	defer n.mu.RUnlock()
	out := make(map[pqcrypto.Hash]string, len(n.peersByValidator))
	for vid, p := range n.peersByValidator {
		if p != nil {
			ver := p.softwareVersion
			if ver == "" {
				ver = "<=v0.13.0"
			}
			out[vid] = ver
		}
	}
	return out
}

// AllPeerVersionCounts returns a software version histogram across all connected P2P peers.
func (n *Node) AllPeerVersionCounts() map[string]int {
	n.mu.RLock()
	defer n.mu.RUnlock()
	counts := make(map[string]int)
	for _, p := range n.peers {
		if p == nil {
			continue
		}
		ver := p.softwareVersion
		if ver == "" {
			ver = "<=v0.13.0"
		}
		counts[ver]++
	}
	return counts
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
	n.peersByValidator = make(map[pqcrypto.Hash]*peerConn)
	n.mu.Unlock()

	if n.snapSync != nil {
		n.snapSync.mu.Lock()
		if n.snapSync.cache != nil && n.snapSync.cache.evictTimer != nil {
			n.snapSync.cache.evictTimer.Stop()
		}
		n.snapSync.cache = nil
		n.snapSync.mu.Unlock()
	}

	err := n.listener.Close()
	n.pendingMu.Lock()
	for c := range n.pendingConns {
		_ = c.Close()
	}
	n.pendingMu.Unlock()
	for _, p := range peers {
		p.closeQueue()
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

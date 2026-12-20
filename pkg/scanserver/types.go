// Package scanserver implements QuantaPay's Phase 10.4 optional read-only Viewing Key
// ("qtpvk1...") Light Scan Server. It continuously indexes upstream compact outputs
// via parallel ML-KEM-1024 + 1-byte ViewTag scanning and live SSE block streaming,
// returning ONLY a wallet's own matched raw CompactOutputs in < 50 ms even at 1,000 TPS.
//
// Security invariant: the server NEVER receives, stores, or sees any SpendKey material
// and cannot compute nullifiers or spend funds. Clients cryptographically re-verify every
// returned CompactOutput locally (AES-GCM + Poseidon commitment + SpendKey nullifier).
package scanserver

import (
	"time"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
	"pqpay/pkg/zkpool"
)

const (
	DefaultListenAddr   = "127.0.0.1:8090"
	DefaultUpstreamRPC  = "https://explorer.quantapay.org"
	DefaultMaxAccounts  = 256
	DefaultPollInterval = 5 * time.Second
	DefaultCompactBatch = 4000
	MaxNotesPageLimit   = 4000
)

// CompactOutput mirrors node/WASM compactOutputDTO ("h,i,c,vt,a,k,n,ct") so matched outputs
// feed directly into client-side WASM/CLI scanOutputs() for trustless local re-verification!
type CompactOutput struct {
	H   uint64       `json:"h"`
	I   uint64       `json:"i"`
	C   stark.Digest `json:"c"`
	VT  uint8        `json:"vt"`
	Alg uint8        `json:"a"`
	KEM []byte       `json:"k"`
	N   [12]byte     `json:"n"`
	CT  []byte       `json:"ct"`
}

// ToZKOutputRecord converts a wire CompactOutput to a zkpool.ZKOutputRecord.
func (co CompactOutput) ToZKOutputRecord() zkpool.ZKOutputRecord {
	return zkpool.ZKOutputRecord{
		BlockHeight: co.H,
		LeafIndex:   co.I,
		Commitment:  co.C,
		Encrypted: &pqcrypto.EncryptedNote{
			KEMAlg:        pqcrypto.KEMAlgorithmID(co.Alg),
			ViewTag:       co.VT,
			KEMCiphertext: co.KEM,
			Nonce:         co.N,
			Ciphertext:    co.CT,
		},
	}
}

// Config configures a standalone pqpay scan-server instance.
type Config struct {
	UpstreamRPC         string        // Upstream pqpayd HTTP(S) RPC base URL
	ListenAddr          string        // HTTP listen address (default 127.0.0.1:8090)
	DataDir             string        // Optional persistent directory for state.json (chmod 0600)
	APIToken            string        // Optional admin Bearer token protecting /api/scan/register
	AllowPublicRegister bool          // Allow unauthenticated /api/scan/register up to MaxAccounts
	MaxAccounts         int           // Cap on registered Viewing Keys (anti-DoS, default 256)
	TorProxy            string        // Optional Tor SOCKS5 proxy (e.g. 127.0.0.1:9050) for upstream pulls
	Workers             int           // Parallel ML-KEM-1024 worker count (default runtime.NumCPU())
	PollInterval        time.Duration // Fallback poll interval when upstream SSE is disconnected
	InitialViewKeys     []string      // Optional pre-configured qtpvk1... keys loaded on boot
	WebhookURL          string        // Optional Stripe-compatible merchant webhook HTTP(S) endpoint
	WebhookSecret       string        // Optional shared secret for HMAC-SHA3-256 X-QuantaPay-Signature
	WebhookRetryBase    time.Duration // Optional retry base delay (default 500ms)
	AllowPrivateWebhook bool          // Allow loopback/private webhook URLs (tests / local reverse proxies only)
}

// DeriveAccountAuthToken derives a deterministic 256-bit account authentication token from
// the read-only ViewingKey (OwnerPK + ML-KEM-1024 DecapKeySeed). Because third parties who
// only know a wallet's public qtpzk1... address do NOT possess DecapKeySeed, they cannot
// query or enumerate another user's matched outputs on a shared scan server.
func DeriveAccountAuthToken(vk *zkpool.ViewingKey) string {
	if vk == nil {
		return ""
	}
	pkb := vk.OwnerPK.Bytes()
	return pqcrypto.HashDomain("pqpay.scanserver.auth.v1", pkb[:], vk.DecapKeySeed[:]).Hex()
}

// StatusResponse is returned by GET /api/scan/status (zero sensitive keys or OwnerPKs exposed).
type StatusResponse struct {
	Brand             string `json:"brand"`
	NodeVersion       string `json:"node_version"`
	UpstreamRPC       string `json:"upstream_rpc"`
	UpstreamHeight    uint64 `json:"upstream_height"`
	UpstreamRoot      string `json:"upstream_root"`
	UpstreamMinFee    uint64 `json:"upstream_min_fee"`
	IndexedOutputs    uint64 `json:"indexed_outputs"`
	AccountsCount     int    `json:"accounts_count"`
	MaxAccounts       int    `json:"max_accounts"`
	PublicRegister    bool   `json:"public_register"`
	SSEConnected      bool   `json:"sse_connected"`
	TotalMatchedNotes uint64 `json:"total_matched_notes"`
	TotalOutputsScan  uint64 `json:"total_outputs_scanned"`
	WebhookEnabled    bool   `json:"webhook_enabled"`
	WebhooksDelivered uint64 `json:"webhooks_delivered"`
	WebhooksFailed    uint64 `json:"webhooks_failed"`
	UptimeSec         int64  `json:"uptime_sec"`
}

// RegisterRequest registers a read-only qtpvk1... viewing key with the scan server.
type RegisterRequest struct {
	ViewingKey   string `json:"viewing_key"`
	BirthdayLeaf uint64 `json:"birthday_leaf,omitempty"`
}

// RegisterResponse returns account metadata and the per-account X-Scan-Token.
type RegisterResponse struct {
	OwnerPK      string `json:"owner_pk"`
	AuthToken    string `json:"auth_token"`
	BirthdayLeaf uint64 `json:"birthday_leaf"`
	ScannedUntil uint64 `json:"scanned_until"`
	MatchedCount int    `json:"matched_count"`
	CatchingUp   bool   `json:"catching_up"`
}

// NotesResponse returns ONLY the authenticated account's matched raw CompactOutputs.
type NotesResponse struct {
	Height         uint64          `json:"height"`
	StateRoot      string          `json:"state_root"`
	MinTxFee       uint64          `json:"min_tx_fee"`
	IndexedOutputs uint64          `json:"indexed_outputs"`
	ScannedUntil   uint64          `json:"scanned_until"`
	NextSince      uint64          `json:"next_since"`
	HasMore        bool            `json:"has_more"`
	CatchingUp     bool            `json:"catching_up"`
	TotalMatched   int             `json:"total_matched"`
	CompactOutputs []CompactOutput `json:"compact_outputs"`
}

// AccountBlockEvent is pushed over per-account SSE (GET /api/scan/events) whenever new blocks
// finalize, carrying ONLY this account's matched raw CompactOutputs (zero cross-user leakage).
type AccountBlockEvent struct {
	Height          uint64          `json:"height"`
	StateRoot       string          `json:"state_root"`
	MinTxFee        uint64          `json:"min_tx_fee"`
	ScannedUntil    uint64          `json:"scanned_until"`
	CompactOutputs  []CompactOutput `json:"compact_outputs"`
	SpentNullifiers []string        `json:"spent_nullifiers,omitempty"`
}

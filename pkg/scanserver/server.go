package scanserver

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"pqpay/pkg/buildinfo"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
	"pqpay/pkg/zkpool"
)

type sseSub struct {
	ch   chan []byte
	done chan struct{}
	once sync.Once
}

func (sub *sseSub) closeDone() {
	sub.once.Do(func() {
		close(sub.done)
	})
}

type accountState struct {
	ownerHex     string
	authToken    string
	vkEncoded    string
	vk           *zkpool.ViewingKey
	dk           *mlkem.DecapsulationKey1024
	birthdayLeaf uint64
	scannedUntil uint64
	matched      []CompactOutput
	matchedSet   map[uint64]struct{}
	subs         map[*sseSub]struct{}
}

type persistedAccount struct {
	ViewingKey   string          `json:"viewing_key"`
	BirthdayLeaf uint64          `json:"birthday_leaf"`
	ScannedUntil uint64          `json:"scanned_until"`
	Matched      []CompactOutput `json:"matched"`
}

type persistedState struct {
	UpstreamHeight uint64             `json:"upstream_height"`
	UpstreamRoot   string             `json:"upstream_root"`
	UpstreamMinFee uint64             `json:"upstream_min_fee"`
	IndexedOutputs uint64             `json:"indexed_outputs"`
	Accounts       []persistedAccount `json:"accounts"`
}

// Server is a standalone read-only Viewing Key (qtpvk1...) Light Scan Server.
type Server struct {
	cfg           Config
	httpClient    *http.Client
	sseClient     *http.Client
	webhookClient *http.Client
	httpSrv       *http.Server
	listenAddr string

	mu             sync.RWMutex
	accounts       map[string]*accountState // ownerHex -> accountState
	tokenToOwner   map[string]string        // authToken -> ownerHex
	upstreamHeight uint64
	upstreamRoot   string
	upstreamMinFee uint64
	indexedOutputs uint64
	dirty          bool

	sseConnected      atomic.Bool
	totalScanned      atomic.Uint64
	totalMatched      atomic.Uint64
	webhooksDelivered atomic.Uint64
	webhooksFailed    atomic.Uint64
	webhookCh         chan WebhookEvent
	syncWakeCh        chan struct{}
	syncMu          sync.Mutex
	saveMu          sync.Mutex
	started         time.Time
	cancel          context.CancelFunc
	stopOnce        sync.Once
	wg              sync.WaitGroup
}

// Start initializes the read-only Light Scan Server, restores any persisted index from DataDir,
// registers any pre-configured InitialViewKeys, starts the hardened HTTP API, and begins
// background compact-output catch-up + live upstream SSE indexing.
func Start(cfg Config) (*Server, error) {
	if strings.TrimSpace(cfg.UpstreamRPC) == "" {
		cfg.UpstreamRPC = DefaultUpstreamRPC
	}
	cfg.UpstreamRPC = strings.TrimRight(strings.TrimSpace(cfg.UpstreamRPC), "/")
	if strings.TrimSpace(cfg.ListenAddr) == "" {
		cfg.ListenAddr = DefaultListenAddr
	}
	if cfg.MaxAccounts <= 0 {
		cfg.MaxAccounts = DefaultMaxAccounts
	}
	if cfg.Workers <= 0 {
		cfg.Workers = runtime.NumCPU()
		if cfg.Workers < 1 {
			cfg.Workers = 1
		}
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = DefaultPollInterval
	}
	cfg.WebhookURL = strings.TrimSpace(cfg.WebhookURL)
	if err := validateWebhookURL(cfg.WebhookURL, cfg.AllowPrivateWebhook); err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	var webhookCh chan WebhookEvent
	if cfg.WebhookURL != "" {
		webhookCh = make(chan WebhookEvent, webhookQueueCapacity)
	}
	webhookClient := newWebhookHTTPClient(cfg.AllowPrivateWebhook, 10*time.Second)
	s := &Server{
		cfg:           cfg,
		httpClient:    newUpstreamHTTPClient(cfg.TorProxy, 30*time.Second),
		sseClient:     newUpstreamHTTPClient(cfg.TorProxy, 0),
		webhookClient: webhookClient,
		accounts:     make(map[string]*accountState),
		tokenToOwner: make(map[string]string),
		webhookCh:    webhookCh,
		syncWakeCh:   make(chan struct{}, 1),
		started:      time.Now(),
		cancel:       cancel,
	}

	if cfg.DataDir != "" {
		if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
			cancel()
			return nil, fmt.Errorf("create scan-server data dir: %w", err)
		}
		if err := s.loadState(); err != nil {
			cancel()
			return nil, fmt.Errorf("load scan-server state: %w", err)
		}
	}

	for _, rawVK := range cfg.InitialViewKeys {
		trimmed := strings.TrimSpace(rawVK)
		if trimmed == "" {
			continue
		}
		if _, err := s.RegisterViewingKey(trimmed, 0); err != nil {
			cancel()
			return nil, fmt.Errorf("register initial viewing key: %w", err)
		}
	}

	if err := s.startHTTP(); err != nil {
		cancel()
		return nil, err
	}

	s.wg.Add(2)
	go func() {
		defer s.wg.Done()
		s.syncLoop(ctx)
	}()
	go func() {
		defer s.wg.Done()
		s.sseLoop(ctx)
	}()
	if s.webhookCh != nil {
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.webhookLoop(ctx)
		}()
	}

	return s, nil
}

// Addr returns the actual bound HTTP address (useful when ListenAddr uses port :0 in tests).
func (s *Server) Addr() string {
	return s.listenAddr
}

// Stop gracefully shuts down the HTTP server, upstream sync workers, flushes persistent state,
// and zeroizes all in-memory ML-KEM-1024 viewing seeds.
func (s *Server) Stop() {
	s.stopOnce.Do(func() {
		s.cancel()
		if s.httpSrv != nil {
			shCtx, shCancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = s.httpSrv.Shutdown(shCtx)
			shCancel()
		}
		// Signal all subscriber goroutines to exit cleanly without closing ch (avoids send-on-closed panic).
		s.mu.Lock()
		for _, acc := range s.accounts {
			for sub := range acc.subs {
				sub.closeDone()
				delete(acc.subs, sub)
			}
		}
		s.mu.Unlock()

		s.wg.Wait()
		_ = s.saveState()

		// Zeroize all in-memory viewing key seeds on shutdown.
		s.mu.Lock()
		for _, acc := range s.accounts {
			if acc.vk != nil {
				clear(acc.vk.DecapKeySeed[:])
			}
			acc.vkEncoded = ""
		}
		s.mu.Unlock()
	})
}

// RegisterViewingKey validates and registers a read-only qtpvk1... viewing key.
// Idempotent: re-registering an existing key returns its current status & token cleanly.
func (s *Server) RegisterViewingKey(encoded string, birthdayLeaf uint64) (*RegisterResponse, error) {
	vk, err := zkpool.ParseViewingKey(encoded)
	if err != nil {
		return nil, err
	}
	dk, err := mlkem.NewDecapsulationKey1024(vk.DecapKeySeed[:])
	if err != nil {
		return nil, fmt.Errorf("expand ML-KEM-1024 viewing key: %w", err)
	}
	ownerHex := vk.OwnerPK.Hex()
	authToken := DeriveAccountAuthToken(vk)
	canonicalVK := vk.Encode()

	s.mu.Lock()
	if existing, ok := s.accounts[ownerHex]; ok {
		// If caller requests an earlier birthday leaf, rewind this account's scan cursor cleanly.
		if birthdayLeaf < existing.birthdayLeaf {
			existing.birthdayLeaf = birthdayLeaf
			if birthdayLeaf < existing.scannedUntil {
				existing.scannedUntil = birthdayLeaf
			}
			s.dirty = true
		}
		resp := &RegisterResponse{
			OwnerPK:      ownerHex,
			AuthToken:    existing.authToken,
			BirthdayLeaf: existing.birthdayLeaf,
			ScannedUntil: existing.scannedUntil,
			MatchedCount: len(existing.matched),
			CatchingUp:   existing.scannedUntil < s.indexedOutputs,
		}
		s.mu.Unlock()
		s.wakeSync()
		_ = s.saveState()
		return resp, nil
	}
	if len(s.accounts) >= s.cfg.MaxAccounts {
		s.mu.Unlock()
		return nil, fmt.Errorf("scan server reached max accounts limit (%d)", s.cfg.MaxAccounts)
	}
	acc := &accountState{
		ownerHex:     ownerHex,
		authToken:    authToken,
		vkEncoded:    canonicalVK,
		vk:           vk,
		dk:           dk,
		birthdayLeaf: birthdayLeaf,
		scannedUntil: birthdayLeaf,
		matched:      make([]CompactOutput, 0),
		matchedSet:   make(map[uint64]struct{}),
		subs:         make(map[*sseSub]struct{}),
	}
	s.accounts[ownerHex] = acc
	s.tokenToOwner[authToken] = ownerHex
	s.dirty = true
	catchingUp := acc.scannedUntil < s.indexedOutputs || s.indexedOutputs == 0
	s.mu.Unlock()

	s.wakeSync()
	_ = s.saveState()
	return &RegisterResponse{
		OwnerPK:      ownerHex,
		AuthToken:    authToken,
		BirthdayLeaf: birthdayLeaf,
		ScannedUntil: birthdayLeaf,
		MatchedCount: 0,
		CatchingUp:   catchingUp,
	}, nil
}

// UnregisterByToken removes an account by its X-Scan-Token and wipes its in-memory seed.
func (s *Server) UnregisterByToken(token string) bool {
	ownerHex, ok := s.lookupOwnerByToken(token)
	if !ok {
		return false
	}
	s.mu.Lock()
	acc, exists := s.accounts[ownerHex]
	if !exists {
		s.mu.Unlock()
		return false
	}
	for sub := range acc.subs {
		sub.closeDone()
		delete(acc.subs, sub)
	}
	if acc.vk != nil {
		clear(acc.vk.DecapKeySeed[:])
	}
	delete(s.tokenToOwner, acc.authToken)
	delete(s.accounts, ownerHex)
	s.dirty = true
	s.mu.Unlock()
	_ = s.saveState()
	return true
}

func (s *Server) lookupOwnerByToken(token string) (string, bool) {
	token = strings.TrimSpace(token)
	if token == "" {
		return "", false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	// Constant-time scan over map keys to eliminate timing side-channels across accounts.
	var matchedOwner string
	found := false
	for tok, owner := range s.tokenToOwner {
		if subtle.ConstantTimeCompare([]byte(tok), []byte(token)) == 1 {
			matchedOwner = owner
			found = true
		}
	}
	return matchedOwner, found
}

// Status returns non-sensitive public operational metrics.
func (s *Server) Status() StatusResponse {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return StatusResponse{
		Brand:             "QuantaPay Light Scan Server",
		NodeVersion:       buildinfo.Version,
		UpstreamRPC:       s.cfg.UpstreamRPC,
		UpstreamHeight:    s.upstreamHeight,
		UpstreamRoot:      s.upstreamRoot,
		UpstreamMinFee:    s.upstreamMinFee,
		IndexedOutputs:    s.indexedOutputs,
		AccountsCount:     len(s.accounts),
		MaxAccounts:       s.cfg.MaxAccounts,
		PublicRegister:    s.cfg.AllowPublicRegister,
		SSEConnected:      s.sseConnected.Load(),
		TotalMatchedNotes: s.totalMatched.Load(),
		TotalOutputsScan:  s.totalScanned.Load(),
		WebhookEnabled:    s.webhookCh != nil,
		WebhooksDelivered: s.webhooksDelivered.Load(),
		WebhooksFailed:    s.webhooksFailed.Load(),
		UptimeSec:         int64(time.Since(s.started).Seconds()),
	}
}

// QueryNotes returns ONLY the matched raw CompactOutputs for the authenticated account
// starting at leaf index >= since. Runs strictly in O(log M + limit) RAM with zero disk/network scan!
func (s *Server) QueryNotes(authToken string, since uint64, limit int) (*NotesResponse, error) {
	ownerHex, ok := s.lookupOwnerByToken(authToken)
	if !ok {
		return nil, errors.New("unauthorized: invalid or missing X-Scan-Token")
	}
	if limit <= 0 || limit > MaxNotesPageLimit {
		limit = MaxNotesPageLimit
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	acc, exists := s.accounts[ownerHex]
	if !exists {
		return nil, errors.New("account not found")
	}

	// Binary-search first matched note with LeafIndex >= since.
	startIdx := sort.Search(len(acc.matched), func(i int) bool {
		return acc.matched[i].I >= since
	})
	rem := acc.matched[startIdx:]
	hasMore := false
	if len(rem) > limit {
		rem = rem[:limit]
		hasMore = true
	}
	out := make([]CompactOutput, len(rem))
	copy(out, rem)

	nextSince := acc.scannedUntil
	if hasMore && len(out) > 0 {
		nextSince = out[len(out)-1].I + 1
	} else if len(out) > 0 && out[len(out)-1].I+1 > nextSince {
		nextSince = out[len(out)-1].I + 1
	}

	return &NotesResponse{
		Height:         s.upstreamHeight,
		StateRoot:      s.upstreamRoot,
		MinTxFee:       s.upstreamMinFee,
		IndexedOutputs: s.indexedOutputs,
		ScannedUntil:   acc.scannedUntil,
		NextSince:      nextSince,
		HasMore:        hasMore,
		CatchingUp:     acc.scannedUntil < s.indexedOutputs,
		TotalMatched:   len(acc.matched),
		CompactOutputs: out,
	}, nil
}

// SyncNow triggers an immediate synchronous catch-up pass against upstream /api/outputs/compact.
// Exposed for deterministic testing and immediate startup sync.
func (s *Server) SyncNow(ctx context.Context) error {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		cursor, hasAccounts := s.minSyncCursor()
		if !hasAccounts {
			// Still keep upstream height/root fresh if no accounts registered yet.
			_ = s.refreshUpstreamTip(ctx)
			return nil
		}

		page, err := s.fetchCompactPage(ctx, cursor, DefaultCompactBatch)
		if err != nil {
			return err
		}
		s.applyCompactBatch(page.Height, page.StateRoot, page.MinTxFee, page.NextSince, page.CompactOutputs, nil)

		if !page.HasMore || len(page.CompactOutputs) == 0 || page.NextSince <= cursor {
			break
		}
	}
	_ = s.saveState()
	return nil
}

func (s *Server) wakeSync() {
	select {
	case s.syncWakeCh <- struct{}{}:
	default:
	}
}

func (s *Server) syncLoop(ctx context.Context) {
	// Immediate initial catch-up on startup.
	if err := s.SyncNow(ctx); err != nil && ctx.Err() == nil {
		log.Printf("[scan-server] initial sync warning: %v", err)
	}

	ticker := time.NewTicker(s.cfg.PollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-s.syncWakeCh:
			if err := s.SyncNow(ctx); err != nil && ctx.Err() == nil {
				log.Printf("[scan-server] catch-up sync warning: %v", err)
			}
		case <-ticker.C:
			// If SSE is healthy and all accounts are caught up, skip redundant HTTP polling.
			if s.sseConnected.Load() && !s.anyAccountBehind() {
				continue
			}
			if err := s.SyncNow(ctx); err != nil && ctx.Err() == nil {
				log.Printf("[scan-server] fallback sync warning: %v", err)
			}
		}
	}
}

func (s *Server) minSyncCursor() (uint64, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.accounts) == 0 {
		return s.indexedOutputs, false
	}
	var minCur uint64
	first := true
	for _, acc := range s.accounts {
		if first || acc.scannedUntil < minCur {
			minCur = acc.scannedUntil
			first = false
		}
	}
	return minCur, true
}

func (s *Server) anyAccountBehind() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, acc := range s.accounts {
		if acc.scannedUntil < s.indexedOutputs {
			return true
		}
	}
	return false
}

type upstreamCompactPage struct {
	Height         uint64          `json:"height"`
	StateRoot      string          `json:"state_root"`
	MinTxFee       uint64          `json:"min_tx_fee"`
	NextSince      uint64          `json:"next_since"`
	HasMore        bool            `json:"has_more"`
	CompactOutputs []CompactOutput `json:"compact_outputs"`
}

func (s *Server) fetchCompactPage(ctx context.Context, since uint64, limit int) (*upstreamCompactPage, error) {
	url := fmt.Sprintf("%s/api/outputs/compact?since=%d&limit=%d", s.cfg.UpstreamRPC, since, limit)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "pqpay-scan-server/1.0")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upstream %s returned HTTP %d", url, resp.StatusCode)
	}
	var page upstreamCompactPage
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&page); err != nil {
		return nil, fmt.Errorf("decode compact outputs: %w", err)
	}
	return &page, nil
}

func (s *Server) refreshUpstreamTip(ctx context.Context) error {
	url := s.cfg.UpstreamRPC + "/api/status"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("upstream status HTTP %d", resp.StatusCode)
	}
	var st struct {
		Height    uint64 `json:"height"`
		StateRoot string `json:"state_root"`
		MinTxFee  uint64 `json:"min_tx_fee"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&st); err != nil {
		return err
	}
	s.mu.Lock()
	if st.Height >= s.upstreamHeight {
		s.upstreamHeight = st.Height
		s.upstreamRoot = st.StateRoot
		if st.MinTxFee > 0 {
			s.upstreamMinFee = st.MinTxFee
		}
	}
	s.mu.Unlock()
	return nil
}

// sseLoop subscribes to upstream pqpayd GET /api/events for sub-second real-time indexing.
func (s *Server) sseLoop(ctx context.Context) {
	for {
		if ctx.Err() != nil {
			return
		}
		err := s.streamUpstreamSSE(ctx)
		s.sseConnected.Store(false)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			log.Printf("[scan-server] upstream SSE disconnected (%v), reconnecting in 3s...", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(3 * time.Second):
		}
	}
}

type upstreamSSEBlock struct {
	Height          uint64          `json:"height"`
	StateRoot       string          `json:"state_root"`
	MinTxFee        uint64          `json:"min_tx_fee"`
	NextLeafIndex   uint64          `json:"next_leaf_index"`
	Outputs         []CompactOutput `json:"outputs"`
	SpentNullifiers []string        `json:"spent_nullifiers,omitempty"`
}

func (s *Server) streamUpstreamSSE(ctx context.Context) error {
	url := s.cfg.UpstreamRPC + "/api/events"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("User-Agent", "pqpay-scan-server/1.0")
	resp, err := s.sseClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("upstream SSE HTTP %d", resp.StatusCode)
	}
	s.sseConnected.Store(true)

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 64<<10), 16<<20)

	var eventName string
	var dataBuf strings.Builder

	dispatch := func() {
		if eventName == "block" && dataBuf.Len() > 0 {
			var ev upstreamSSEBlock
			if err := json.Unmarshal([]byte(dataBuf.String()), &ev); err == nil {
				s.handleSSEBlock(ev)
			}
		}
		eventName = ""
		dataBuf.Reset()
	}

	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			dispatch()
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "event:") {
			eventName = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		} else if strings.HasPrefix(line, "data:") {
			if dataBuf.Len() > 0 {
				dataBuf.WriteByte('\n')
			}
			dataBuf.WriteString(strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	return scanner.Err()
}

func (s *Server) handleSSEBlock(ev upstreamSSEBlock) {
	s.mu.RLock()
	curIndexed := s.indexedOutputs
	s.mu.RUnlock()

	expectedStart := ev.NextLeafIndex
	if uint64(len(ev.Outputs)) <= ev.NextLeafIndex {
		expectedStart = ev.NextLeafIndex - uint64(len(ev.Outputs))
	}
	// If we missed earlier outputs while disconnected, wake full compact catch-up first!
	if expectedStart > curIndexed {
		s.wakeSync()
		return
	}
	s.applyCompactBatch(ev.Height, ev.StateRoot, ev.MinTxFee, ev.NextLeafIndex, ev.Outputs, ev.SpentNullifiers)
	_ = s.saveState()
}

type scanAccountSnapshot struct {
	ownerHex     string
	ownerPK      stark.Digest
	dk           *mlkem.DecapsulationKey1024
	scannedUntil uint64
}

// applyCompactBatch scans a batch of raw CompactOutputs in parallel across CPU cores
// against every registered read-only ViewingKey whose scan cursor covers the batch,
// stores ONLY matched raw CompactOutputs per account, and pushes real-time per-account SSE events.
func (s *Server) applyCompactBatch(
	height uint64,
	stateRoot string,
	minTxFee uint64,
	nextSince uint64,
	outputs []CompactOutput,
	spentNullifiers []string,
) {
	// Snapshot immutable account decapsulation keys under read lock before parallel CPU scan.
	s.mu.RLock()
	snaps := make([]scanAccountSnapshot, 0, len(s.accounts))
	for _, acc := range s.accounts {
		snaps = append(snaps, scanAccountSnapshot{
			ownerHex:     acc.ownerHex,
			ownerPK:      acc.vk.OwnerPK,
			dk:           acc.dk,
			scannedUntil: acc.scannedUntil,
		})
	}
	s.mu.RUnlock()

	type matchedItem struct {
		co          CompactOutput
		valueAtomic uint64
		memo        string
	}
	matchedByAccount := make([][]matchedItem, len(snaps))
	if len(outputs) > 0 && len(snaps) > 0 {
		workers := s.cfg.Workers
		if workers > len(outputs) {
			workers = len(outputs)
		}
		if workers <= 1 || len(outputs) < 16 {
			for _, co := range outputs {
				for ai, acc := range snaps {
					if co.I < acc.scannedUntil {
						continue
					}
					if val, memo, ok := decryptCompactOutput(acc.dk, acc.ownerPK, co); ok {
						matchedByAccount[ai] = append(matchedByAccount[ai], matchedItem{co: co, valueAtomic: val, memo: memo})
					}
				}
			}
		} else {
			perWorker := make([][][]matchedItem, workers)
			chunk := (len(outputs) + workers - 1) / workers
			var wg sync.WaitGroup
			for w := 0; w < workers; w++ {
				lo := w * chunk
				if lo >= len(outputs) {
					break
				}
				hi := lo + chunk
				if hi > len(outputs) {
					hi = len(outputs)
				}
				perWorker[w] = make([][]matchedItem, len(snaps))
				wg.Add(1)
				go func(wi, from, to int) {
					defer wg.Done()
					local := perWorker[wi]
					for i := from; i < to; i++ {
						co := outputs[i]
						for ai, acc := range snaps {
							if co.I < acc.scannedUntil {
								continue
							}
							if val, memo, ok := decryptCompactOutput(acc.dk, acc.ownerPK, co); ok {
								local[ai] = append(local[ai], matchedItem{co: co, valueAtomic: val, memo: memo})
							}
						}
					}
				}(w, lo, hi)
			}
			wg.Wait()
			for w := range perWorker {
				for ai := range snaps {
					if len(perWorker[w][ai]) > 0 {
						matchedByAccount[ai] = append(matchedByAccount[ai], perWorker[w][ai]...)
					}
				}
			}
		}
		s.totalScanned.Add(uint64(len(outputs)))
	}

	var batchEnd uint64
	if len(outputs) > 0 {
		batchEnd = outputs[len(outputs)-1].I + 1
	}
	if nextSince > batchEnd {
		batchEnd = nextSince
	}

	type sseNotify struct {
		subs  []*sseSub
		frame []byte
	}
	var notifications []sseNotify
	var webhookEvents []WebhookEvent

	s.mu.Lock()
	prevIndexed := s.indexedOutputs
	if height >= s.upstreamHeight {
		s.upstreamHeight = height
		if stateRoot != "" {
			s.upstreamRoot = stateRoot
		}
		if minTxFee > 0 {
			s.upstreamMinFee = minTxFee
		}
	}
	if batchEnd > s.indexedOutputs {
		s.indexedOutputs = batchEnd
		s.dirty = true
	}

	for ai, snap := range snaps {
		acc, ok := s.accounts[snap.ownerHex]
		if !ok {
			continue
		}
		var newlyAdded []CompactOutput
		if len(matchedByAccount[ai]) > 0 {
			for _, item := range matchedByAccount[ai] {
				co := item.co
				if _, dup := acc.matchedSet[co.I]; dup {
					continue
				}
				acc.matchedSet[co.I] = struct{}{}
				acc.matched = append(acc.matched, co)
				newlyAdded = append(newlyAdded, co)
				s.totalMatched.Add(1)
				s.dirty = true
				if s.webhookCh != nil {
					webhookEvents = append(webhookEvents, buildPaymentWebhookEvent(snap.ownerHex, co, item.valueAtomic, item.memo))
				}
			}
			if len(newlyAdded) > 0 {
				sort.Slice(acc.matched, func(i, j int) bool {
					return acc.matched[i].I < acc.matched[j].I
				})
			}
		}
		// Advance account's scan cursor only when the batch bridged from its current cursor cleanly.
		var batchStart uint64
		if len(outputs) > 0 {
			batchStart = outputs[0].I
		} else {
			batchStart = batchEnd
		}
		if acc.scannedUntil >= batchStart && batchEnd > acc.scannedUntil {
			acc.scannedUntil = batchEnd
			s.dirty = true
		} else if len(outputs) == 0 && batchEnd > acc.scannedUntil && acc.scannedUntil >= prevIndexed {
			acc.scannedUntil = batchEnd
			s.dirty = true
		}

		// Push real-time per-account SSE notification if any subscriber is listening.
		if len(acc.subs) > 0 && (len(newlyAdded) > 0 || len(spentNullifiers) > 0 || height > 0) {
			ev := AccountBlockEvent{
				Height:          s.upstreamHeight,
				StateRoot:       s.upstreamRoot,
				MinTxFee:        s.upstreamMinFee,
				ScannedUntil:    acc.scannedUntil,
				CompactOutputs:  newlyAdded,
				SpentNullifiers: spentNullifiers,
			}
			if raw, err := json.Marshal(ev); err == nil {
				frame := []byte(fmt.Sprintf("event: block\ndata: %s\n\n", raw))
				subList := make([]*sseSub, 0, len(acc.subs))
				for sub := range acc.subs {
					subList = append(subList, sub)
				}
				notifications = append(notifications, sseNotify{subs: subList, frame: frame})
			}
		}
	}
	s.mu.Unlock()

	for _, n := range notifications {
		for _, sub := range n.subs {
			select {
			case <-sub.done:
			case sub.ch <- n.frame:
			default:
			}
		}
	}
	for _, wev := range webhookEvents {
		s.enqueueWebhook(wev)
	}
}

// matchesCompactOutput runs zero-SpendKey ML-KEM-1024 decapsulation, 1-byte ViewTag fast-reject
// (99.6% rejected before AES/Poseidon), AES-256-GCM decryption, and full Poseidon NoteCommitment
// verification to confirm whether co cryptographically belongs to (dk, ownerPK).
func matchesCompactOutput(dk *mlkem.DecapsulationKey1024, ownerPK stark.Digest, co CompactOutput) bool {
	_, _, ok := decryptCompactOutput(dk, ownerPK, co)
	return ok
}

func decryptCompactOutput(dk *mlkem.DecapsulationKey1024, ownerPK stark.Digest, co CompactOutput) (uint64, string, bool) {
	if dk == nil || pqcrypto.KEMAlgorithmID(co.Alg) != pqcrypto.KEMAlgMLKEM1024 || len(co.KEM) != mlkem.CiphertextSize1024 {
		return 0, "", false
	}
	sharedSecret, err := dk.Decapsulate(co.KEM)
	if err != nil {
		return 0, "", false
	}
	if pqcrypto.ComputeViewTag(sharedSecret) != co.VT {
		return 0, "", false
	}
	aeadKey, err := hkdf.Key(sha3.New256, sharedSecret, co.KEM, "pqpay.zknote.aead.v2", 32)
	if err != nil {
		return 0, "", false
	}
	blk, err := aes.NewCipher(aeadKey)
	if err != nil {
		return 0, "", false
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return 0, "", false
	}
	cmBytes := co.C.Bytes()
	aad := append(cmBytes[:], co.KEM...)
	plain, err := gcm.Open(nil, co.N[:], co.CT, aad)
	if err != nil || len(plain) < 26 {
		return 0, "", false
	}
	val := binary.LittleEndian.Uint64(plain[0:8])
	b0 := binary.LittleEndian.Uint64(plain[8:16])
	b1 := binary.LittleEndian.Uint64(plain[16:24])
	if b0 >= stark.ModP || b1 >= stark.ModP {
		return 0, "", false
	}
	memoLen := int(binary.LittleEndian.Uint16(plain[24:26]))
	if len(plain) != 26+memoLen || memoLen > pqcrypto.MaxMemoSize {
		return 0, "", false
	}
	blinding := [2]stark.Elem{stark.Elem(b0), stark.Elem(b1)}
	recomputed := stark.PoseidonNoteCommitment(stark.NewElem(val), stark.Zero, blinding, ownerPK)
	recB := recomputed.Bytes()
	if subtle.ConstantTimeCompare(recB[:], cmBytes[:]) != 1 {
		return 0, "", false
	}
	return val, string(plain[26 : 26+memoLen]), true
}

// --- Crash-safe persistence (0600 permissions, atomic temp+rename) ---

func (s *Server) stateFilePath() string {
	return filepath.Join(s.cfg.DataDir, "scan-state.json")
}

func (s *Server) loadState() error {
	raw, err := os.ReadFile(s.stateFilePath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var ps persistedState
	if err := json.Unmarshal(raw, &ps); err != nil {
		return fmt.Errorf("parse scan-state.json: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.upstreamHeight = ps.UpstreamHeight
	s.upstreamRoot = ps.UpstreamRoot
	s.upstreamMinFee = ps.UpstreamMinFee
	s.indexedOutputs = ps.IndexedOutputs

	for _, pa := range ps.Accounts {
		vk, err := zkpool.ParseViewingKey(pa.ViewingKey)
		if err != nil {
			continue
		}
		dk, err := mlkem.NewDecapsulationKey1024(vk.DecapKeySeed[:])
		if err != nil {
			continue
		}
		ownerHex := vk.OwnerPK.Hex()
		tok := DeriveAccountAuthToken(vk)
		mset := make(map[uint64]struct{}, len(pa.Matched))
		for _, co := range pa.Matched {
			mset[co.I] = struct{}{}
		}
		sort.Slice(pa.Matched, func(i, j int) bool {
			return pa.Matched[i].I < pa.Matched[j].I
		})
		s.accounts[ownerHex] = &accountState{
			ownerHex:     ownerHex,
			authToken:    tok,
			vkEncoded:    vk.Encode(),
			vk:           vk,
			dk:           dk,
			birthdayLeaf: pa.BirthdayLeaf,
			scannedUntil: pa.ScannedUntil,
			matched:      pa.Matched,
			matchedSet:   mset,
			subs:         make(map[*sseSub]struct{}),
		}
		s.tokenToOwner[tok] = ownerHex
		s.totalMatched.Add(uint64(len(pa.Matched)))
	}
	return nil
}

func (s *Server) saveState() error {
	if s.cfg.DataDir == "" {
		return nil
	}
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.Lock()
	if !s.dirty {
		s.mu.Unlock()
		return nil
	}
	ps := persistedState{
		UpstreamHeight: s.upstreamHeight,
		UpstreamRoot:   s.upstreamRoot,
		UpstreamMinFee: s.upstreamMinFee,
		IndexedOutputs: s.indexedOutputs,
		Accounts:       make([]persistedAccount, 0, len(s.accounts)),
	}
	for _, acc := range s.accounts {
		matchedCopy := make([]CompactOutput, len(acc.matched))
		copy(matchedCopy, acc.matched)
		ps.Accounts = append(ps.Accounts, persistedAccount{
			ViewingKey:   acc.vkEncoded,
			BirthdayLeaf: acc.birthdayLeaf,
			ScannedUntil: acc.scannedUntil,
			Matched:      matchedCopy,
		})
	}
	s.dirty = false
	s.mu.Unlock()

	raw, err := json.Marshal(ps)
	if err != nil {
		return err
	}
	tmp := s.stateFilePath() + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.stateFilePath())
}

// --- Hardened HTTP API (CORS, Security Headers, Gzip, Constant-Time Auth) ---

func (s *Server) startHTTP() error {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/api/scan/status", s.withCORS(s.handleStatus))
	mux.HandleFunc("/api/scan/register", s.withCORS(s.handleRegister))
	mux.HandleFunc("/api/scan/unregister", s.withCORS(s.handleUnregister))
	mux.HandleFunc("/api/scan/notes", s.withCORS(s.handleNotes))
	mux.HandleFunc("/api/scan/events", s.withCORS(s.handleAccountEvents))

	ln, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen scan-server %s: %w", s.cfg.ListenAddr, err)
	}
	s.listenAddr = ln.Addr().String()
	s.httpSrv = &http.Server{
		Addr:              s.listenAddr,
		Handler:           withScanSecurityHeaders(mux),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		if err := s.httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("[scan-server] HTTP error: %v", err)
		}
	}()
	return nil
}

func (s *Server) withCORS(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Scan-Token")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next(w, r)
	}
}

func withScanSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func writeScanJSON(w http.ResponseWriter, r *http.Request, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Vary", "Accept-Encoding")
	if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
		w.Header().Set("Content-Encoding", "gzip")
		w.WriteHeader(code)
		gz, err := gzip.NewWriterLevel(w, gzip.BestSpeed)
		if err == nil {
			_ = json.NewEncoder(gz).Encode(v)
			_ = gz.Close()
			return
		}
	}
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) authorizeAdmin(r *http.Request) bool {
	if s.cfg.APIToken == "" {
		return s.cfg.AllowPublicRegister
	}
	const bearerPrefix = "Bearer "
	hdr := r.Header.Get("Authorization")
	if !strings.HasPrefix(hdr, bearerPrefix) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(hdr[len(bearerPrefix):]), []byte(s.cfg.APIToken)) == 1
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeScanJSON(w, r, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	writeScanJSON(w, r, http.StatusOK, s.Status())
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeScanJSON(w, r, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	if !s.authorizeAdmin(r) {
		writeScanJSON(w, r, http.StatusUnauthorized, map[string]string{"error": "admin Bearer token required (public registration disabled)"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeScanJSON(w, r, http.StatusBadRequest, map[string]string{"error": "invalid JSON request"})
		return
	}
	resp, err := s.RegisterViewingKey(req.ViewingKey, req.BirthdayLeaf)
	if err != nil {
		writeScanJSON(w, r, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeScanJSON(w, r, http.StatusOK, resp)
}

func (s *Server) handleUnregister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeScanJSON(w, r, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	tok := strings.TrimSpace(r.Header.Get("X-Scan-Token"))
	if !s.UnregisterByToken(tok) {
		writeScanJSON(w, r, http.StatusUnauthorized, map[string]string{"error": "invalid or unknown X-Scan-Token"})
		return
	}
	writeScanJSON(w, r, http.StatusOK, map[string]any{"status": "unregistered"})
}

func (s *Server) handleNotes(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeScanJSON(w, r, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	tok := strings.TrimSpace(r.Header.Get("X-Scan-Token"))
	var since uint64
	if raw := strings.TrimSpace(r.URL.Query().Get("since")); raw != "" {
		v, err := strconv.ParseUint(raw, 10, 64)
		if err != nil {
			writeScanJSON(w, r, http.StatusBadRequest, map[string]string{"error": "invalid since parameter"})
			return
		}
		since = v
	}
	limit := MaxNotesPageLimit
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err == nil && v > 0 {
			limit = v
		}
	}
	resp, err := s.QueryNotes(tok, since, limit)
	if err != nil {
		writeScanJSON(w, r, http.StatusUnauthorized, map[string]string{"error": err.Error()})
		return
	}
	writeScanJSON(w, r, http.StatusOK, resp)
}

func (s *Server) handleAccountEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeScanJSON(w, r, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeScanJSON(w, r, http.StatusInternalServerError, map[string]string{"error": "streaming unsupported"})
		return
	}
	tok := strings.TrimSpace(r.Header.Get("X-Scan-Token"))
	ownerHex, valid := s.lookupOwnerByToken(tok)
	if !valid {
		writeScanJSON(w, r, http.StatusUnauthorized, map[string]string{"error": "invalid or missing X-Scan-Token"})
		return
	}

	sub := &sseSub{
		ch:   make(chan []byte, 32),
		done: make(chan struct{}),
	}
	s.mu.Lock()
	acc, exists := s.accounts[ownerHex]
	if !exists {
		s.mu.Unlock()
		writeScanJSON(w, r, http.StatusUnauthorized, map[string]string{"error": "account not found"})
		return
	}
	if len(acc.subs) >= 16 {
		s.mu.Unlock()
		writeScanJSON(w, r, http.StatusServiceUnavailable, map[string]string{"error": "too many SSE connections for account"})
		return
	}
	acc.subs[sub] = struct{}{}
	initEv := AccountBlockEvent{
		Height:       s.upstreamHeight,
		StateRoot:    s.upstreamRoot,
		MinTxFee:     s.upstreamMinFee,
		ScannedUntil: acc.scannedUntil,
	}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		if a, ok := s.accounts[ownerHex]; ok {
			if _, present := a.subs[sub]; present {
				delete(a.subs, sub)
			}
		}
		s.mu.Unlock()
		sub.closeDone()
	}()

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	if raw, err := json.Marshal(initEv); err == nil {
		_, _ = fmt.Fprintf(w, "event: hello\ndata: %s\n\n", raw)
		flusher.Flush()
	}

	keepalive := time.NewTicker(20 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-sub.done:
			return
		case frame := <-sub.ch:
			if _, err := w.Write(frame); err != nil {
				return
			}
			flusher.Flush()
		case <-keepalive.C:
			if _, err := w.Write([]byte(": keepalive\n\n")); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

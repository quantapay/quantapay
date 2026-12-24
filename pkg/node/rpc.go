package node

import (
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"pqpay/pkg/buildinfo"
	"pqpay/pkg/governance"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	pqruntime "pqpay/pkg/runtime"
	"pqpay/pkg/staking"
	"pqpay/pkg/stark"
	"pqpay/pkg/zkpool"
)

//go:embed web/index.html
var webFS embed.FS

func (d *Daemon) startRPC() error {
	mux := http.NewServeMux()
	mux.HandleFunc("/", d.handleIndex)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/api/status", withPublicCORS(d.handleStatus))
	mux.HandleFunc("/api/blocks", withPublicCORS(d.handleBlocks))
	mux.HandleFunc("/api/proposals", withPublicCORS(d.handleProposals))

	// Public cold-wallet / web-wallet light-client endpoints (encrypted outputs, compact scan, Merkle paths, payment proofs, real-time SSE & zk-STARK broadcast).
	mux.HandleFunc("/api/outputs", withPublicCORS(d.handleOutputs))
	mux.HandleFunc("/api/outputs/compact", withPublicCORS(d.handleCompactOutputs))
	mux.HandleFunc("/api/events", withPublicCORS(d.handleEvents))
	mux.HandleFunc("/api/merkle/path", withPublicCORS(d.handleMerklePath))
	mux.HandleFunc("/api/merkle/paths", withPublicCORS(d.handleMerklePaths))
	mux.HandleFunc("/api/proof/verify", withPublicCORS(d.handleVerifyPaymentProof))
	mux.HandleFunc("/api/nullifiers/check", withPublicCORS(d.handleCheckNullifiers))
	mux.HandleFunc("/api/tx/submit", withPublicCORS(d.handleSubmitRawTx))

	// Phase 5 public CORS ecosystem endpoints (rate-limited testnet faucet, ML-DSA-87 vaults, ML-DSA-65 staking).
	mux.HandleFunc("/api/faucet", withPublicCORS(d.handleFaucet))
	mux.HandleFunc("/api/vaults", withPublicCORS(d.handleListVaults))
	mux.HandleFunc("/api/vaults/create", withPublicCORS(d.handleCreateVault))
	mux.HandleFunc("/api/vaults/approve", withPublicCORS(d.handleApproveVaultRecovery))
	mux.HandleFunc("/api/vaults/cancel", withPublicCORS(d.handleCancelVaultRecovery))
	mux.HandleFunc("/api/vaults/execute", withPublicCORS(d.handleExecuteVaultRecovery))
	mux.HandleFunc("/api/validators", withPublicCORS(d.handleListValidators))
	mux.HandleFunc("/api/validators/register", withPublicCORS(d.handleRegisterValidator))
	mux.HandleFunc("/api/validators/unbond", withPublicCORS(d.handleUnbondValidator))
	mux.HandleFunc("/api/staking/delegations", withPublicCORS(d.handleListDelegations))
	mux.HandleFunc("/api/staking/delegate", withPublicCORS(d.handleDelegate))
	mux.HandleFunc("/api/staking/undelegate", withPublicCORS(d.handleUndelegate))
	mux.HandleFunc("/api/staking/claim", withPublicCORS(d.handleClaimStakingRewards))

	// Phase 6+ public CORS Trustless Cross-Chain Atomic Swaps & P2P Maker/Taker Orderbook.
	mux.HandleFunc("/api/swaps", withPublicCORS(d.handleListSwaps))
	mux.HandleFunc("/api/swaps/create", withPublicCORS(d.handleCreateSwap))
	mux.HandleFunc("/api/swaps/claim", withPublicCORS(d.handleClaimSwap))
	mux.HandleFunc("/api/swaps/refund", withPublicCORS(d.handleRefundSwap))
	mux.HandleFunc("/api/swaps/punish", withPublicCORS(d.handlePunishSwap))
	mux.HandleFunc("/api/swaps/offers", withPublicCORS(d.handleListSwapOffers))
	mux.HandleFunc("/api/swaps/offers/post", withPublicCORS(d.handlePostSwapOffer))
	mux.HandleFunc("/api/swaps/offers/take", withPublicCORS(d.handleTakeSwapOffer))
	mux.HandleFunc("/api/swaps/offers/link", withPublicCORS(d.handleLinkSwapFill))
	mux.HandleFunc("/api/swaps/offers/cancel", withPublicCORS(d.handleCancelSwapOffer))

	// Phase 10.5A Real-World Commerce: SHA3-verified short PQ pointers (qtp1s...) & ML-DSA-87 @handles.
	mux.HandleFunc("/api/directory/register", withPublicCORS(d.handleDirectoryRegister))
	mux.HandleFunc("/api/directory/resolve", withPublicCORS(d.handleDirectoryResolve))
	mux.HandleFunc("/api/directory/list", withPublicCORS(d.handleDirectoryList))

	// Phase 10.5B USD-Targeted Auto-MinTxFee BFT 2/3 TWAP Oracle & Stage-1 Non-Custodial Stablecoin Quotes.
	mux.HandleFunc("/api/oracle/status", withPublicCORS(d.handleOracleStatus))
	mux.HandleFunc("/api/oracle/vote", withPublicCORS(d.handleOracleVote))
	mux.HandleFunc("/api/commerce/stable-quote", withPublicCORS(d.handleStableQuote))

	// Phase 10.5C Native Zero-Custody USD/Stablecoin-Mapped & Yield-Funded L1 Subscription Vault.
	mux.HandleFunc("/api/subscriptions", withPublicCORS(d.handleListSubscriptions))
	mux.HandleFunc("/api/subscriptions/create", withPublicCORS(d.handleCreateSubscription))
	mux.HandleFunc("/api/subscriptions/pull", withPublicCORS(d.handlePullSubscription))
	mux.HandleFunc("/api/subscriptions/topup", withPublicCORS(d.handleTopUpSubscription))
	mux.HandleFunc("/api/subscriptions/cancel", withPublicCORS(d.handleCancelSubscription))

	// Wallet inspection & mutating endpoints protected by Bearer --api-token.
	mux.HandleFunc("/api/wallet", d.requireBearer(d.handleWallet))
	mux.HandleFunc("/api/wallet/new", d.requireAuth(d.handleNewWallet))
	mux.HandleFunc("/api/tx/send", d.requireAuth(d.handleSendTx))
	mux.HandleFunc("/api/gov/propose", d.requireAuth(d.handlePropose))
	mux.HandleFunc("/api/gov/vote", d.requireAuth(d.handleVote))
	mux.HandleFunc("/api/gov/tally", d.requireAuth(d.handleTally))

	ln, err := net.Listen("tcp", d.cfg.RPCListen)
	if err != nil {
		return fmt.Errorf("listen RPC %s: %w", d.cfg.RPCListen, err)
	}
	d.httpSrv = &http.Server{
		Addr:              ln.Addr().String(),
		Handler:           withSecurityHeaders(d.rpcLimiter.Middleware(mux)),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		if err := d.httpSrv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("[pqpayd] RPC server error: %v", err)
		}
	}()
	return nil
}

func withPublicCORS(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next(w, r)
	}
}

func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func (d *Daemon) requireBearer(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d.cfg.APIToken != "" {
			const bearerPrefix = "Bearer "
			hdr := r.Header.Get("Authorization")
			if !strings.HasPrefix(hdr, bearerPrefix) || subtle.ConstantTimeCompare([]byte(hdr[len(bearerPrefix):]), []byte(d.cfg.APIToken)) != 1 {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "invalid or missing Bearer API token"})
				return
			}
		}
		next(w, r)
	}
}

func (d *Daemon) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return d.requireBearer(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
			return
		}
		next(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (d *Daemon) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	data, err := webFS.ReadFile("web/index.html")
	if err != nil {
		http.Error(w, "UI unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(data)
}

func (d *Daemon) handleStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	rt := d.host.ActiveRuntime()
	curves := d.net.NegotiatedCurves()
	curveName := "PQ-TLS-1.3 (waiting for peers)"
	if len(curves) > 0 {
		curveName = curves[0].String()
	}
	d.mu.Lock()
	memSize := len(d.mempool)
	d.mu.Unlock()

	pol := d.pool.Policy()
	d.bft.mu.Lock()
	bftEnabled := len(d.bft.roster) > 0
	rosterHex := make([]string, len(d.bft.roster))
	for i, id := range d.bft.roster {
		rosterHex[i] = id.Hex()
	}
	quorumReq := d.bft.quorum
	equivs := d.bft.equivocations
	selfValID := d.bft.selfID.Hex()
	selfInRoster := d.bft.selfInRoster
	d.bft.mu.Unlock()

	consensusMode := "Single-Validator"
	if bftEnabled {
		consensusMode = fmt.Sprintf("HotStuff Linear O(N) BFT (%d/%d ML-DSA-65 QC)", quorumReq, len(rosterHex))
	}

	founderEnforced := false
	founderOwnerPK := ""
	if fa := d.pool.FounderAddress(); fa != nil {
		founderEnforced = true
		founderOwnerPK = fa.OwnerPK.Hex()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"brand":                "QuantaPay",
		"ticker":               monetary.Ticker,
		"chain_id":             d.pool.EffectiveChainID(),
		"genesis_time_unix":    d.cfg.GenesisTimeUnix,
		"node_version":         buildinfo.Version,
		"height":               d.pool.Height(),
		"state_root":           d.pool.Root().Hex(),
		"app_state_root":       d.ComputeAppStateRoot().Hex(),
		"total_minted":         d.pool.TotalMinted(),
		"total_minted_qtp":     monetary.FormatQTP(d.pool.TotalMinted()),
		"founder_minted":       d.pool.FounderMinted(),
		"founder_minted_qtp":   monetary.FormatQTP(d.pool.FounderMinted()),
		"founder_enforced":     founderEnforced,
		"founder_owner_pk":     founderOwnerPK,
		"fee_vault":            d.pool.FeeVaultBalance(),
		"fee_vault_qtp":        monetary.FormatQTP(d.pool.FeeVaultBalance()),
		"max_supply":           pol.MaxSupply,
		"max_supply_qtp":       monetary.FormatQTP(pol.MaxSupply),
		"founder_stream_rule":  "90% Validators / 10% Founder lifetime (80/20 per block in Years 0-4, 0% forever Yr 4+)",
		"fee_smoothing_rule":   fmt.Sprintf("%d%% immediate tip / %d%% smoothed vault (%.2f%%/block)", pol.FeeImmediateBps/100, (10000-pol.FeeImmediateBps)/100, float64(pol.FeeVaultReleaseBps)/100.0),
		"peer_count":           d.net.PeerCount(),
		"p2p_addr":             d.net.Addr(),
		"pq_tls_curve":         curveName,
		"zk_tree_depth":        stark.ZKTreeDepth,
		"p2p_dos_guard":        d.net.GuardStats(),
		"p2p_wire_stats":       d.net.WireStats(),
		"rpc_rate_limit":       d.rpcLimiter.Stats(),
		"block_interval_ms":    d.cfg.BlockInterval.Milliseconds(),
		"fast_block_delay_ms":  d.cfg.FastBlockDelay.Milliseconds(),
		"event_driven_bft":     true,
		"hotstuff_linear_bft":  true,
		"sse_enabled":          true,
		"sse_clients":          d.events.ClientCount(),
		"mempool_size":         memSize,
		"validator":            d.cfg.Validator || selfInRoster,
		"validator_id":         selfValID,
		"consensus_mode":       consensusMode,
		"validator_set":        rosterHex,
		"quorum_required":      quorumReq,
		"equivocations":        equivs,
		"uptime_sec":           int(time.Since(d.started).Seconds()),
		"runtime_version":      rt.Version,
		"runtime_name":         rt.Name,
		"min_tx_fee":           d.EffectiveMinFee(),
		"base_min_tx_fee":      d.BaseMinTxFee(),
		"fee_market":           d.feeMarket.Stats(d.BaseMinTxFee()),
		"oracle":               d.oracle.Status(d.pool.Height(), rt.MinTxFee),
		"state_op_mempool":     d.stateOpPoolSize(),
		"weak_subjectivity":    d.pool.WeakSubjectivityStats(),
		"active_pq_algorithms": rt.Crypto.SigAlgorithms,
		"stark_version":        rt.Crypto.ActiveSTARKVersion,
		"stark_soundness_bits": stark.SoundnessBits(),
		"constitutional_lock":  d.host.Constitution().LockMonetarySchedule,
		"constitution_digest":  d.host.Constitution().Digest().Hex(),
		"storage":              d.store.Stats(),
		"disk_kv":              d.pool.DiskKVStats(),
		"output_count":         d.pool.OutputCount(),
		"epoch_rewards":        d.pool.EpochRewardStats(),
		"block_aggregation":    d.pool.BlockAggStats(d.cfg.MaxBlockTxs),
		"fleet_upgrade":        d.FleetUpgradeStatus(),
		"auth_required":        d.cfg.APIToken != "",
		"faucet_enabled":       d.faucet.enabled(),
		"faucet_amount_qtp":    d.faucet.amountQTP,
		"faucet_cooldown_sec":  int(d.faucet.cooldown.Seconds()),
		"vault_count":          len(d.vaults.List()),
		"swap_count":           len(d.swaps.List()),
		"subscription_count":   d.subscriptions.Count(),
		"directory_pointers":    dirPtrCount(d.directory),
		"directory_handles":     dirHandleCount(d.directory),
		"directory_handle_fees": dirHandleFeesEnabled(d.directory),
		"directory_kv":          dirDiskStats(d.directory),
		"active_validators":         len(d.staking.ActiveRoster()),
		"max_validators":            staking.MaxValidators,
		"max_delegation_multiplier": d.staking.Policy().MaxDelegationMultiplier,
		"saturation_cap_bps":        d.staking.Policy().SaturationCapBps,
		"delegation_count":          d.staking.DelegationCount(),
		"staking_kv":                d.staking.DiskStats(),
		"total_active_stake_qtp":    monetary.FormatQTP(d.staking.TotalActiveStake()),
		"quorum_stake_qtp":          monetary.FormatQTP(zkpool.WeightedQuorumThresholdFor(d.staking.TotalVotingWeight(), d.pool.StrictChainID())),
		"require_on_chain_bond":  d.staking.Policy().RequireOnChainBond,
		"staking_epoch_blocks":   d.staking.Policy().EpochBlocks,
		"mvm_schedule":           d.mvmSchedule,
		"next_staking_epoch":     d.staking.NextEpochBoundary(d.pool.Height()),
	})
}

func (d *Daemon) handleBlocks(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	blocks := d.pool.RecentBlocks(20)
	type blockDTO struct {
		Height             uint64 `json:"height"`
		Round              uint64 `json:"round"`
		Timestamp          string `json:"timestamp"`
		NewRoot            string `json:"new_root"`
		Proposer           string `json:"proposer"`
		QuorumVotes        int    `json:"quorum_votes"`
		TxCount            int    `json:"tx_count"`
		ValidatorPay       string `json:"validator_pay"`
		FounderPay         string `json:"founder_pay"`
		WitnessRoot        string `json:"witness_root,omitempty"`
		BlockAggProofBytes int    `json:"block_agg_proof_bytes,omitempty"`
		PrivacyStatus      string `json:"privacy_status"`
	}
	out := make([]blockDTO, 0, len(blocks))
	for _, b := range blocks {
		if b == nil {
			continue
		}
		witRoot := ""
		if !b.WitnessRoot.IsZero() {
			witRoot = b.WitnessRoot.Short()
		}
		out = append(out, blockDTO{
			Height:             b.Height,
			Round:              b.Round,
			Timestamp:          time.Unix(b.TimestampUnix, 0).UTC().Format(time.RFC3339),
			NewRoot:            b.NewRoot.Short(),
			Proposer:           b.ProposerPKHash.Short(),
			QuorumVotes:        len(b.QuorumCert),
			TxCount:            len(b.Txs),
			ValidatorPay:       monetary.FormatQTP(b.ValidatorPay),
			FounderPay:         monetary.FormatQTP(b.FounderPay),
			WitnessRoot:        witRoot,
			BlockAggProofBytes: len(b.BlockAggProof),
			PrivacyStatus:      "Amounts/Senders/Leaves HIDDEN (Goldilocks zk-STARK)",
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"blocks": out})
}

// handleOutputs serves paginated public encrypted shielded outputs for standalone cold wallets.
func (d *Daemon) handleOutputs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	var since uint64
	if s := r.URL.Query().Get("since"); s != "" {
		v, err := strconv.ParseUint(s, 10, 64)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid since parameter"})
			return
		}
		since = v
	}
	limit := 500
	if l := r.URL.Query().Get("limit"); l != "" {
		v, err := strconv.Atoi(l)
		if err == nil && v > 0 {
			if v > 2000 {
				v = 2000
			}
			limit = v
		}
	}

	page, hasMore := d.pool.OutputsRange(since, limit)
	nextSince := since
	if len(page) > 0 {
		nextSince = page[len(page)-1].LeafIndex + 1
	}
	writeJSONMaybeGzip(w, r, http.StatusOK, map[string]any{
		"chain_id":   d.pool.EffectiveChainID(),
		"height":     d.pool.Height(),
		"state_root": d.pool.Root().Hex(),
		"min_tx_fee": d.EffectiveMinFee(),
		"next_since": nextSince,
		"has_more":   hasMore,
		"outputs":    page,
	})
}

// handleCheckNullifiers reports whether requested nullifier digests are already spent on-chain.
func (d *Daemon) handleCheckNullifiers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req struct {
		Nullifiers []stark.Digest `json:"nullifiers"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request"})
		return
	}
	if len(req.Nullifiers) > 5000 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "max 5000 nullifiers per request"})
		return
	}
	spent := make(map[string]bool, len(req.Nullifiers))
	for _, nf := range req.Nullifiers {
		spent[nf.Hex()] = d.pool.HasNullifier(nf)
	}
	writeJSON(w, http.StatusOK, map[string]any{"spent": spent})
}

// handleSubmitRawTx accepts a client-proved (cold wallet) Goldilocks zk-STARK transaction
// permissionlessly, verifies it, and diffuses it via Dandelion++.
func (d *Daemon) handleSubmitRawTx(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	// Rate-limit public raw STARK verification to protect node CPU (max 20/min).
	now := time.Now()
	d.submitMu.Lock()
	cutoff := now.Add(-time.Minute)
	kept := d.submitTimes[:0]
	for _, ts := range d.submitTimes {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) >= 20 {
		d.submitTimes = kept
		d.submitMu.Unlock()
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "raw tx submit rate limit exceeded (max 20/min)"})
		return
	}
	d.submitTimes = append(kept, now)
	d.submitMu.Unlock()

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var tx zkpool.ZKTransaction
	if err := json.NewDecoder(r.Body).Decode(&tx); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid ZKTransaction JSON"})
		return
	}
	if err := d.SubmitRawZKTransaction(&tx); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	sh := tx.SigHash()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":     "submitted_via_dandelion",
		"tx_sighash": hex.EncodeToString(sh[:]),
		"nullifiers": len(tx.Nullifiers),
		"outputs":    len(tx.OutCommitments),
		"proof_kb":   math.Round(float64(len(tx.ProofBytes))/102.4) / 10.0,
		"fee_atomic": tx.Fee,
	})
}

func (d *Daemon) handleWallet(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	if d.wallet == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "wallet unavailable"})
		return
	}
	_, _ = d.wallet.Scan(d.pool)
	notes := d.wallet.UnspentNotes()
	writeJSON(w, http.StatusOK, map[string]any{
		"address":       d.wallet.Address().Encode(),
		"balance":       d.wallet.Balance(),
		"balance_qtp":   monetary.FormatQTP(d.wallet.Balance()),
		"unspent_notes": len(notes),
	})
}

func (d *Daemon) handleNewWallet(w http.ResponseWriter, r *http.Request) {
	id, err := pqcrypto.GenerateIdentity()
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	zw := zkpool.NewZKWallet(id)
	writeJSON(w, http.StatusOK, map[string]any{
		"seed_hex": hex.EncodeToString(id.Seed[:]),
		"address":  zw.Address().Encode(),
	})
}

func (d *Daemon) handleSendTx(w http.ResponseWriter, r *http.Request) {
	if d.wallet == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "wallet unavailable"})
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req struct {
		To        string  `json:"to"`
		AmountQTP float64 `json:"amount_qtp"`
		AmountPQP float64 `json:"amount_pqp"`
		Memo      string  `json:"memo"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request"})
		return
	}
	amt := req.AmountQTP
	if amt <= 0 {
		amt = req.AmountPQP
	}
	if math.IsNaN(amt) || math.IsInf(amt, 0) || amt <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "amount_qtp must be a finite positive number"})
		return
	}
	scaled := math.Round(amt * float64(monetary.AtomicUnitsPerCoin))
	if math.IsNaN(scaled) || math.IsInf(scaled, 0) || scaled < 1 || scaled >= float64(uint64(1)<<56) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "amount_qtp out of 56-bit shielded value range"})
		return
	}
	if len(req.Memo) > pqcrypto.MaxMemoSize {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("memo exceeds max %d bytes", pqcrypto.MaxMemoSize)})
		return
	}
	atomic := uint64(scaled)
	tx, proveDur, err := d.SendPrivatePayment(req.To, atomic, []byte(req.Memo))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	sh := tx.SigHash()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      "submitted_via_dandelion",
		"tx_sighash":  hex.EncodeToString(sh[:]),
		"nullifiers":  len(tx.Nullifiers),
		"outputs":     len(tx.OutCommitments),
		"proof_kb":    math.Round(float64(len(tx.ProofBytes))/102.4) / 10.0,
		"prove_ms":    proveDur.Milliseconds(),
		"fee_atomic":  tx.Fee,
	})
}

func (d *Daemon) handleProposals(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "GET required"})
		return
	}
	type propDTO struct {
		ID               uint64 `json:"id"`
		Title            string `json:"title"`
		Status           string `json:"status"`
		YesWeight        uint64 `json:"yes_weight"`
		NoWeight         uint64 `json:"no_weight"`
		EndHeight        uint64 `json:"end_height"`
		ActivationHeight uint64 `json:"activation_height"`
		TargetVersion    uint32 `json:"target_version"`
		TargetMinFee     uint64 `json:"target_min_fee"`
	}
	out := make([]propDTO, 0)
	for id := uint64(1); id <= 100; id++ {
		p, ok := d.gov.GetProposal(id)
		if !ok || p == nil {
			break
		}
		var targetVer uint32
		var targetFee uint64
		if p.Bundle != nil {
			targetVer = p.Bundle.Version
			targetFee = p.Bundle.MinTxFee
		}
		out = append(out, propDTO{
			ID:               p.ID,
			Title:            p.Title,
			Status:           p.Status.String(),
			YesWeight:        p.YesWeight,
			NoWeight:         p.NoWeight,
			EndHeight:        p.EndHeight,
			ActivationHeight: p.ActivationHeight,
			TargetVersion:    targetVer,
			TargetMinFee:     targetFee,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"proposals": out})
}

func (d *Daemon) rejectIfModuleFrozen(w http.ResponseWriter, module string) bool {
	h := d.pool.Height()
	if d.mvmSchedule.IsModuleEnabled(module, h) {
		return false
	}
	act := d.mvmSchedule.ActivationHeight(module)
	writeJSON(w, http.StatusForbidden, map[string]any{
		"error":             fmt.Sprintf("module %s frozen at Mainnet Genesis until activation height %d", module, act),
		"module":            module,
		"activation_height": act,
		"current_height":    h,
	})
	return true
}

func (d *Daemon) handlePropose(w http.ResponseWriter, r *http.Request) {
	if d.rejectIfModuleFrozen(w, "governance") {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req struct {
		Title        string `json:"title"`
		NewMinFee    uint64 `json:"new_min_fee"`
		NewMaxSupply uint64 `json:"new_max_supply"` // Optional: lets users test Constitutional 21M rejection!
		AddFalcon    bool   `json:"add_falcon"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if len(strings.TrimSpace(req.Title)) > 256 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "proposal title exceeds max 256 bytes"})
		return
	}
	next := d.host.ActiveRuntime()
	next.Version++
	next.Name = fmt.Sprintf("quantapay-v%d.0-gov-upgrade", next.Version)
	if req.NewMinFee > 0 {
		next.MinTxFee = req.NewMinFee
	}
	if req.NewMaxSupply > 0 {
		next.Policy.MaxSupply = req.NewMaxSupply
	}
	if req.AddFalcon {
		next.Crypto.SigAlgorithms = append(next.Crypto.SigAlgorithms, pqruntime.AlgorithmSpec{
			ID: 3, Name: "FN-DSA-512 (FIPS 206 Falcon)", PostQuantum: true, Active: true,
		})
	}
	p, err := d.SubmitUpgradeProposal(req.Title, governance.TierStandard, next)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"proposal_id": p.ID,
		"end_height":  p.EndHeight,
		"status":      p.Status.String(),
	})
}

func (d *Daemon) handleVote(w http.ResponseWriter, r *http.Request) {
	if d.rejectIfModuleFrozen(w, "governance") {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req struct {
		ProposalID uint64 `json:"proposal_id"`
		Choice     string `json:"choice"` // "yes", "no", "abstain"
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	var choice stark.VoteChoice
	switch strings.ToLower(strings.TrimSpace(req.Choice)) {
	case "yes":
		choice = stark.VoteYes
	case "no":
		choice = stark.VoteNo
	case "abstain":
		choice = stark.VoteAbstain
	default:
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "choice must be one of: yes, no, abstain"})
		return
	}
	ballot, proveDur, err := d.CastPrivateVote(req.ProposalID, choice)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"vote_nullifier":   ballot.Public.VoteNullifier.Short(),
		"quadratic_weight": ballot.Public.VoteWeight,
		"prove_ms":         proveDur.Milliseconds(),
	})
}

func (d *Daemon) handleTally(w http.ResponseWriter, r *http.Request) {
	if d.rejectIfModuleFrozen(w, "governance") {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req struct {
		ProposalID uint64 `json:"proposal_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	st, err := d.gov.TallyProposal(req.ProposalID, d.pool.Height())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	p, ok := d.gov.GetProposal(req.ProposalID)
	if !ok || p == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "proposal not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"proposal_id":       p.ID,
		"status":            st.String(),
		"activation_height": p.ActivationHeight,
	})
}

package node

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/zkpool"
)

const maxFaucetTrackedEntries = 16384

type faucetLimiter struct {
	mu          sync.Mutex
	amountQTP   float64
	cooldown    time.Duration
	maxPerHour  int
	byIP        map[string]time.Time
	byRecipient map[string]time.Time
	recent      []time.Time
}

func newFaucetLimiter(amountQTP float64, cooldown time.Duration, maxPerHour int) *faucetLimiter {
	if cooldown <= 0 {
		cooldown = time.Hour
	}
	if maxPerHour <= 0 {
		maxPerHour = 30
	}
	return &faucetLimiter{
		amountQTP:   amountQTP,
		cooldown:    cooldown,
		maxPerHour:  maxPerHour,
		byIP:        make(map[string]time.Time),
		byRecipient: make(map[string]time.Time),
	}
}

func (f *faucetLimiter) enabled() bool {
	return f != nil && f.amountQTP > 0
}

func (f *faucetLimiter) pruneLocked(now time.Time) {
	for k, ts := range f.byRecipient {
		if now.Sub(ts) >= f.cooldown {
			delete(f.byRecipient, k)
		}
	}
	for k, ts := range f.byIP {
		if now.Sub(ts) >= f.cooldown {
			delete(f.byIP, k)
		}
	}
}

func evictOldestTimeEntry(m map[string]time.Time) {
	var oldestK string
	var oldestTS time.Time
	for k, ts := range m {
		if oldestK == "" || ts.Before(oldestTS) {
			oldestK = k
			oldestTS = ts
		}
	}
	if oldestK != "" {
		delete(m, oldestK)
	}
}

func (f *faucetLimiter) reserve(ip, recipientKey string, now time.Time) (retryAfter time.Duration, reason string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if len(f.byIP) > 256 || len(f.byRecipient) > 256 {
		f.pruneLocked(now)
	}

	// Prune global 1-hour rolling window.
	hourCutoff := now.Add(-time.Hour)
	kept := f.recent[:0]
	for _, ts := range f.recent {
		if ts.After(hourCutoff) {
			kept = append(kept, ts)
		}
	}
	f.recent = kept

	if last, ok := f.byRecipient[recipientKey]; ok {
		if rem := f.cooldown - now.Sub(last); rem > 0 {
			return rem, "wallet address cooldown active"
		}
	}
	if ip != "" {
		if last, ok := f.byIP[ip]; ok {
			if rem := f.cooldown - now.Sub(last); rem > 0 {
				return rem, "IP address cooldown active"
			}
		}
	}
	if len(f.recent) >= f.maxPerHour {
		rem := time.Hour - now.Sub(f.recent[0])
		if rem < time.Minute {
			rem = time.Minute
		}
		return rem, "global testnet faucet hourly limit reached"
	}

	// Tentatively mark claimed before proving so concurrent bursts cannot double-claim.
	if _, exists := f.byRecipient[recipientKey]; !exists && len(f.byRecipient) >= maxFaucetTrackedEntries {
		f.pruneLocked(now)
		if len(f.byRecipient) >= maxFaucetTrackedEntries {
			evictOldestTimeEntry(f.byRecipient)
		}
	}
	f.byRecipient[recipientKey] = now
	if ip != "" {
		if _, exists := f.byIP[ip]; !exists && len(f.byIP) >= maxFaucetTrackedEntries {
			f.pruneLocked(now)
			if len(f.byIP) >= maxFaucetTrackedEntries {
				evictOldestTimeEntry(f.byIP)
			}
		}
		f.byIP[ip] = now
	}
	f.recent = append(f.recent, now)
	return 0, ""
}

func (f *faucetLimiter) rollback(ip, recipientKey string, ts time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if cur, ok := f.byRecipient[recipientKey]; ok && cur.Equal(ts) {
		delete(f.byRecipient, recipientKey)
	}
	if ip != "" {
		if cur, ok := f.byIP[ip]; ok && cur.Equal(ts) {
			delete(f.byIP, ip)
		}
	}
	for i := len(f.recent) - 1; i >= 0; i-- {
		if f.recent[i].Equal(ts) {
			f.recent = append(f.recent[:i], f.recent[i+1:]...)
			break
		}
	}
}

func clientIPFromRequest(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	parsed := net.ParseIP(host)
	remoteLoopback := parsed != nil && parsed.IsLoopback()

	// Only trust reverse-proxy IP headers when the TCP peer is local loopback (e.g. Caddy / nginx).
	if remoteLoopback {
		if cf := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cf != "" {
			if cp := net.ParseIP(cf); cp != nil {
				return cp.String()
			}
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				cand := strings.TrimSpace(parts[i])
				if cp := net.ParseIP(cand); cp != nil {
					return cp.String()
				}
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if cp := net.ParseIP(xri); cp != nil {
				return cp.String()
			}
		}
	}
	if parsed != nil {
		return parsed.String()
	}
	return host
}

// handleFaucet dispenses rate-limited private testnet QTP via a real Goldilocks zk-STARK
// transfer so anyone trying https://wallet.quantapay.org can test private transfers immediately.
func (d *Daemon) handleFaucet(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "POST required"})
		return
	}
	if !d.faucet.enabled() {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "testnet faucet is disabled on this node"})
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
	var req struct {
		Address string `json:"address"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON request"})
		return
	}
	addrStr := strings.TrimSpace(req.Address)
	parsed, err := zkpool.ParseZKAddress(addrStr)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("invalid qtpzk1 address: %v", err)})
		return
	}

	ip := clientIPFromRequest(r)
	recipientKey := parsed.OwnerPK.Hex()
	now := time.Now()
	if retryAfter, reason := d.faucet.reserve(ip, recipientKey, now); retryAfter > 0 {
		secs := int(math.Ceil(retryAfter.Seconds()))
		w.Header().Set("Retry-After", fmt.Sprintf("%d", secs))
		writeJSON(w, http.StatusTooManyRequests, map[string]any{
			"error":           fmt.Sprintf("faucet rate-limited (%s); retry in %ds", reason, secs),
			"retry_after_sec": secs,
		})
		return
	}

	amountAtomic := uint64(math.Round(d.faucet.amountQTP * float64(monetary.AtomicUnitsPerCoin)))
	tx, proveDur, err := d.SendPrivatePayment(addrStr, amountAtomic, []byte("QuantaPay Testnet Faucet"))
	if err != nil {
		d.faucet.rollback(ip, recipientKey, now)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": fmt.Sprintf("faucet funding unavailable: %v", err)})
		return
	}

	sh := tx.SigHash()
	writeJSON(w, http.StatusOK, map[string]any{
		"status":            "dispensed_via_dandelion",
		"amount_qtp":        d.faucet.amountQTP,
		"amount_formatted":  monetary.FormatQTP(amountAtomic),
		"tx_sighash":        hex.EncodeToString(sh[:]),
		"proof_kb":          math.Round(float64(len(tx.ProofBytes))/102.4) / 10.0,
		"prove_ms":          proveDur.Milliseconds(),
		"next_claim_in_sec": int(d.faucet.cooldown.Seconds()),
	})
}

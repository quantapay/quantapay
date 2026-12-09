package node

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultRPCRateLimitPerSec sustains 20 req/s per external IP (~1,200 req/min),
	// easily accommodating Web Wallet compact sync + SSE + Explorer polling while
	// stopping single-Sentry L7 flood scripts cold.
	DefaultRPCRateLimitPerSec = 20.0
	// DefaultRPCRateLimitBurst permits short bursty initial page loads & batch path fetches.
	DefaultRPCRateLimitBurst = 60
	maxRateLimitTrackedIPs   = 16384
	rateLimitIdleTTL         = 3 * time.Minute
)

type ipTokenBucket struct {
	tokens   float64
	lastSeen time.Time
}

// RPCRateLimitStats exposes live L7 HTTP DoS protection telemetry in /api/status.
type RPCRateLimitStats struct {
	Enabled       bool    `json:"enabled"`
	RatePerSec    float64 `json:"rate_per_sec"`
	Burst         int     `json:"burst"`
	TrackedIPs    int     `json:"tracked_ips"`
	RejectedTotal uint64  `json:"rejected_total"`
}

// rpcRateLimiter is a zero-dependency, memory-bounded per-IP token bucket middleware
// protecting public Sentry HTTP RPC endpoints from L7 request floods.
type rpcRateLimiter struct {
	mu            sync.Mutex
	ratePerSec    float64
	burst         float64
	limitLoopback bool
	buckets       map[string]*ipTokenBucket
	calls         uint64
	rejectedTotal uint64
}

func newRPCRateLimiter(ratePerSec float64, burst int, limitLoopback bool) *rpcRateLimiter {
	if ratePerSec <= 0 {
		ratePerSec = DefaultRPCRateLimitPerSec
	}
	if burst <= 0 {
		burst = DefaultRPCRateLimitBurst
	}
	return &rpcRateLimiter{
		ratePerSec:    ratePerSec,
		burst:         float64(burst),
		limitLoopback: limitLoopback,
		buckets:       make(map[string]*ipTokenBucket),
	}
}

// extractClientIP resolves the caller's IP safely. Behind a local reverse proxy
// (e.g. Caddy on 127.0.0.1), X-Forwarded-For is trusted ONLY when RemoteAddr is loopback.
func extractClientIP(r *http.Request) (ip string, isDirectLoopback bool) {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		host = strings.TrimSpace(r.RemoteAddr)
	}
	parsed := net.ParseIP(host)
	remoteLoopback := parsed != nil && parsed.IsLoopback()

	if remoteLoopback {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			// Caddy v2 sets X-Forwarded-For to the real client IP for untrusted connections.
			// Use the rightmost valid IP when multiple proxies append, or the sole entry.
			parts := strings.Split(xff, ",")
			for i := len(parts) - 1; i >= 0; i-- {
				cand := strings.TrimSpace(parts[i])
				if cp := net.ParseIP(cand); cp != nil {
					return cp.String(), false
				}
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			if cp := net.ParseIP(xri); cp != nil {
				return cp.String(), false
			}
		}
		return parsed.String(), true
	}
	if parsed != nil {
		return parsed.String(), false
	}
	if host == "" {
		return "unknown", false
	}
	return host, false
}

func (rl *rpcRateLimiter) Allow(ip string, now time.Time) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	rl.calls++
	if rl.calls%256 == 0 || len(rl.buckets) >= maxRateLimitTrackedIPs {
		rl.pruneLocked(now)
	}

	b, ok := rl.buckets[ip]
	if !ok {
		if len(rl.buckets) >= maxRateLimitTrackedIPs {
			// Bounded-memory protection against botnet random-IP floods:
			// evict the stalest bucket before inserting a new IP.
			var oldestIP string
			var oldestTime time.Time
			for k, v := range rl.buckets {
				if oldestIP == "" || v.lastSeen.Before(oldestTime) {
					oldestIP = k
					oldestTime = v.lastSeen
				}
			}
			if oldestIP != "" {
				delete(rl.buckets, oldestIP)
			}
		}
		b = &ipTokenBucket{
			tokens:   rl.burst,
			lastSeen: now,
		}
		rl.buckets[ip] = b
	} else {
		elapsed := now.Sub(b.lastSeen).Seconds()
		if elapsed > 0 {
			b.tokens += elapsed * rl.ratePerSec
			if b.tokens > rl.burst {
				b.tokens = rl.burst
			}
		}
		b.lastSeen = now
	}

	if b.tokens < 1.0 {
		rl.rejectedTotal++
		return false
	}
	b.tokens -= 1.0
	return true
}

func (rl *rpcRateLimiter) pruneLocked(now time.Time) {
	cutoff := now.Add(-rateLimitIdleTTL)
	for k, v := range rl.buckets {
		if v.lastSeen.Before(cutoff) {
			delete(rl.buckets, k)
		}
	}
}

func (rl *rpcRateLimiter) Stats() RPCRateLimitStats {
	if rl == nil {
		return RPCRateLimitStats{}
	}
	rl.mu.Lock()
	defer rl.mu.Unlock()
	return RPCRateLimitStats{
		Enabled:       true,
		RatePerSec:    rl.ratePerSec,
		Burst:         int(rl.burst),
		TrackedIPs:    len(rl.buckets),
		RejectedTotal: rl.rejectedTotal,
	}
}

// Middleware enforces per-IP token bucket rate limiting across HTTP RPC endpoints.
func (rl *rpcRateLimiter) Middleware(next http.Handler) http.Handler {
	if rl == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" || r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}
		ip, directLoopback := extractClientIP(r)
		if directLoopback && !rl.limitLoopback {
			next.ServeHTTP(w, r)
			return
		}
		if !rl.Allow(ip, time.Now()) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				w.Header().Set("Access-Control-Allow-Origin", "*")
			}
			w.Header().Set("Retry-After", "1")
			writeJSON(w, http.StatusTooManyRequests, map[string]string{
				"error": "rate limit exceeded: please retry shortly",
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

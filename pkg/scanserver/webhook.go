package scanserver

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"pqpay/pkg/directory"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
)

const (
	// WebhookSignatureHeader carries Stripe-compatible "t=<unix>,v1=<hmac_sha3_256_hex>".
	WebhookSignatureHeader = "X-QuantaPay-Signature"

	// DefaultWebhookMaxSkew is the default replay protection window (5 minutes).
	DefaultWebhookMaxSkew = 5 * time.Minute

	webhookQueueCapacity = 256
	webhookMaxAttempts   = 4
)

var orderRefRegex = regexp.MustCompile(`\[(ORD|POS|INV|SUB)-[A-Za-z0-9_-]{2,28}\]`)

// WebhookEvent is the Stripe-compatible JSON payload POSTed to a merchant's backend
// whenever a read-only Viewing Key matches a newly finalized shielded payment.
// Contains ZERO SpendKey material and ZERO exposure of unrelated wallets.
type WebhookEvent struct {
	ID             string `json:"id"`
	Type           string `json:"type"` // "payment.confirmed"
	CreatedUnix    int64  `json:"created_unix"`
	AccountOwnerPK string `json:"account_owner_pk"`
	BlockHeight    uint64 `json:"block_height"`
	LeafIndex      uint64 `json:"leaf_index"`
	Commitment     string `json:"commitment"`
	ValueAtomic    uint64 `json:"value_atomic"`
	ValueQTP       string `json:"value_qtp"`
	Memo           string `json:"memo,omitempty"`
	OrderRef       string `json:"order_ref,omitempty"`
	RefundPointer  string `json:"refund_pointer,omitempty"`
}

// ComputeWebhookHMAC computes HMAC-SHA3-256 over "<timestamp>.<rawBody>" in hex.
func ComputeWebhookHMAC(secret string, timestamp int64, rawBody []byte) string {
	mac := hmac.New(func() hash.Hash { return sha3.New256() }, []byte(secret))
	mac.Write([]byte(strconv.FormatInt(timestamp, 10)))
	mac.Write([]byte("."))
	mac.Write(rawBody)
	return hex.EncodeToString(mac.Sum(nil))
}

// FormatWebhookSignatureHeader returns "t=<unix>,v1=<hmac_sha3_256_hex>".
func FormatWebhookSignatureHeader(secret string, timestamp int64, rawBody []byte) string {
	return fmt.Sprintf("t=%d,v1=%s", timestamp, ComputeWebhookHMAC(secret, timestamp, rawBody))
}

// VerifyWebhookSignature verifies X-QuantaPay-Signature against secret, rawBody, and replay skew.
func VerifyWebhookSignature(secret, sigHeader string, rawBody []byte, now time.Time, maxSkew time.Duration) error {
	if strings.TrimSpace(secret) == "" {
		return errors.New("webhook secret required")
	}
	if maxSkew <= 0 {
		maxSkew = DefaultWebhookMaxSkew
	}
	var ts int64
	var gotV1 string
	for _, part := range strings.Split(sigHeader, ",") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		switch kv[0] {
		case "t":
			v, err := strconv.ParseInt(kv[1], 10, 64)
			if err != nil {
				return errors.New("invalid signature timestamp")
			}
			ts = v
		case "v1":
			gotV1 = strings.ToLower(strings.TrimSpace(kv[1]))
		}
	}
	if ts <= 0 || len(gotV1) != 64 {
		return errors.New("malformed X-QuantaPay-Signature header")
	}
	diff := now.Unix() - ts
	if diff < 0 {
		diff = -diff
	}
	if time.Duration(diff)*time.Second > maxSkew {
		return fmt.Errorf("webhook timestamp skew %ds exceeds max %v (replay protection)", diff, maxSkew)
	}
	wantV1 := ComputeWebhookHMAC(secret, ts, rawBody)
	if subtle.ConstantTimeCompare([]byte(gotV1), []byte(wantV1)) != 1 {
		return errors.New("webhook HMAC-SHA3-256 signature mismatch")
	}
	return nil
}

// ExtractOrderRef extracts an order tag like "ORD-7K2M9A", "POS-ABCD", "INV-1234", or "SUB-99" from memo.
func ExtractOrderRef(memo string) string {
	m := orderRefRegex.FindString(memo)
	if len(m) < 3 {
		return ""
	}
	return m[1 : len(m)-1]
}

func buildPaymentWebhookEvent(ownerHex string, co CompactOutput, valueAtomic uint64, rawMemo string) WebhookEvent {
	cleanMemo := rawMemo
	refundPtr, hasRefund := directory.ExtractRefundPointer(rawMemo)
	if hasRefund {
		if idx := strings.LastIndex(rawMemo, directory.RefundMemoTag); idx >= 0 {
			cleanMemo = strings.TrimSpace(rawMemo[:idx])
		}
	}
	cmHex := co.C.Hex()
	idHash := pqcrypto.HashDomain("pqpay.webhook.evt.v1", []byte(ownerHex), []byte(cmHex), []byte(strconv.FormatUint(co.I, 10)))
	return WebhookEvent{
		ID:             "evt_" + idHash.Hex()[:24],
		Type:           "payment.confirmed",
		CreatedUnix:    time.Now().Unix(),
		AccountOwnerPK: ownerHex,
		BlockHeight:    co.H,
		LeafIndex:      co.I,
		Commitment:     cmHex,
		ValueAtomic:    valueAtomic,
		ValueQTP:       monetary.FormatQTP(valueAtomic),
		Memo:           cleanMemo,
		OrderRef:       ExtractOrderRef(cleanMemo),
		RefundPointer:  refundPtr,
	}
}

func validateWebhookURL(raw string, allowPrivate bool) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return fmt.Errorf("invalid webhook URL %q (must be http:// or https://)", raw)
	}
	if !allowPrivate {
		host := u.Hostname()
		if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") {
			return fmt.Errorf("blocked non-public webhook host %q (SSRF protection)", host)
		}
		if ip, pErr := netip.ParseAddr(host); pErr == nil && !directory.IsSafePublicIP(ip) {
			return fmt.Errorf("blocked non-public webhook IP %s (SSRF protection)", ip)
		}
	}
	return nil
}

func newWebhookHTTPClient(allowPrivate bool, timeout time.Duration) *http.Client {
	if allowPrivate {
		return &http.Client{Timeout: timeout}
	}
	dialer := &net.Dialer{Timeout: timeout}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid webhook dial address %q: %w", addr, err)
		}
		if parsed, pErr := netip.ParseAddr(host); pErr == nil {
			if !directory.IsSafePublicIP(parsed) {
				return nil, fmt.Errorf("blocked non-public webhook IP %s (SSRF protection)", parsed)
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(parsed.Unmap().String(), port))
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("resolve webhook host %q: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("resolve webhook host %q: no IP addresses", host)
		}
		for _, ip := range ips {
			if !directory.IsSafePublicIP(ip) {
				return nil, fmt.Errorf("blocked non-public webhook IP %s for %q (SSRF protection)", ip, host)
			}
		}
		var lastErr error
		for _, ip := range ips {
			conn, dErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			if dErr == nil {
				return conn, nil
			}
			lastErr = dErr
		}
		return nil, lastErr
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func (s *Server) enqueueWebhook(ev WebhookEvent) {
	if s.webhookCh == nil {
		return
	}
	select {
	case s.webhookCh <- ev:
	default:
		s.webhooksFailed.Add(1)
		log.Printf("[pqpay scan-server] WARN: webhook queue full, dropped %s (leaf #%d)", ev.ID, ev.LeafIndex)
	}
}

func (s *Server) webhookLoop(ctx context.Context) {
	baseDelay := s.cfg.WebhookRetryBase
	if baseDelay <= 0 {
		baseDelay = 500 * time.Millisecond
	}
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-s.webhookCh:
			s.deliverWebhookWithRetry(ctx, ev, baseDelay)
		}
	}
}

func (s *Server) deliverWebhookWithRetry(ctx context.Context, ev WebhookEvent, baseDelay time.Duration) {
	raw, err := json.Marshal(ev)
	if err != nil {
		s.webhooksFailed.Add(1)
		return
	}
	delay := baseDelay
	for attempt := 1; attempt <= webhookMaxAttempts; attempt++ {
		if err := s.postWebhookOnce(ctx, ev.ID, raw); err == nil {
			s.webhooksDelivered.Add(1)
			return
		} else if attempt == webhookMaxAttempts {
			s.webhooksFailed.Add(1)
			log.Printf("[pqpay scan-server] WARN: webhook %s failed after %d attempts: %v", ev.ID, attempt, err)
			return
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		delay *= 2
	}
}

func (s *Server) postWebhookOnce(ctx context.Context, eventID string, raw []byte) error {
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, s.cfg.WebhookURL, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "QuantaPay-ScanServer-Webhook/1.0")
	req.Header.Set("X-QuantaPay-Event-ID", eventID)
	if s.cfg.WebhookSecret != "" {
		req.Header.Set(WebhookSignatureHeader, FormatWebhookSignatureHeader(s.cfg.WebhookSecret, time.Now().Unix(), raw))
	}
	client := s.webhookClient
	if client == nil {
		client = newWebhookHTTPClient(s.cfg.AllowPrivateWebhook, 10*time.Second)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("webhook endpoint returned HTTP %d", resp.StatusCode)
	}
	return nil
}

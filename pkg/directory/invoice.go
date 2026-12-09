package directory

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
	"pqpay/pkg/zkpool"
)

const (
	// InvoicePrefix identifies stateless PayPal/Venmo-style QuantaPay payment invoices.
	InvoicePrefix = "qtpinv1"

	// RefundMemoTag embeds a 69-char qtp1s... refund pointer inside the 128-byte ML-KEM-1024
	// encrypted memo (ONLY the merchant can decrypt it -> zero on-chain privacy leak!).
	RefundMemoTag = "|r:"
)

// Invoice is a stateless, SHA3-checksummed PayPal/Venmo/Stripe-style payment request supporting
// exact QTP pricing, display fiat reference (USD/JPY/EUR), Split Bill division, expiration,
// and merchant checkout webhook callbacks.
type Invoice struct {
	Version      uint8  `json:"v"`
	ID           string `json:"id"`
	To           string `json:"to"`                      // qtp1s... short pointer, @handle, or qtpzk1...
	Title        string `json:"title,omitempty"`         // Item or service title (<= 80 chars)
	Description  string `json:"desc,omitempty"`          // Optional SKU / notes (<= 160 chars)
	Merchant     string `json:"merchant,omitempty"`      // Optional shop display name (<= 48 chars)
	AmountAtomic uint64 `json:"amount,omitempty"`        // Optional exact QTP atomic units
	FiatCurrency string `json:"fiat_ccy,omitempty"`      // Optional display reference ("USD","JPY","EUR")
	FiatAmount   string `json:"fiat_amt,omitempty"`      // Optional display reference amount ("5.00","750")
	SplitWays    uint16 `json:"split_ways,omitempty"`    // Optional Split Bill divisor (2..100)
	ExpiresUnix  int64  `json:"expires_unix,omitempty"`  // Optional expiration timestamp
	WebhookURL   string `json:"webhook,omitempty"`       // Optional HTTPS merchant webhook URL
}

// GenerateInvoiceID returns a short human-friendly order code (e.g. "INV-7K2M9A").
func GenerateInvoiceID() string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	var rnd [6]byte
	_, _ = rand.Read(rnd[:])
	var b strings.Builder
	b.WriteString("INV-")
	for _, v := range rnd {
		b.WriteByte(alphabet[int(v)%len(alphabet)])
	}
	return b.String()
}

// PerPersonAtomic returns the QTP amount owed per participant when SplitWays > 1 (rounding up
// by at most 1 atomic unit so the total collected never falls short of AmountAtomic).
func (inv *Invoice) PerPersonAtomic() uint64 {
	if inv == nil || inv.AmountAtomic == 0 {
		return 0
	}
	if inv.SplitWays <= 1 {
		return inv.AmountAtomic
	}
	n := uint64(inv.SplitWays)
	return (inv.AmountAtomic + n - 1) / n
}

// IsExpired reports whether the invoice has passed its optional expiration timestamp.
func (inv *Invoice) IsExpired(now time.Time) bool {
	if inv == nil || inv.ExpiresUnix <= 0 {
		return false
	}
	return now.Unix() > inv.ExpiresUnix
}

// Validate checks structural and cryptographic bounds of an Invoice.
func (inv *Invoice) Validate() error {
	if inv == nil {
		return errors.New("nil invoice")
	}
	if inv.Version != 1 {
		return fmt.Errorf("unsupported invoice version: %d", inv.Version)
	}
	inv.ID = strings.TrimSpace(inv.ID)
	if inv.ID == "" || len(inv.ID) > 32 {
		return errors.New("invoice id must be 1..32 chars")
	}
	to := strings.TrimSpace(inv.To)
	if to == "" {
		return errors.New("invoice recipient (to) is required")
	}
	switch {
	case IsShortPointer(to):
		inv.To = strings.ToLower(to)
	case strings.HasPrefix(to, "@"):
		h, err := NormalizeHandle(to)
		if err != nil || h == "" {
			return fmt.Errorf("invalid invoice @handle: %v", err)
		}
		inv.To = "@" + h
	case strings.HasPrefix(to, "qtpzk1"):
		if _, err := zkpool.ParseZKAddress(to); err != nil {
			return fmt.Errorf("invalid invoice qtpzk1 address: %w", err)
		}
		inv.To = to
	default:
		return errors.New("invoice 'to' must be a qtp1s... pointer, @handle, or qtpzk1... address")
	}
	if len(inv.Title) > 80 {
		return errors.New("invoice title exceeds 80 chars")
	}
	if len(inv.Description) > 160 {
		return errors.New("invoice description exceeds 160 chars")
	}
	if len(inv.Merchant) > 48 {
		return errors.New("invoice merchant name exceeds 48 chars")
	}
	if inv.AmountAtomic > stark.MaxShieldedValue {
		return errors.New("invoice amount exceeds 56-bit range bound")
	}
	if inv.SplitWays > 100 {
		return errors.New("invoice split_ways max is 100")
	}
	if inv.WebhookURL != "" {
		u, err := url.Parse(inv.WebhookURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return errors.New("invalid invoice webhook URL")
		}
	}
	return nil
}

// Encode serializes Invoice into a compact, URL-safe, SHA3-checksummed "qtpinv1<b64>.<chk8>" string.
func (inv *Invoice) Encode() (string, error) {
	if inv == nil {
		return "", errors.New("nil invoice")
	}
	cp := *inv
	if cp.Version == 0 {
		cp.Version = 1
	}
	if strings.TrimSpace(cp.ID) == "" {
		cp.ID = GenerateInvoiceID()
	}
	if err := cp.Validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(&cp)
	if err != nil {
		return "", err
	}
	b64 := base64.RawURLEncoding.EncodeToString(raw)
	chk := pqcrypto.HashDomain("pqpay.invoice.chk.v1", raw)
	return InvoicePrefix + b64 + "." + hex.EncodeToString(chk[:4]), nil
}

// ParseInvoice decodes and verifies a "qtpinv1..." stateless payment invoice string.
func ParseInvoice(encoded string) (*Invoice, error) {
	s := strings.TrimSpace(encoded)
	for _, marker := range []string{"#invoice=", "#checkout=", "&invoice=", "?invoice="} {
		if idx := strings.Index(s, marker); idx >= 0 {
			s = s[idx+len(marker):]
			if amp := strings.IndexByte(s, '&'); amp >= 0 {
				s = s[:amp]
			}
			if unesc, err := url.QueryUnescape(s); err == nil {
				s = unesc
			}
			break
		}
	}
	if !strings.HasPrefix(s, InvoicePrefix) {
		return nil, errors.New("invoice missing qtpinv1 prefix")
	}
	body := strings.TrimPrefix(s, InvoicePrefix)
	dot := strings.LastIndexByte(body, '.')
	if dot <= 0 || dot+1 >= len(body) {
		return nil, errors.New("malformed invoice checksum separator")
	}
	b64 := body[:dot]
	chkHex := body[dot+1:]
	raw, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("invalid invoice base64: %w", err)
	}
	gotChk, err := hex.DecodeString(chkHex)
	if err != nil || len(gotChk) != 4 {
		return nil, errors.New("invalid invoice checksum hex")
	}
	wantChk := pqcrypto.HashDomain("pqpay.invoice.chk.v1", raw)
	if subtle.ConstantTimeCompare(gotChk, wantChk[:4]) != 1 {
		return nil, errors.New("invoice SHA3 checksum mismatch")
	}
	var inv Invoice
	if err := json.Unmarshal(raw, &inv); err != nil {
		return nil, fmt.Errorf("decode invoice JSON: %w", err)
	}
	if err := inv.Validate(); err != nil {
		return nil, err
	}
	return &inv, nil
}

// FormatRefundMemo packs an order/memo label plus a 69-char buyer qtp1s... refund pointer
// into <= 128 bytes for ML-KEM-1024 encrypted memo delivery (zero on-chain exposure!).
func FormatRefundMemo(baseMemo, refundPointer string) (string, error) {
	ptr := strings.ToLower(strings.TrimSpace(refundPointer))
	if !IsShortPointer(ptr) {
		return "", errors.New("refund pointer must be a valid 69-char qtp1s... short pointer")
	}
	suffix := RefundMemoTag + ptr // 3 + 69 = 72 bytes
	maxBase := pqcrypto.MaxMemoSize - len(suffix)
	base := strings.TrimSpace(baseMemo)
	if len(base) > maxBase {
		base = base[:maxBase]
	}
	return base + suffix, nil
}

// ExtractRefundPointer extracts an optional encrypted 69-char qtp1s... refund pointer from a
// decrypted payment memo so merchants can trigger zero-leak 1-click refunds.
func ExtractRefundPointer(memo string) (string, bool) {
	idx := strings.LastIndex(memo, RefundMemoTag)
	if idx < 0 {
		return "", false
	}
	cand := strings.TrimSpace(memo[idx+len(RefundMemoTag):])
	if len(cand) >= ShortPointerLen {
		cand = cand[:ShortPointerLen]
	}
	if !IsShortPointer(cand) {
		return "", false
	}
	return strings.ToLower(cand), true
}

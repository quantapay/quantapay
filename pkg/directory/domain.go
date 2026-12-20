package directory

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

const (
	// CtxDomainAddress domain-separates ML-DSA-87 signatures on domain-hosted merchant records.
	CtxDomainAddress = "pqpay.dir.domain.v1"

	// DomainWellKnownPath is the standard HTTPS endpoint serving ML-DSA-87 signed domain records.
	DomainWellKnownPath = "/.well-known/quantapay.json"

	// MaxDomainDocBytes bounds /.well-known/quantapay.json HTTP response bodies (64 KiB).
	MaxDomainDocBytes = 64 << 10

	// DomainAddressVersion is the canonical schema version for DomainRecord / WellKnownDocument.
	DomainAddressVersion = 1
)

// DomainRecord binds a human-readable domain address (e.g. "pay@shop.tld") to a canonical
// QuantaPay qtpzk1... stealth address via an ML-DSA-87 signature and SHA3-256 qtp1s... pointer.
type DomainRecord struct {
	Version     int                         `json:"version"`
	Identifier  string                      `json:"identifier"`
	Address     string                      `json:"address"`
	Pointer     string                      `json:"pointer"`
	Label       string                      `json:"label,omitempty"`
	SpendPKHash pqcrypto.Hash               `json:"spend_pk_hash"`
	ExpiresUnix int64                       `json:"expires_unix,omitempty"`
	Sig         *pqcrypto.SignatureEnvelope `json:"sig"`
}

// WellKnownDocument is the JSON document published at https://<domain>/.well-known/quantapay.json.
type WellKnownDocument struct {
	Version int                      `json:"version"`
	Domain  string                   `json:"domain"`
	Names   map[string]*DomainRecord `json:"names"`
}

// DNSTXTRecord represents a compact <=255-byte TXT record hosted at <user>._quantapay.<domain>.
type DNSTXTRecord struct {
	Version     string        `json:"version"`
	Identifier  string        `json:"identifier"`
	Pointer     string        `json:"pointer"`
	SpendPKHash pqcrypto.Hash `json:"spend_pk_hash"`
	Label       string        `json:"label,omitempty"`
	ExpiresUnix int64         `json:"expires_unix,omitempty"`
}

// DomainResolveOptions configures zero-trust domain address resolution and test hooks.
type DomainResolveOptions struct {
	HTTPClient               *http.Client
	LookupTXT                func(ctx context.Context, host string) ([]string, error)
	ResolvePointer           func(ctx context.Context, ptr string) (*Record, error)
	Now                      func() time.Time
	AllowHTTPForTest         bool
	AllowPrivateHostsForTest bool
}

func isReservedOrLocalDomain(domain string) bool {
	if domain == "localhost" {
		return true
	}
	for _, suf := range []string{".localhost", ".local", ".internal", ".arpa"} {
		if strings.HasSuffix(domain, suf) {
			return true
		}
	}
	return false
}

func validateDomainLabel(lbl string) bool {
	if len(lbl) < 1 || len(lbl) > 63 {
		return false
	}
	for i := 0; i < len(lbl); i++ {
		c := lbl[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if i == 0 || i == len(lbl)-1 {
			if !isAlphaNum {
				return false
			}
		} else if !isAlphaNum && c != '-' {
			return false
		}
	}
	return true
}

// ParseDomainAddress validates and canonicalizes a domain-based QuantaPay identifier
// such as "pay@merchant.tld" (0 L1 state bloat).
func ParseDomainAddress(raw string) (user, domain, canonical string, err error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "quantapay:")
	if s == "" {
		return "", "", "", errors.New("empty domain address")
	}
	if strings.HasPrefix(s, "qtp1s") || strings.HasPrefix(s, "qtpzk1") || strings.HasPrefix(s, "qtpinv1") || strings.HasPrefix(s, "@") {
		return "", "", "", errors.New("not a user@domain address")
	}
	parts := strings.Split(s, "@")
	if len(parts) != 2 {
		return "", "", "", errors.New("domain address must have exact form user@domain.tld")
	}
	user = parts[0]
	domain = strings.TrimSuffix(parts[1], ".")
	if len(user) < 1 || len(user) > 64 {
		return "", "", "", errors.New("domain address local-part must be 1..64 chars")
	}
	if strings.Contains(user, "..") {
		return "", "", "", errors.New("domain address local-part must not contain '..'")
	}
	for i := 0; i < len(user); i++ {
		c := user[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		isSep := c == '.' || c == '_' || c == '-'
		if i == 0 {
			if !isAlphaNum && !(user == "_default" && c == '_') {
				return "", "", "", errors.New("domain address local-part must start with [a-z0-9]")
			}
		} else if i == len(user)-1 {
			if !isAlphaNum {
				return "", "", "", errors.New("domain address local-part must end with [a-z0-9]")
			}
		} else if !isAlphaNum && !isSep {
			return "", "", "", fmt.Errorf("invalid character %q in domain address local-part", c)
		}
	}
	if len(domain) < 3 || len(domain) > 253 {
		return "", "", "", errors.New("invalid domain length")
	}
	if net.ParseIP(domain) != nil {
		return "", "", "", errors.New("IP literals are not permitted as domain addresses")
	}
	if isReservedOrLocalDomain(domain) {
		return "", "", "", fmt.Errorf("reserved or local domain %q is not permitted", domain)
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return "", "", "", errors.New("domain must contain at least two DNS labels")
	}
	for _, lbl := range labels {
		if !validateDomainLabel(lbl) {
			return "", "", "", fmt.Errorf("invalid DNS label %q", lbl)
		}
	}
	tld := labels[len(labels)-1]
	if len(tld) < 2 {
		return "", "", "", errors.New("invalid top-level domain")
	}
	hasAlpha := false
	for i := 0; i < len(tld); i++ {
		if tld[i] >= 'a' && tld[i] <= 'z' {
			hasAlpha = true
			break
		}
	}
	if !hasAlpha {
		return "", "", "", errors.New("top-level domain must contain a letter")
	}
	return user, domain, user + "@" + domain, nil
}

// IsDomainAddress reports whether raw parses cleanly as a user@domain.tld address.
func IsDomainAddress(raw string) bool {
	_, _, _, err := ParseDomainAddress(raw)
	return err == nil
}

func domainRecordDigest(identifier, canonicalAddr, label string, expiresUnix int64, spendPKHash pqcrypto.Hash) pqcrypto.Hash {
	var expBuf [8]byte
	binary.LittleEndian.PutUint64(expBuf[:], uint64(expiresUnix))
	return pqcrypto.HashDomain(
		CtxDomainAddress,
		[]byte(identifier),
		[]byte{0},
		[]byte(canonicalAddr),
		[]byte{0},
		[]byte(label),
		expBuf[:],
		spendPKHash[:],
	)
}

// SignDomainRecord produces an ML-DSA-87 signed DomainRecord for publication in
// /.well-known/quantapay.json.
func SignDomainRecord(id *pqcrypto.Identity, zkAddrEncoded, identifier, label string, expiresUnix int64) (*DomainRecord, error) {
	if id == nil {
		return nil, errors.New("identity required")
	}
	_, _, canonicalID, err := ParseDomainAddress(identifier)
	if err != nil {
		return nil, err
	}
	addr, err := zkpool.ParseZKAddress(strings.TrimSpace(zkAddrEncoded))
	if err != nil {
		return nil, err
	}
	canonicalAddr := addr.Encode()
	ptr, err := ComputePointer(canonicalAddr)
	if err != nil {
		return nil, err
	}
	label = strings.TrimSpace(label)
	if len(label) > MaxLabelLen {
		return nil, fmt.Errorf("label exceeds %d chars", MaxLabelLen)
	}
	if expiresUnix < 0 {
		return nil, errors.New("expires_unix cannot be negative")
	}
	d := domainRecordDigest(canonicalID, canonicalAddr, label, expiresUnix, id.SpendPKHash)
	sig, err := pqcrypto.SignMessage(id.SpendKey, CtxDomainAddress, d[:])
	if err != nil {
		return nil, fmt.Errorf("sign domain record: %w", err)
	}
	return &DomainRecord{
		Version:     DomainAddressVersion,
		Identifier:  canonicalID,
		Address:     canonicalAddr,
		Pointer:     ptr,
		Label:       label,
		SpendPKHash: id.SpendPKHash,
		ExpiresUnix: expiresUnix,
		Sig:         sig,
	}, nil
}

// VerifyDomainRecord cryptographically verifies rec against expectedIdentifier and now.
func VerifyDomainRecord(rec *DomainRecord, expectedIdentifier string, now time.Time) error {
	if rec == nil || rec.Sig == nil {
		return errors.New("missing domain record or ML-DSA-87 signature")
	}
	if rec.Version != DomainAddressVersion {
		return fmt.Errorf("unsupported domain record version %d", rec.Version)
	}
	_, _, wantID, err := ParseDomainAddress(expectedIdentifier)
	if err != nil {
		return err
	}
	_, _, gotID, err := ParseDomainAddress(rec.Identifier)
	if err != nil {
		return fmt.Errorf("invalid record identifier: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(gotID), []byte(wantID)) != 1 {
		return fmt.Errorf("domain record identifier mismatch: got %q, want %q", gotID, wantID)
	}
	if err := VerifyPointer(rec.Pointer, rec.Address); err != nil {
		return fmt.Errorf("domain record pointer mismatch: %w", err)
	}
	label := strings.TrimSpace(rec.Label)
	if label != rec.Label || len(label) > MaxLabelLen {
		return errors.New("invalid domain record label")
	}
	if rec.ExpiresUnix < 0 {
		return errors.New("invalid negative expires_unix")
	}
	if rec.ExpiresUnix > 0 && now.Unix() > rec.ExpiresUnix {
		return fmt.Errorf("domain record expired at unix=%d", rec.ExpiresUnix)
	}
	if rec.Sig.Alg != pqcrypto.SigAlgMLDSA87 {
		return fmt.Errorf("domain record requires ML-DSA-87 signature (got alg %d)", rec.Sig.Alg)
	}
	if pqcrypto.PubKeyHash(rec.Sig) != rec.SpendPKHash {
		return errors.New("domain record signature public key does not match spend_pk_hash")
	}
	addr, err := zkpool.ParseZKAddress(strings.TrimSpace(rec.Address))
	if err != nil {
		return err
	}
	canonicalAddr := addr.Encode()
	d := domainRecordDigest(gotID, canonicalAddr, label, rec.ExpiresUnix, rec.SpendPKHash)
	if err := pqcrypto.VerifyMessage(rec.Sig, CtxDomainAddress, d[:]); err != nil {
		return fmt.Errorf("invalid ML-DSA-87 domain signature: %w", err)
	}
	return nil
}

// BuildWellKnownDocument assembles a /.well-known/quantapay.json document from signed records
// belonging to the same domain.
func BuildWellKnownDocument(records ...*DomainRecord) (*WellKnownDocument, error) {
	if len(records) == 0 {
		return nil, errors.New("at least one domain record is required")
	}
	var docDomain string
	names := make(map[string]*DomainRecord, len(records))
	now := time.Unix(0, 0)
	for _, rec := range records {
		if rec == nil {
			return nil, errors.New("nil domain record")
		}
		user, dom, _, err := ParseDomainAddress(rec.Identifier)
		if err != nil {
			return nil, err
		}
		if err := VerifyDomainRecord(rec, rec.Identifier, now); err != nil {
			return nil, err
		}
		if docDomain == "" {
			docDomain = dom
		} else if docDomain != dom {
			return nil, fmt.Errorf("mixed domains %q and %q in well-known document", docDomain, dom)
		}
		names[user] = rec
	}
	return &WellKnownDocument{
		Version: DomainAddressVersion,
		Domain:  docDomain,
		Names:   names,
	}, nil
}

// FormatDNSTXT encodes a compact DNS TXT string (<=255 bytes) referencing the signed qtp1s... pointer.
func FormatDNSTXT(rec *DomainRecord) (string, error) {
	if rec == nil {
		return "", errors.New("record required")
	}
	if _, _, _, err := ParseDomainAddress(rec.Identifier); err != nil {
		return "", err
	}
	if !IsShortPointer(rec.Pointer) {
		return "", errors.New("valid qtp1s pointer required")
	}
	if rec.SpendPKHash.IsZero() {
		return "", errors.New("spend_pk_hash required")
	}
	parts := []string{
		"v=qtp1",
		"id=" + strings.ToLower(strings.TrimSpace(rec.Identifier)),
		"p=" + strings.ToLower(strings.TrimSpace(rec.Pointer)),
		"pk=" + rec.SpendPKHash.Hex(),
	}
	if rec.ExpiresUnix > 0 {
		parts = append(parts, "exp="+strconv.FormatInt(rec.ExpiresUnix, 10))
	}
	if lbl := strings.TrimSpace(rec.Label); lbl != "" {
		esc := url.QueryEscape(lbl)
		candidate := strings.Join(append(parts, "label="+esc), ";")
		if len(candidate) <= 255 {
			return candidate, nil
		}
	}
	out := strings.Join(parts, ";")
	if len(out) > 255 {
		return "", fmt.Errorf("DNS TXT record exceeds 255 bytes (%d)", len(out))
	}
	return out, nil
}

// ParseDNSTXT parses and validates a compact v=qtp1 DNS TXT record.
func ParseDNSTXT(txt string) (*DNSTXTRecord, error) {
	raw := strings.TrimSpace(txt)
	if raw == "" {
		return nil, errors.New("empty DNS TXT record")
	}
	out := &DNSTXTRecord{}
	for _, field := range strings.Split(raw, ";") {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		eq := strings.IndexByte(field, '=')
		if eq <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(field[:eq]))
		v := strings.TrimSpace(field[eq+1:])
		switch k {
		case "v":
			out.Version = v
		case "id":
			out.Identifier = v
		case "p":
			out.Pointer = strings.ToLower(v)
		case "pk":
			h, err := pqcrypto.ParseHash(v)
			if err != nil {
				return nil, fmt.Errorf("invalid pk hash in DNS TXT: %w", err)
			}
			out.SpendPKHash = h
		case "label":
			u, err := url.QueryUnescape(v)
			if err == nil {
				out.Label = strings.TrimSpace(u)
			}
		case "exp":
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 {
				return nil, errors.New("invalid exp in DNS TXT")
			}
			out.ExpiresUnix = n
		}
	}
	if out.Version != "qtp1" {
		return nil, fmt.Errorf("unsupported DNS TXT version %q", out.Version)
	}
	if _, _, canonicalID, err := ParseDomainAddress(out.Identifier); err != nil {
		return nil, err
	} else {
		out.Identifier = canonicalID
	}
	if !IsShortPointer(out.Pointer) {
		return nil, errors.New("invalid qtp1s pointer in DNS TXT")
	}
	if out.SpendPKHash.IsZero() {
		return nil, errors.New("missing spend_pk_hash in DNS TXT")
	}
	return out, nil
}

var (
	cgnatPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	benchmarkPrefix = netip.MustParsePrefix("198.18.0.0/15")
)

// IsSafePublicIP reports whether ip is a globally routable unicast address safe for
// outbound HTTP fetches (after unmapping IPv4-mapped IPv6 forms like ::ffff:127.0.0.1).
func IsSafePublicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if ip.Is4() && (cgnatPrefix.Contains(ip) || benchmarkPrefix.Contains(ip)) {
		return false
	}
	return true
}

// NewSafeHTTPClient returns an HTTP client whose transport resolves DNS at dial time,
// rejects any non-public IP (preventing SSRF and DNS rebinding, including ::ffff:*),
// and disables redirects.
func NewSafeHTTPClient(timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: timeout}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid dial address %q: %w", addr, err)
		}
		if parsed, pErr := netip.ParseAddr(host); pErr == nil {
			if !IsSafePublicIP(parsed) {
				return nil, fmt.Errorf("blocked non-public IP %s (SSRF protection)", parsed)
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(parsed.Unmap().String(), port))
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("resolve %q: %w", host, err)
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("resolve %q: no IP addresses", host)
		}
		for _, ip := range ips {
			if !IsSafePublicIP(ip) {
				return nil, fmt.Errorf("blocked non-public IP %s for %q (SSRF protection)", ip, host)
			}
		}
		// Dial the validated IP directly to defeat DNS rebinding.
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

// ResolveDomainAddress resolves user@domain.tld by checking HTTPS /.well-known/quantapay.json
// first (ML-DSA-87 verified locally), with optional fallback to DNS TXT (<user>._quantapay.<domain>).
func ResolveDomainAddress(ctx context.Context, identifier string, opts DomainResolveOptions) (*DomainRecord, string, error) {
	user, domain, canonicalID, err := ParseDomainAddress(identifier)
	if err != nil {
		return nil, "", err
	}
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	now := nowFn()
	scheme := "https"
	if opts.AllowHTTPForTest {
		scheme = "http"
	}
	client := opts.HTTPClient
	if client == nil {
		if opts.AllowHTTPForTest {
			client = &http.Client{Timeout: 8 * time.Second}
		} else {
			client = NewSafeHTTPClient(8 * time.Second)
		}
	}
	return resolveDomainWithFallback(ctx, user, domain, canonicalID, now, opts, client, scheme)
}

func resolveDomainWithFallback(
	ctx context.Context,
	user, domain, canonicalID string,
	now time.Time,
	opts DomainResolveOptions,
	client *http.Client,
	scheme string,
) (*DomainRecord, string, error) {
	var errs []string

	// 1. HTTPS /.well-known/quantapay.json
	wkURL := fmt.Sprintf("%s://%s%s", scheme, domain, DomainWellKnownPath)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wkURL, nil)
	if err == nil {
		req.Header.Set("Accept", "application/json")
		resp, hErr := client.Do(req)
		if hErr != nil {
			errs = append(errs, fmt.Sprintf("well-known fetch: %v", hErr))
		} else {
			bodyBytes, rErr := readBoundedBody(resp)
			if resp.StatusCode != http.StatusOK {
				errs = append(errs, fmt.Sprintf("well-known HTTP %d", resp.StatusCode))
			} else if rErr != nil {
				errs = append(errs, fmt.Sprintf("well-known read: %v", rErr))
			} else {
				var doc WellKnownDocument
				if jErr := json.Unmarshal(bodyBytes, &doc); jErr != nil {
					errs = append(errs, fmt.Sprintf("well-known JSON: %v", jErr))
				} else if doc.Domain != "" && strings.ToLower(strings.TrimSpace(doc.Domain)) != domain {
					errs = append(errs, fmt.Sprintf("well-known domain mismatch (%q != %q)", doc.Domain, domain))
				} else {
					rec := doc.Names[user]
					verifyID := canonicalID
					if rec == nil && doc.Names["_default"] != nil {
						rec = doc.Names["_default"]
						verifyID = "_default@" + domain
					}
					if rec == nil {
						errs = append(errs, fmt.Sprintf("user %q not listed in well-known document", user))
					} else if vErr := VerifyDomainRecord(rec, verifyID, now); vErr != nil {
						errs = append(errs, fmt.Sprintf("well-known verification failed: %v", vErr))
					} else {
						return rec, "well-known", nil
					}
				}
			}
		}
	}

	// 2. DNS TXT fallback (<user>._quantapay.<domain>, then _quantapay.<domain>)
	lookupTXT := opts.LookupTXT
	if lookupTXT == nil {
		lookupTXT = net.DefaultResolver.LookupTXT
	}
	if opts.ResolvePointer == nil {
		errs = append(errs, "DNS TXT fallback skipped (no pointer resolver configured)")
	} else {
		hosts := []string{user + "._quantapay." + domain, "_quantapay." + domain}
		for _, host := range hosts {
			txts, tErr := lookupTXT(ctx, host)
			if tErr != nil {
				continue
			}
			sort.Strings(txts)
			for _, txt := range txts {
				parsed, pErr := ParseDNSTXT(txt)
				if pErr != nil {
					continue
				}
				if parsed.Identifier != canonicalID {
					continue
				}
				if parsed.ExpiresUnix > 0 && now.Unix() > parsed.ExpiresUnix {
					errs = append(errs, fmt.Sprintf("DNS TXT expired at unix=%d", parsed.ExpiresUnix))
					continue
				}
				rec, rErr := opts.ResolvePointer(ctx, parsed.Pointer)
				if rErr != nil || rec == nil {
					errs = append(errs, fmt.Sprintf("DNS TXT pointer resolve %s: %v", parsed.Pointer, rErr))
					continue
				}
				if vErr := VerifyPointer(parsed.Pointer, rec.Address); vErr != nil {
					errs = append(errs, fmt.Sprintf("DNS TXT pointer SHA3 mismatch: %v", vErr))
					continue
				}
				if rec.SpendPKHash != parsed.SpendPKHash {
					errs = append(errs, "DNS TXT spend_pk_hash mismatch against directory record")
					continue
				}
				lbl := parsed.Label
				if lbl == "" {
					lbl = rec.Label
				}
				return &DomainRecord{
					Version:     DomainAddressVersion,
					Identifier:  canonicalID,
					Address:     rec.Address,
					Pointer:     parsed.Pointer,
					Label:       lbl,
					SpendPKHash: parsed.SpendPKHash,
					ExpiresUnix: parsed.ExpiresUnix,
					Sig:         rec.Sig,
				}, "dns-txt", nil
			}
		}
	}

	if len(errs) == 0 {
		return nil, "", fmt.Errorf("failed to resolve domain address %s", canonicalID)
	}
	return nil, "", fmt.Errorf("failed to resolve %s (%s)", canonicalID, strings.Join(errs, "; "))
}

func readBoundedBody(resp *http.Response) ([]byte, error) {
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, MaxDomainDocBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxDomainDocBytes {
		return nil, errors.New("response exceeds 64 KiB")
	}
	return raw, nil
}

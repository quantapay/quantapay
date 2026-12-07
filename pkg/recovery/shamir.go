package recovery

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"pqpay/pkg/pqcrypto"
)

const (
	shareVersion     = 1
	sharePrefix      = "qtpshare1"
	secretWithTagLen = 36 // 32-byte master seed + 4-byte internal SHA3 integrity tag
	rawShareLen      = 48 // 1 ver + 1 k + 1 n + 1 x + 4 groupID + 36 y + 4 shareChk
)

var b32NoPad = base32.StdEncoding.WithPadding(base32.NoPadding)

// ShareInfo exposes non-secret metadata parsed from a single checksummed Shamir share.
type ShareInfo struct {
	Version   uint8  `json:"version"`
	Threshold uint8  `json:"threshold"`
	Total     uint8  `json:"total"`
	Index     uint8  `json:"index"`
	GroupID   string `json:"group_id"`
}

type parsedShare struct {
	info    ShareInfo
	groupID [4]byte
	y       [secretWithTagLen]byte
}

// gfMul performs constant-time multiplication in GF(2^8) with AES polynomial x^8 + x^4 + x^3 + x + 1 (0x11b).
func gfMul(a, b byte) byte {
	var p byte
	for range 8 {
		mask := ^(b & 1) + 1
		p ^= a & mask
		hi := ^((a >> 7) & 1) + 1
		a = (a << 1) ^ (0x1b & hi)
		b >>= 1
	}
	return p
}

// gfInv computes the multiplicative inverse a^(254) in GF(2^8) without lookup tables.
func gfInv(a byte) byte {
	a2 := gfMul(a, a)
	a3 := gfMul(a2, a)
	a6 := gfMul(a3, a3)
	a12 := gfMul(a6, a6)
	a15 := gfMul(a12, a3)
	a30 := gfMul(a15, a15)
	a60 := gfMul(a30, a30)
	a120 := gfMul(a60, a60)
	a126 := gfMul(a120, a6)
	a252 := gfMul(a126, a126)
	return gfMul(a252, a2)
}

func gfDiv(a, b byte) byte {
	return gfMul(a, gfInv(b))
}

func evalPoly(coeffs []byte, x byte) byte {
	var acc byte
	for i := len(coeffs) - 1; i >= 0; i-- {
		acc = gfMul(acc, x) ^ coeffs[i]
	}
	return acc
}

// SplitSeed splits a 32-byte QuantaPay master seed into total shares requiring any
// threshold shares to reconstruct. Over GF(256), any fewer than threshold shares
// reveal mathematically 0 bits about the seed even against an infinite-power quantum computer.
func SplitSeed(seed [32]byte, threshold, total int) ([]string, error) {
	if threshold < 2 || total < threshold || total > 16 {
		return nil, fmt.Errorf("invalid Shamir parameters: require 2 <= threshold <= total <= 16 (got %d-of-%d)", threshold, total)
	}

	// Embed a 4-byte SHA3 seed integrity tag INSIDE the secret polynomials.
	// Because the tag is shared with fresh uniform random coefficients, < threshold
	// shares leak zero bits, while >= threshold shares cryptographically verify integrity.
	var secret [secretWithTagLen]byte
	copy(secret[:32], seed[:])
	tag := pqcrypto.HashDomain("pqpay.shamir.seedchk.v1", seed[:])
	copy(secret[32:], tag[:4])

	// Random 4-byte group identifier (independent of seed) to prevent mixing unrelated splits.
	var groupID [4]byte
	if _, err := rand.Read(groupID[:]); err != nil {
		return nil, fmt.Errorf("generate share group id: %w", err)
	}

	// Pre-allocate polynomial evaluation outputs: shareY[i][j] = f_j(i+1).
	shareY := make([][secretWithTagLen]byte, total)
	coeffs := make([]byte, threshold)
	for j := range secretWithTagLen {
		coeffs[0] = secret[j]
		if _, err := rand.Read(coeffs[1:]); err != nil {
			return nil, fmt.Errorf("generate random polynomial coefficients: %w", err)
		}
		for i := range total {
			shareY[i][j] = evalPoly(coeffs, byte(i+1))
		}
	}
	// Clear temporary secret buffers.
	clear(coeffs)
	clear(secret[:])

	out := make([]string, total)
	for i := range total {
		var raw [rawShareLen]byte
		raw[0] = shareVersion
		raw[1] = byte(threshold)
		raw[2] = byte(total)
		raw[3] = byte(i + 1)
		copy(raw[4:8], groupID[:])
		copy(raw[8:44], shareY[i][:])
		chk := pqcrypto.HashDomain("pqpay.shamir.sharechk.v1", raw[:44])
		copy(raw[44:48], chk[:4])

		b32 := strings.ToLower(b32NoPad.EncodeToString(raw[:]))
		out[i] = fmt.Sprintf("%s-%dof%d-s%d-%s", sharePrefix, threshold, total, i+1, group4(b32))
	}
	return out, nil
}

func group4(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i += 4 {
		if i > 0 {
			b.WriteByte('-')
		}
		end := i + 4
		if end > len(s) {
			end = len(s)
		}
		b.WriteString(s[i:end])
	}
	return b.String()
}

// ParseShareInfo validates a single share's format & checksum and returns its metadata.
func ParseShareInfo(encoded string) (*ShareInfo, error) {
	ps, err := decodeShare(encoded)
	if err != nil {
		return nil, err
	}
	info := ps.info
	return &info, nil
}

func decodeShare(encoded string) (*parsedShare, error) {
	s := strings.TrimSpace(strings.ToLower(encoded))
	// Strip internal spaces/newlines so pasted multi-line cards work smoothly.
	s = strings.NewReplacer(" ", "", "\n", "", "\r", "", "\t", "").Replace(s)
	parts := strings.SplitN(s, "-", 4)
	if len(parts) != 4 || parts[0] != sharePrefix {
		return nil, errors.New("invalid share format (expected qtpshare1-<k>of<n>-s<idx>-...)")
	}
	payloadB32 := strings.ToUpper(strings.ReplaceAll(parts[3], "-", ""))
	raw, err := b32NoPad.DecodeString(payloadB32)
	if err != nil {
		return nil, fmt.Errorf("invalid share base32 payload: %w", err)
	}
	if len(raw) != rawShareLen {
		return nil, fmt.Errorf("invalid share length: got %d bytes, want %d", len(raw), rawShareLen)
	}
	if b32NoPad.EncodeToString(raw) != payloadB32 {
		return nil, errors.New("share checksum mismatch (non-canonical base32 padding bits)")
	}
	wantChk := pqcrypto.HashDomain("pqpay.shamir.sharechk.v1", raw[:44])
	if subtle.ConstantTimeCompare(raw[44:48], wantChk[:4]) != 1 {
		return nil, errors.New("share checksum mismatch (typo or corrupted share)")
	}
	if raw[0] != shareVersion {
		return nil, fmt.Errorf("unsupported share version %d", raw[0])
	}
	k, n, x := raw[1], raw[2], raw[3]
	if k < 2 || n < k || n > 16 || x < 1 || x > n {
		return nil, fmt.Errorf("invalid share header k=%d n=%d x=%d", k, n, x)
	}
	if parts[1] != fmt.Sprintf("%dof%d", k, n) || parts[2] != fmt.Sprintf("s%d", x) {
		return nil, errors.New("share human-readable prefix does not match encoded header")
	}

	ps := &parsedShare{
		info: ShareInfo{
			Version:   raw[0],
			Threshold: k,
			Total:     n,
			Index:     x,
			GroupID:   hex.EncodeToString(raw[4:8]),
		},
	}
	copy(ps.groupID[:], raw[4:8])
	copy(ps.y[:], raw[8:44])
	return ps, nil
}

// CombineShares reconstructs and cryptographically authenticates the 32-byte master seed
// from at least threshold valid shares belonging to the same split group.
func CombineShares(encoded []string) ([32]byte, error) {
	var zero [32]byte
	if len(encoded) < 2 {
		return zero, errors.New("at least 2 shares are required")
	}

	parsed := make([]*parsedShare, 0, len(encoded))
	seenX := make(map[byte]bool, len(encoded))
	var expectedK, expectedN uint8
	var expectedGroup [4]byte

	for i, raw := range encoded {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		ps, err := decodeShare(raw)
		if err != nil {
			return zero, fmt.Errorf("share #%d: %w", i+1, err)
		}
		if len(parsed) == 0 {
			expectedK = ps.info.Threshold
			expectedN = ps.info.Total
			expectedGroup = ps.groupID
		} else {
			if ps.info.Threshold != expectedK || ps.info.Total != expectedN {
				return zero, fmt.Errorf("share #%d has mismatched threshold/total (%dof%d vs %dof%d)",
					i+1, ps.info.Threshold, ps.info.Total, expectedK, expectedN)
			}
			if ps.groupID != expectedGroup {
				return zero, fmt.Errorf("share #%d belongs to a different backup group (%s vs %s)",
					i+1, ps.info.GroupID, hex.EncodeToString(expectedGroup[:]))
			}
		}
		if seenX[ps.info.Index] {
			return zero, fmt.Errorf("duplicate share index s%d", ps.info.Index)
		}
		seenX[ps.info.Index] = true
		parsed = append(parsed, ps)
	}

	if len(parsed) < int(expectedK) {
		return zero, fmt.Errorf("need at least %d distinct shares, only got %d", expectedK, len(parsed))
	}

	// Interpolate using the first k shares at x = 0.
	secret := interpolateAtZero(parsed[:expectedK])

	// If more than k shares were supplied, verify every extra share agrees on the exact secret.
	for extra := int(expectedK); extra < len(parsed); extra++ {
		subset := make([]*parsedShare, expectedK)
		copy(subset, parsed[:expectedK-1])
		subset[expectedK-1] = parsed[extra]
		alt := interpolateAtZero(subset)
		if subtle.ConstantTimeCompare(secret[:], alt[:]) != 1 {
			return zero, fmt.Errorf("inconsistent extra share s%d detected", parsed[extra].info.Index)
		}
	}

	// Authenticate the recovered 32-byte seed against its embedded 4-byte SHA3 integrity tag.
	var seed [32]byte
	copy(seed[:], secret[:32])
	wantTag := pqcrypto.HashDomain("pqpay.shamir.seedchk.v1", seed[:])
	if subtle.ConstantTimeCompare(secret[32:36], wantTag[:4]) != 1 {
		return zero, errors.New("recovered seed failed SHA3 integrity check (shares corrupted or forged)")
	}
	return seed, nil
}

func interpolateAtZero(shares []*parsedShare) [secretWithTagLen]byte {
	k := len(shares)
	// Precompute Lagrange basis coefficients l_i(0) = prod_{j != i} (x_j / (x_i ^ x_j)).
	basis := make([]byte, k)
	for i := range k {
		num := byte(1)
		den := byte(1)
		xi := shares[i].info.Index
		for j := range k {
			if i == j {
				continue
			}
			xj := shares[j].info.Index
			num = gfMul(num, xj)
			den = gfMul(den, xi^xj)
		}
		basis[i] = gfDiv(num, den)
	}

	var out [secretWithTagLen]byte
	for b := range secretWithTagLen {
		var acc byte
		for i := range k {
			acc ^= gfMul(shares[i].y[b], basis[i])
		}
		out[b] = acc
	}
	return out
}

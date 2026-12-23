package swap

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"pqpay/pkg/pqcrypto"
)

// BTCHTLCScript holds a standard BIP-199 Bitcoin P2WSH OP_SHA256 atomic-swap script
// that uses the exact same 32-byte NIST SHA-256 HashLock as QuantaPay's OpSHA256 VM.
type BTCHTLCScript struct {
	RedeemScriptHex   string `json:"redeem_script_hex"`
	WitnessProgramHex string `json:"witness_program_hex"`
	MainnetAddress    string `json:"mainnet_p2wsh_address"`
	TestnetAddress    string `json:"testnet_p2wsh_address"`
	HashLockHex       string `json:"hash_lock_hex"`
	RefundLockTime    uint32 `json:"refund_locktime"`
}

// BuildBTCHTLCScript constructs a canonical BIP-199 Bitcoin SegWit v0 (P2WSH) HTLC:
//
//	OP_IF
//	  OP_SHA256 <32-byte hashLock> OP_EQUALVERIFY
//	  <33-byte compressed recipientPubKey> OP_CHECKSIG
//	OP_ELSE
//	  <minimal-encoded refundLockTime> OP_CHECKLOCKTIMEVERIFY OP_DROP
//	  <33-byte compressed refundPubKey> OP_CHECKSIG
//	OP_ENDIF
func BuildBTCHTLCScript(hashLock pqcrypto.Hash, recipientPubKeyHex, refundPubKeyHex string, refundLockTime uint32) (*BTCHTLCScript, error) {
	if hashLock.IsZero() {
		return nil, errors.New("non-zero 32-byte SHA-256 hashLock required")
	}
	rcptPub, err := decodeCompressedSecp256k1PubKey(recipientPubKeyHex)
	if err != nil {
		return nil, fmt.Errorf("recipient pubkey: %w", err)
	}
	refPub, err := decodeCompressedSecp256k1PubKey(refundPubKeyHex)
	if err != nil {
		return nil, fmt.Errorf("refund pubkey: %w", err)
	}
	if refundLockTime == 0 {
		return nil, errors.New("refundLockTime must be > 0 (block height or unix timestamp)")
	}

	lockBytes := encodeBTCScriptNum(int64(refundLockTime))
	script := make([]byte, 0, 120)
	script = append(script, 0x63) // OP_IF
	script = append(script, 0xa8) // OP_SHA256
	script = append(script, 32)   // PUSH 32 bytes
	script = append(script, hashLock[:]...)
	script = append(script, 0x88) // OP_EQUALVERIFY
	script = append(script, 33)   // PUSH 33 bytes
	script = append(script, rcptPub...)
	script = append(script, 0xac) // OP_CHECKSIG
	script = append(script, 0x67) // OP_ELSE
	if refundLockTime >= 1 && refundLockTime <= 16 {
		script = append(script, byte(0x50+refundLockTime)) // Minimal OP_1..OP_16 push
	} else {
		script = append(script, byte(len(lockBytes)))
		script = append(script, lockBytes...)
	}
	script = append(script, 0xb1) // OP_CHECKLOCKTIMEVERIFY
	script = append(script, 0x75) // OP_DROP
	script = append(script, 33)   // PUSH 33 bytes
	script = append(script, refPub...)
	script = append(script, 0xac) // OP_CHECKSIG
	script = append(script, 0x68) // OP_ENDIF

	wsh := sha256.Sum256(script)
	mainAddr, err := encodeSegWitV0Bech32("bc", wsh[:])
	if err != nil {
		return nil, err
	}
	testAddr, err := encodeSegWitV0Bech32("tb", wsh[:])
	if err != nil {
		return nil, err
	}

	return &BTCHTLCScript{
		RedeemScriptHex:   hex.EncodeToString(script),
		WitnessProgramHex: hex.EncodeToString(wsh[:]),
		MainnetAddress:    mainAddr,
		TestnetAddress:    testAddr,
		HashLockHex:       "0x" + hashLock.Hex(),
		RefundLockTime:    refundLockTime,
	}, nil
}

func decodeCompressedSecp256k1PubKey(s string) ([]byte, error) {
	clean := strings.TrimPrefix(strings.TrimSpace(strings.ToLower(s)), "0x")
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != 33 || (b[0] != 0x02 && b[0] != 0x03) {
		return nil, errors.New("expected 33-byte compressed secp256k1 pubkey hex starting with 02 or 03")
	}
	return b, nil
}

// encodeBTCScriptNum encodes a positive integer in Bitcoin Script minimal CScriptNum little-endian format.
func encodeBTCScriptNum(v int64) []byte {
	var out []byte
	for v > 0 {
		out = append(out, byte(v&0xff))
		v >>= 8
	}
	if len(out) > 0 && (out[len(out)-1]&0x80) != 0 {
		out = append(out, 0x00)
	}
	return out
}

// --- Pure-Go BIP-173 Bech32 encoder for SegWit v0 P2WSH (bc1q... / tb1q...) ---

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

func bech32Polymod(values []byte) uint32 {
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, v := range values {
		b := chk >> 25
		chk = ((chk & 0x1ffffff) << 5) ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (b>>uint(i))&1 != 0 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

func bech32HRPExpand(hrp string) []byte {
	out := make([]byte, 0, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]>>5)
	}
	out = append(out, 0)
	for i := 0; i < len(hrp); i++ {
		out = append(out, hrp[i]&31)
	}
	return out
}

func convertBits8To5(data []byte) []byte {
	var acc uint32
	var bits uint
	out := make([]byte, 0, (len(data)*8+4)/5)
	for _, b := range data {
		acc = (acc << 8) | uint32(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out = append(out, byte((acc>>bits)&31))
		}
	}
	if bits > 0 {
		out = append(out, byte((acc<<(5-bits))&31))
	}
	return out
}

func encodeSegWitV0Bech32(hrp string, prog []byte) (string, error) {
	if len(prog) != 32 {
		return "", errors.New("P2WSH witness program must be 32 bytes")
	}
	data := append([]byte{0x00}, convertBits8To5(prog)...) // witness version 0
	values := append(bech32HRPExpand(hrp), data...)
	values = append(values, 0, 0, 0, 0, 0, 0)
	pm := bech32Polymod(values) ^ 1
	var sb strings.Builder
	sb.WriteString(hrp)
	sb.WriteByte('1')
	for _, d := range data {
		sb.WriteByte(bech32Charset[d])
	}
	for i := 0; i < 6; i++ {
		sb.WriteByte(bech32Charset[(pm>>uint(5*(5-i)))&31])
	}
	return sb.String(), nil
}

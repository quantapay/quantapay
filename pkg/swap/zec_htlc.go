package swap

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"math/bits"

	"pqpay/pkg/pqcrypto"
)

// ZECHTLCScript holds a standard Zcash legacy P2SH (t3... mainnet / t2... testnet)
// BIP-199 OP_SHA256 + OP_CHECKLOCKTIMEVERIFY atomic-swap script using the exact same
// 32-byte NIST SHA-256 HashLock as QuantaPay's OpSHA256 Note-Predicate VM.
// Users unshield from Orchard/Sapling (u1.../zs1...) to fund the t3... P2SH escrow
// and auto-shield immediately back into Orchard/Sapling upon claim or refund.
type ZECHTLCScript struct {
	RedeemScriptHex string `json:"redeem_script_hex"`
	ScriptHash160   string `json:"script_hash160_hex"`
	MainnetAddress  string `json:"mainnet_p2sh_address"` // t3...
	TestnetAddress  string `json:"testnet_p2sh_address"` // t2...
	HashLockHex     string `json:"hash_lock_hex"`
	RefundLockTime  uint32 `json:"refund_locktime"`
}

// BuildZECHTLCScript constructs a Zcash transparent P2SH HTLC redeem script and
// Base58Check-encoded mainnet (t3..., prefix 0x1CBD) and testnet (t2..., prefix 0x1CBA)
// addresses compatible with Zcash's pre-SegWit Bitcoin-compatible script engine.
func BuildZECHTLCScript(hashLock pqcrypto.Hash, recipientPubKeyHex, refundPubKeyHex string, refundLockTime uint32) (*ZECHTLCScript, error) {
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
		return nil, errors.New("refundLockTime must be > 0 (Zcash block height or unix timestamp)")
	}

	lockBytes := encodeBTCScriptNum(int64(refundLockTime))
	script := make([]byte, 0, 120)
	script = append(script, 0x63) // OP_IF
	script = append(script, 0xa8) // OP_SHA256
	script = append(script, 32)   // PUSH 32
	script = append(script, hashLock[:]...)
	script = append(script, 0x88) // OP_EQUALVERIFY
	script = append(script, 33)   // PUSH 33
	script = append(script, rcptPub...)
	script = append(script, 0xac) // OP_CHECKSIG
	script = append(script, 0x67) // OP_ELSE
	if refundLockTime >= 1 && refundLockTime <= 16 {
		script = append(script, byte(0x50+refundLockTime)) // Minimal OP_1..OP_16
	} else {
		script = append(script, byte(len(lockBytes)))
		script = append(script, lockBytes...)
	}
	script = append(script, 0xb1) // OP_CHECKLOCKTIMEVERIFY
	script = append(script, 0x75) // OP_DROP
	script = append(script, 33)   // PUSH 33
	script = append(script, refPub...)
	script = append(script, 0xac) // OP_CHECKSIG
	script = append(script, 0x68) // OP_ENDIF

	sha := sha256.Sum256(script)
	h160 := ripemd160Sum(sha[:])

	mainAddr := base58CheckEncode([]byte{0x1c, 0xbd}, h160[:]) // Zcash Mainnet P2SH -> t3...
	testAddr := base58CheckEncode([]byte{0x1c, 0xba}, h160[:]) // Zcash Testnet P2SH -> t2...

	return &ZECHTLCScript{
		RedeemScriptHex: hex.EncodeToString(script),
		ScriptHash160:   hex.EncodeToString(h160[:]),
		MainnetAddress:  mainAddr,
		TestnetAddress:  testAddr,
		HashLockHex:     "0x" + hashLock.Hex(),
		RefundLockTime:  refundLockTime,
	}, nil
}

// --- Pure-Go Base58Check (Bitcoin / Zcash alphabet, zero external dependencies) ---

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

func base58CheckEncode(version, payload []byte) string {
	raw := make([]byte, 0, len(version)+len(payload)+4)
	raw = append(raw, version...)
	raw = append(raw, payload...)
	h1 := sha256.Sum256(raw)
	h2 := sha256.Sum256(h1[:])
	raw = append(raw, h2[:4]...)

	x := new(big.Int).SetBytes(raw)
	base := big.NewInt(58)
	mod := new(big.Int)
	var out []byte
	for x.Sign() > 0 {
		x.QuoRem(x, base, mod)
		out = append(out, base58Alphabet[mod.Int64()])
	}
	for _, b := range raw {
		if b != 0 {
			break
		}
		out = append(out, base58Alphabet[0])
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return string(out)
}

// --- Pure-Go RIPEMD-160 (ISO/IEC 10118-3 / Dobbertin, Bosselaers, Preneel) ---

var (
	rmdR1 = [80]uint8{
		0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
		7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
		3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
		1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
		4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
	}
	rmdR2 = [80]uint8{
		5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
		6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
		15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
		8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
		12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
	}
	rmdS1 = [80]uint8{
		11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
		7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
		11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
		11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
		9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
	}
	rmdS2 = [80]uint8{
		8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
		9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
		9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
		15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
		8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
	}
)

func ripemd160Sum(msg []byte) [20]byte {
	h := [5]uint32{0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0}
	bitLen := uint64(len(msg)) * 8
	padded := make([]byte, len(msg), len(msg)+72)
	copy(padded, msg)
	padded = append(padded, 0x80)
	for len(padded)%64 != 56 {
		padded = append(padded, 0x00)
	}
	var lenBuf [8]byte
	binary.LittleEndian.PutUint64(lenBuf[:], bitLen)
	padded = append(padded, lenBuf[:]...)

	var x [16]uint32
	for off := 0; off < len(padded); off += 64 {
		for i := 0; i < 16; i++ {
			x[i] = binary.LittleEndian.Uint32(padded[off+i*4 : off+(i+1)*4])
		}
		a1, b1, c1, d1, e1 := h[0], h[1], h[2], h[3], h[4]
		a2, b2, c2, d2, e2 := h[0], h[1], h[2], h[3], h[4]

		for j := 0; j < 80; j++ {
			var f1, k1, f2, k2 uint32
			switch {
			case j < 16:
				f1, k1 = b1^c1^d1, 0x00000000
				f2, k2 = b2^(c2|^d2), 0x50a28be6
			case j < 32:
				f1, k1 = (b1&c1)|(^b1&d1), 0x5a827999
				f2, k2 = (b2&d2)|(c2&^d2), 0x5c4dd124
			case j < 48:
				f1, k1 = (b1|^c1)^d1, 0x6ed9eba1
				f2, k2 = (b2|^c2)^d2, 0x6d703ef3
			case j < 64:
				f1, k1 = (b1&d1)|(c1&^d1), 0x8f1bbcdc
				f2, k2 = (b2&c2)|(^b2&d2), 0x7a6d76e9
			default:
				f1, k1 = b1^(c1|^d1), 0xa953fd4e
				f2, k2 = b2^c2^d2, 0x00000000
			}
			t1 := bits.RotateLeft32(a1+f1+x[rmdR1[j]]+k1, int(rmdS1[j])) + e1
			a1, e1, d1, c1, b1 = e1, d1, bits.RotateLeft32(c1, 10), b1, t1

			t2 := bits.RotateLeft32(a2+f2+x[rmdR2[j]]+k2, int(rmdS2[j])) + e2
			a2, e2, d2, c2, b2 = e2, d2, bits.RotateLeft32(c2, 10), b2, t2
		}

		t := h[1] + c1 + d2
		h[1] = h[2] + d1 + e2
		h[2] = h[3] + e1 + a2
		h[3] = h[4] + a1 + b2
		h[4] = h[0] + b1 + c2
		h[0] = t
	}

	var out [20]byte
	for i := 0; i < 5; i++ {
		binary.LittleEndian.PutUint32(out[i*4:(i+1)*4], h[i])
	}
	return out
}

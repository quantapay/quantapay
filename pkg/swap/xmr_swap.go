package swap

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"math/bits"
	"strings"

	"pqpay/pkg/pqcrypto"
)

// XMRKeyShare holds one party's half of a 2-of-2 Monero split-key atomic swap
// (private/public spend-key share + private/public view-key share).
type XMRKeyShare struct {
	PrivateSpendHex string `json:"private_spend_hex"` // 32-byte canonical Ed25519 scalar (KEEP SECRET until Claim/Refund!)
	PublicSpendHex  string `json:"public_spend_hex"`  // 32-byte compressed Ed25519 point (share publicly with counterparty)
	PrivateViewHex  string `json:"private_view_hex"`  // 32-byte view-key share (exchange so both can watch incoming XMR)
	PublicViewHex   string `json:"public_view_hex"`   // 32-byte public view-key share
}

// XMRSharedAddress describes the 2-of-2 shared Monero deposit address funded during a QTP <-> XMR swap.
// Neither party can spend alone until the counterparty reveals their spend-key share on QuantaPay.
type XMRSharedAddress struct {
	MainnetAddress         string `json:"mainnet_xmr_address"`  // 95-char Monero mainnet address (4...)
	StagenetAddress        string `json:"stagenet_xmr_address"` // 95-char Monero stagenet address (5...)
	CombinedPublicSpendHex string `json:"combined_public_spend_hex"`
	CombinedPublicViewHex  string `json:"combined_public_view_hex"`
	CombinedPrivateViewHex string `json:"combined_private_view_hex"`
}

// XMRRecoveredWallet holds the reconstructed full Monero spend+view keypair once both shares
// (s_A and s_B) are known — directly importable into Cake Wallet or monero-wallet-cli!
type XMRRecoveredWallet struct {
	MainnetAddress          string `json:"mainnet_xmr_address"`
	StagenetAddress         string `json:"stagenet_xmr_address"`
	CombinedPrivateSpendHex string `json:"combined_private_spend_hex"`
	CombinedPrivateViewHex  string `json:"combined_private_view_hex"`
	CombinedPublicSpendHex  string `json:"combined_public_spend_hex"`
	CombinedPublicViewHex   string `json:"combined_public_view_hex"`
}

// GenerateXMRKeyShare creates a fresh CSPRNG Monero spend-key share and view-key share.
func GenerateXMRKeyShare() (*XMRKeyShare, error) {
	s, err := pqcrypto.Ed25519GenerateScalar()
	if err != nil {
		return nil, err
	}
	pubS, err := pqcrypto.Ed25519ScalarBaseMult(s[:])
	if err != nil {
		return nil, err
	}
	v, err := pqcrypto.Ed25519GenerateScalar()
	if err != nil {
		return nil, err
	}
	pubV, err := pqcrypto.Ed25519ScalarBaseMult(v[:])
	if err != nil {
		return nil, err
	}
	return &XMRKeyShare{
		PrivateSpendHex: hex.EncodeToString(s[:]),
		PublicSpendHex:  hex.EncodeToString(pubS[:]),
		PrivateViewHex:  hex.EncodeToString(v[:]),
		PublicViewHex:   hex.EncodeToString(pubV[:]),
	}, nil
}

// BuildSharedXMRAddress combines two parties' public spend keys (P_A + P_B) and private view
// keys (v_A + v_B mod L) into the canonical 95-character Monero mainnet (4...) and stagenet (5...)
// standard deposit addresses.
func BuildSharedXMRAddress(pubSpendAHex, pubSpendBHex, privViewAHex, privViewBHex string) (*XMRSharedAddress, error) {
	pA, err := decodeHex32(pubSpendAHex)
	if err != nil {
		return nil, fmt.Errorf("pubSpendA: %w", err)
	}
	pB, err := decodeHex32(pubSpendBHex)
	if err != nil {
		return nil, fmt.Errorf("pubSpendB: %w", err)
	}
	vA, err := decodeHex32(privViewAHex)
	if err != nil {
		return nil, fmt.Errorf("privViewA: %w", err)
	}
	vB, err := decodeHex32(privViewBHex)
	if err != nil {
		return nil, fmt.Errorf("privViewB: %w", err)
	}

	if err := pqcrypto.Ed25519ValidatePoint(pA[:]); err != nil {
		return nil, fmt.Errorf("pubSpendA invalid point: %w", err)
	}
	if err := pqcrypto.Ed25519ValidatePoint(pB[:]); err != nil {
		return nil, fmt.Errorf("pubSpendB invalid point: %w", err)
	}
	combPubSpend, err := pqcrypto.Ed25519AddPoints(pA[:], pB[:])
	if err != nil {
		return nil, fmt.Errorf("combine public spend keys: %w", err)
	}
	if err := pqcrypto.Ed25519ValidatePoint(combPubSpend[:]); err != nil {
		return nil, fmt.Errorf("combined public spend key invalid point: %w", err)
	}
	combPrivView, err := pqcrypto.Ed25519AddScalars(vA[:], vB[:])
	if err != nil {
		return nil, fmt.Errorf("combine private view keys: %w", err)
	}
	combPubView, err := pqcrypto.Ed25519ScalarBaseMult(combPrivView[:])
	if err != nil {
		return nil, fmt.Errorf("derive combined public view key: %w", err)
	}

	return &XMRSharedAddress{
		MainnetAddress:         encodeMoneroStandardAddress(0x12, combPubSpend, combPubView),
		StagenetAddress:        encodeMoneroStandardAddress(0x18, combPubSpend, combPubView),
		CombinedPublicSpendHex: hex.EncodeToString(combPubSpend[:]),
		CombinedPublicViewHex:  hex.EncodeToString(combPubView[:]),
		CombinedPrivateViewHex: hex.EncodeToString(combPrivView[:]),
	}, nil
}

// CombineXMRSwapKeys reconstructs the full spendable Monero private spend key S = (s_A + s_B) mod L
// once the counterparty reveals their scalar on QuantaPay, ready for Cake Wallet or monero-wallet-cli.
func CombineXMRSwapKeys(privSpendAHex, privSpendBHex, privViewAHex, privViewBHex string) (*XMRRecoveredWallet, error) {
	sA, err := decodeHex32(privSpendAHex)
	if err != nil {
		return nil, fmt.Errorf("privSpendA: %w", err)
	}
	sB, err := decodeHex32(privSpendBHex)
	if err != nil {
		return nil, fmt.Errorf("privSpendB: %w", err)
	}
	vA, err := decodeHex32(privViewAHex)
	if err != nil {
		return nil, fmt.Errorf("privViewA: %w", err)
	}
	vB, err := decodeHex32(privViewBHex)
	if err != nil {
		return nil, fmt.Errorf("privViewB: %w", err)
	}

	combPrivSpend, err := pqcrypto.Ed25519AddScalars(sA[:], sB[:])
	if err != nil {
		return nil, fmt.Errorf("combine private spend keys: %w", err)
	}
	combPubSpend, err := pqcrypto.Ed25519ScalarBaseMult(combPrivSpend[:])
	if err != nil {
		return nil, fmt.Errorf("derive combined public spend key: %w", err)
	}
	combPrivView, err := pqcrypto.Ed25519AddScalars(vA[:], vB[:])
	if err != nil {
		return nil, fmt.Errorf("combine private view keys: %w", err)
	}
	combPubView, err := pqcrypto.Ed25519ScalarBaseMult(combPrivView[:])
	if err != nil {
		return nil, fmt.Errorf("derive combined public view key: %w", err)
	}

	return &XMRRecoveredWallet{
		MainnetAddress:          encodeMoneroStandardAddress(0x12, combPubSpend, combPubView),
		StagenetAddress:         encodeMoneroStandardAddress(0x18, combPubSpend, combPubView),
		CombinedPrivateSpendHex: hex.EncodeToString(combPrivSpend[:]),
		CombinedPrivateViewHex:  hex.EncodeToString(combPrivView[:]),
		CombinedPublicSpendHex:  hex.EncodeToString(combPubSpend[:]),
		CombinedPublicViewHex:   hex.EncodeToString(combPubView[:]),
	}, nil
}

func decodeHex32(s string) ([32]byte, error) {
	clean := strings.TrimPrefix(strings.TrimSpace(strings.ToLower(s)), "0x")
	b, err := hex.DecodeString(clean)
	if err != nil || len(b) != 32 {
		return [32]byte{}, errors.New("expected 64 hex chars (32 bytes)")
	}
	var out [32]byte
	copy(out[:], b)
	return out, nil
}

// --- Monero Standard Address Encoding (Keccak-256 0x01 pad + Monero 8-byte Block Base58) ---

var moneroEncodedBlockSizes = [9]int{0, 2, 3, 5, 6, 7, 9, 10, 11}

func encodeMoneroStandardAddress(networkByte byte, pubSpend, pubView [32]byte) string {
	var raw [69]byte
	raw[0] = networkByte
	copy(raw[1:33], pubSpend[:])
	copy(raw[33:65], pubView[:])
	chk := keccak256Sum(raw[:65])
	copy(raw[65:69], chk[:4])
	return moneroBase58Encode(raw[:])
}

func moneroBase58Encode(data []byte) string {
	var sb strings.Builder
	base := big.NewInt(58)
	mod := new(big.Int)
	for off := 0; off < len(data); off += 8 {
		end := off + 8
		if end > len(data) {
			end = len(data)
		}
		block := data[off:end]
		outLen := moneroEncodedBlockSizes[len(block)]
		buf := make([]byte, outLen)
		for i := range buf {
			buf[i] = base58Alphabet[0]
		}
		x := new(big.Int).SetBytes(block)
		for idx := outLen - 1; idx >= 0 && x.Sign() > 0; idx-- {
			x.QuoRem(x, base, mod)
			buf[idx] = base58Alphabet[mod.Int64()]
		}
		sb.Write(buf)
	}
	return sb.String()
}

// --- Pure-Go Original Keccak-256 (0x01 padding, required by Monero & Ethereum) ---

var keccakRC = [24]uint64{
	0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
	0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
	0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
	0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
	0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
	0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
}

var keccakRot = [24]int{
	1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
	27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
}

var keccakPi = [24]int{
	10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
	15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
}

func keccakF1600(st *[25]uint64) {
	var bc [5]uint64
	for r := 0; r < 24; r++ {
		// Theta
		for i := 0; i < 5; i++ {
			bc[i] = st[i] ^ st[i+5] ^ st[i+10] ^ st[i+15] ^ st[i+20]
		}
		for i := 0; i < 5; i++ {
			t := bc[(i+4)%5] ^ bits.RotateLeft64(bc[(i+1)%5], 1)
			for j := 0; j < 25; j += 5 {
				st[j+i] ^= t
			}
		}
		// Rho & Pi
		t := st[1]
		for i := 0; i < 24; i++ {
			j := keccakPi[i]
			bc[0] = st[j]
			st[j] = bits.RotateLeft64(t, keccakRot[i])
			t = bc[0]
		}
		// Chi
		for j := 0; j < 25; j += 5 {
			for i := 0; i < 5; i++ {
				bc[i] = st[j+i]
			}
			for i := 0; i < 5; i++ {
				st[j+i] ^= (^bc[(i+1)%5]) & bc[(i+2)%5]
			}
		}
		// Iota
		st[0] ^= keccakRC[r]
	}
}

func keccak256Sum(msg []byte) [32]byte {
	const rate = 136 // 1088 bits
	var st [25]uint64
	off := 0
	for len(msg)-off >= rate {
		for i := 0; i < rate/8; i++ {
			st[i] ^= binary.LittleEndian.Uint64(msg[off+i*8 : off+(i+1)*8])
		}
		keccakF1600(&st)
		off += rate
	}
	var block [rate]byte
	rem := copy(block[:], msg[off:])
	block[rem] = 0x01 // Original Keccak domain separator (NOT NIST 0x06)
	block[rate-1] |= 0x80
	for i := 0; i < rate/8; i++ {
		st[i] ^= binary.LittleEndian.Uint64(block[i*8 : (i+1)*8])
	}
	keccakF1600(&st)

	var out [32]byte
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint64(out[i*8:(i+1)*8], st[i])
	}
	return out
}

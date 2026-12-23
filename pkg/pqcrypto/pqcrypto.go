// Package pqcrypto implements post-quantum cryptographic primitives for pqpay
// using Go's native NIST FIPS 202 (SHA-3), FIPS 203 (ML-KEM-1024), and
// FIPS 204 (ML-DSA-87 / ML-DSA-65) standard library implementations.
package pqcrypto

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	// AddressPrefix identifies QuantaPay (QTP) Phase 1 stealth addresses.
	AddressPrefix = "qtp1"

	// MaxMemoSize caps encrypted user memo size in bytes.
	MaxMemoSize = 128

	// Signature domain-separation contexts (FIPS 204 ML-DSA context strings).
	CtxSpendAuth     = "pqpay.spend.v1"
	CtxAssetMint     = "pqpay.mint.v1"
	CtxBlockVote     = "pqpay.vote.v1"
	CtxBlockPropose  = "pqpay.block.v1"
	CtxPeerAuth      = "pqpay.peer.v1"
	CtxReleaseAttest = "pqpay.release.v1"
)

// SigAlgorithmID versions signature algorithms for Phase 3 crypto-agility.
type SigAlgorithmID uint8

const (
	SigAlgMLDSA87 SigAlgorithmID = 1 // NIST Level 5 (payments & root keys)
	SigAlgMLDSA65 SigAlgorithmID = 2 // NIST Level 3 (fast consensus voting)
)

// KEMAlgorithmID versions key-encapsulation algorithms for crypto-agility.
type KEMAlgorithmID uint8

const (
	KEMAlgMLKEM1024 KEMAlgorithmID = 1 // NIST Level 5 (harvest-now-decrypt-later resistant)
)

// Hash is a 256-bit SHA3-256 digest.
type Hash [32]byte

// IsZero returns true if all bytes are zero.
func (h Hash) IsZero() bool {
	return h == (Hash{})
}

// Hex returns lowercase hexadecimal representation.
func (h Hash) Hex() string {
	return hex.EncodeToString(h[:])
}

// Short returns a compact prefix for logs/UI.
func (h Hash) Short() string {
	return hex.EncodeToString(h[:6])
}

// MarshalJSON encodes Hash as a hex string.
func (h Hash) MarshalJSON() ([]byte, error) {
	return json.Marshal(h.Hex())
}

// UnmarshalJSON decodes Hash from a hex string.
func (h *Hash) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	parsed, err := ParseHash(s)
	if err != nil {
		return err
	}
	*h = parsed
	return nil
}

// ParseHash decodes a 64-char hex string into a Hash.
func ParseHash(s string) (Hash, error) {
	var h Hash
	b, err := hex.DecodeString(strings.TrimPrefix(s, "0x"))
	if err != nil {
		return h, fmt.Errorf("invalid hex hash: %w", err)
	}
	if len(b) != len(h) {
		return h, fmt.Errorf("expected 32-byte hash, got %d bytes", len(b))
	}
	copy(h[:], b)
	return h, nil
}

// HashDomain computes a canonical, length-prefixed SHA3-256 digest under domain.
// Length-prefixing every field prevents ambiguity/concatenation collisions.
func HashDomain(domain string, parts ...[]byte) Hash {
	h := sha3.New256()
	var lenBuf [4]byte
	binary.LittleEndian.PutUint16(lenBuf[:2], uint16(len(domain)))
	h.Write(lenBuf[:2])
	h.Write([]byte(domain))
	for _, p := range parts {
		binary.LittleEndian.PutUint32(lenBuf[:], uint32(len(p)))
		h.Write(lenBuf[:])
		h.Write(p)
	}
	var out Hash
	h.Sum(out[:0])
	return out
}

// ComputeStealthOwner derives a one-time unlinkable destination hash for a note
// from the recipient's static spend-key hash and the per-note ML-KEM secret.
func ComputeStealthOwner(spendPKHash Hash, sharedSecret []byte) Hash {
	return HashDomain("pqpay.stealth.v1", spendPKHash[:], sharedSecret)
}

// ComputeViewTag derives a 1-byte fast-reject filter from the ephemeral ML-KEM
// shared secret. Because the shared secret is fresh per output, ViewTag leaks
// zero recipient linkability to observers.
func ComputeViewTag(sharedSecret []byte) byte {
	tagHash := HashDomain("pqpay.viewtag.v1", sharedSecret)
	return tagHash[0]
}

// NativeAssetID is the canonical all-zero AssetID representing native PQP.
var NativeAssetID = Hash{}

// DeriveAssetID deterministically computes a unique confidential token AssetID
// bound to its ML-DSA-87 issuer public key hash, ticker, and salt.
func DeriveAssetID(issuerPKHash Hash, ticker string, salt [16]byte) Hash {
	return HashDomain("pqpay.asset.v1", issuerPKHash[:], []byte(ticker), salt[:])
}

// ComputeNoteCommitment binds value, one-time stealth owner, and blinding factor
// for standard native PQP payments (zero AssetID, PredicateHash, and AppDataHash).
func ComputeNoteCommitment(value uint64, stealthOwner Hash, blinding [32]byte) Hash {
	return ComputeContractNoteCommitment(value, NativeAssetID, stealthOwner, Hash{}, Hash{}, blinding)
}

// ComputeContractNoteCommitment uniformly commits to value, asset ID, stealth owner,
// optional Note-Predicate program hash, optional app data hash, and blinding factor.
// Because all notes share the same commitment layout, unspent contracts and plain
// payments are indistinguishable on-chain.
func ComputeContractNoteCommitment(value uint64, assetID, stealthOwner, predicateHash, appDataHash Hash, blinding [32]byte) Hash {
	var valBuf [8]byte
	binary.LittleEndian.PutUint64(valBuf[:], value)
	return HashDomain(
		"pqpay.cm.v2",
		valBuf[:],
		assetID[:],
		stealthOwner[:],
		predicateHash[:],
		appDataHash[:],
		blinding[:],
	)
}

// ComputeNullifier deterministically derives a unique double-spend tag from the
// owner's secret nullifier key, the note commitment, and its Merkle leaf index.
func ComputeNullifier(nullifierKey [32]byte, commitment Hash, leafIndex uint64) Hash {
	var idxBuf [8]byte
	binary.LittleEndian.PutUint64(idxBuf[:], leafIndex)
	return HashDomain("pqpay.nf.v1", nullifierKey[:], commitment[:], idxBuf[:])
}

// Identity holds a user's post-quantum secret keys derived from a 32-byte seed.
type Identity struct {
	Seed         [32]byte
	SpendKey     *mldsa.PrivateKey           // ML-DSA-87 spend authorization key
	ConsensusKey *mldsa.PrivateKey           // ML-DSA-65 compact consensus signing key
	ViewKey      *mlkem.DecapsulationKey1024 // ML-KEM-1024 private viewing key
	NullifierKey [32]byte                    // Secret key for nullifier derivation
	SpendPKHash  Hash                        // SHA3-256(SpendPK)
}

// Zeroize overwrites all secret key byte buffers in RAM (best-effort Go memory hygiene on wallet lock).
func (id *Identity) Zeroize() {
	if id == nil {
		return
	}
	clear(id.Seed[:])
	clear(id.NullifierKey[:])
	id.SpendKey = nil
	id.ConsensusKey = nil
	id.ViewKey = nil
}

// GenerateIdentity creates a fresh cryptographically random post-quantum identity.
func GenerateIdentity() (*Identity, error) {
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, fmt.Errorf("generate seed: %w", err)
	}
	defer clear(seed[:])
	return DeriveIdentityFromSeed(seed)
}

// DeriveIdentityFromSeed deterministically derives all PQ keys from a 32-byte master seed.
func DeriveIdentityFromSeed(seed [32]byte) (*Identity, error) {
	spendSeed, err := hkdf.Key(sha3.New256, seed[:], nil, "pqpay.seed.mldsa87.spend.v1", mldsa.PrivateKeySize)
	if err != nil {
		return nil, fmt.Errorf("derive spend seed: %w", err)
	}
	defer clear(spendSeed)
	spendKey, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), spendSeed)
	if err != nil {
		return nil, fmt.Errorf("init ML-DSA-87 spend key: %w", err)
	}

	consSeed, err := hkdf.Key(sha3.New256, seed[:], nil, "pqpay.seed.mldsa65.consensus.v1", mldsa.PrivateKeySize)
	if err != nil {
		return nil, fmt.Errorf("derive consensus seed: %w", err)
	}
	defer clear(consSeed)
	consKey, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), consSeed)
	if err != nil {
		return nil, fmt.Errorf("init ML-DSA-65 consensus key: %w", err)
	}

	kemSeed, err := hkdf.Key(sha3.New256, seed[:], nil, "pqpay.seed.mlkem1024.view.v1", mlkem.SeedSize)
	if err != nil {
		return nil, fmt.Errorf("derive view seed: %w", err)
	}
	defer clear(kemSeed)
	viewKey, err := mlkem.NewDecapsulationKey1024(kemSeed)
	if err != nil {
		return nil, fmt.Errorf("init ML-KEM-1024 view key: %w", err)
	}

	nfSlice, err := hkdf.Key(sha3.New256, seed[:], nil, "pqpay.seed.nullifier.v1", 32)
	if err != nil {
		return nil, fmt.Errorf("derive nullifier key: %w", err)
	}
	defer clear(nfSlice)
	var nfKey [32]byte
	copy(nfKey[:], nfSlice)

	spendPKHash := HashDomain("pqpay.pkhash.v1", []byte{byte(SigAlgMLDSA87)}, spendKey.PublicKey().Bytes())

	return &Identity{
		Seed:         seed,
		SpendKey:     spendKey,
		ConsensusKey: consKey,
		ViewKey:      viewKey,
		NullifierKey: nfKey,
		SpendPKHash:  spendPKHash,
	}, nil
}

// PublicAddress returns the shareable stealth receiving address for this identity.
func (id *Identity) PublicAddress() *PublicAddress {
	ekBytes := id.ViewKey.EncapsulationKey().Bytes()
	cp := make([]byte, len(ekBytes))
	copy(cp, ekBytes)
	return &PublicAddress{
		Version:       1,
		SigAlg:        SigAlgMLDSA87,
		KEMAlg:        KEMAlgMLKEM1024,
		SpendPKHash:   id.SpendPKHash,
		EncapKeyBytes: cp,
	}
}

// PublicAddress contains everything a sender needs to create unlinkable PQ stealth notes.
type PublicAddress struct {
	Version       uint8          `json:"version"`
	SigAlg        SigAlgorithmID `json:"sig_alg"`
	KEMAlg        KEMAlgorithmID `json:"kem_alg"`
	SpendPKHash   Hash           `json:"spend_pk_hash"`
	EncapKeyBytes []byte         `json:"encap_key"`
}

// Encode serializes the address with a 4-byte SHA3-256 checksum under the "qtp1" prefix.
func (a *PublicAddress) Encode() string {
	var buf bytes.Buffer
	buf.WriteByte(a.Version)
	buf.WriteByte(byte(a.SigAlg))
	buf.WriteByte(byte(a.KEMAlg))
	buf.Write(a.SpendPKHash[:])
	buf.Write(a.EncapKeyBytes)
	checksum := HashDomain("pqpay.addr.chk.v1", buf.Bytes())
	buf.Write(checksum[:4])
	return AddressPrefix + hex.EncodeToString(buf.Bytes())
}

// ParsePublicAddress decodes and checksum-validates a "qtp1..." address string.
func ParsePublicAddress(encoded string) (*PublicAddress, error) {
	if !strings.HasPrefix(encoded, AddressPrefix) {
		return nil, errors.New("address missing qtp1 prefix")
	}
	raw, err := hex.DecodeString(strings.TrimPrefix(encoded, AddressPrefix))
	if err != nil {
		return nil, fmt.Errorf("invalid address hex: %w", err)
	}
	const headerLen = 3 + 32
	if len(raw) < headerLen+mlkem.EncapsulationKeySize1024+4 {
		return nil, fmt.Errorf("address too short: %d bytes", len(raw))
	}
	body := raw[:len(raw)-4]
	gotChk := raw[len(raw)-4:]
	wantChk := HashDomain("pqpay.addr.chk.v1", body)
	if subtle.ConstantTimeCompare(gotChk, wantChk[:4]) != 1 {
		return nil, errors.New("address checksum mismatch")
	}

	version := body[0]
	if version != 1 {
		return nil, fmt.Errorf("unsupported address version: %d", version)
	}
	sigAlg := SigAlgorithmID(body[1])
	kemAlg := KEMAlgorithmID(body[2])
	if kemAlg != KEMAlgMLKEM1024 {
		return nil, fmt.Errorf("unsupported KEM algorithm: %d", kemAlg)
	}
	var pkHash Hash
	copy(pkHash[:], body[3:35])
	ekBytes := make([]byte, len(body[35:]))
	copy(ekBytes, body[35:])
	if _, err := mlkem.NewEncapsulationKey1024(ekBytes); err != nil {
		return nil, fmt.Errorf("invalid ML-KEM-1024 encapsulation key: %w", err)
	}
	return &PublicAddress{
		Version:       version,
		SigAlg:        sigAlg,
		KEMAlg:        kemAlg,
		SpendPKHash:   pkHash,
		EncapKeyBytes: ekBytes,
	}, nil
}

// SignatureEnvelope wraps a versioned post-quantum public key and signature.
type SignatureEnvelope struct {
	Alg    SigAlgorithmID `json:"alg"`
	PubKey []byte         `json:"pub_key"`
	Sig    []byte         `json:"sig"`
}

// SignMessage signs message with domain separation context using ML-DSA.
func SignMessage(sk *mldsa.PrivateKey, context string, message []byte) (*SignatureEnvelope, error) {
	if sk == nil {
		return nil, errors.New("nil signing key")
	}
	pk := sk.PublicKey()
	var alg SigAlgorithmID
	switch pk.Parameters() {
	case mldsa.MLDSA87():
		alg = SigAlgMLDSA87
	case mldsa.MLDSA65():
		alg = SigAlgMLDSA65
	default:
		return nil, fmt.Errorf("unsupported ML-DSA parameter set: %v", pk.Parameters())
	}
	sig, err := sk.SignDeterministic(message, &mldsa.Options{Context: context})
	if err != nil {
		return nil, fmt.Errorf("ML-DSA sign: %w", err)
	}
	pkBytes := pk.Bytes()
	pkCopy := make([]byte, len(pkBytes))
	copy(pkCopy, pkBytes)
	return &SignatureEnvelope{
		Alg:    alg,
		PubKey: pkCopy,
		Sig:    sig,
	}, nil
}

// VerifyMessage verifies a SignatureEnvelope under the required FIPS 204 context.
func VerifyMessage(env *SignatureEnvelope, context string, message []byte) error {
	if env == nil {
		return errors.New("nil signature envelope")
	}
	var params mldsa.Parameters
	switch env.Alg {
	case SigAlgMLDSA87:
		params = mldsa.MLDSA87()
	case SigAlgMLDSA65:
		params = mldsa.MLDSA65()
	default:
		return fmt.Errorf("unsupported signature algorithm ID: %d", env.Alg)
	}
	pk, err := mldsa.NewPublicKey(params, env.PubKey)
	if err != nil {
		return fmt.Errorf("invalid ML-DSA public key: %w", err)
	}
	if err := mldsa.Verify(pk, message, env.Sig, &mldsa.Options{Context: context}); err != nil {
		return fmt.Errorf("ML-DSA signature verification failed: %w", err)
	}
	return nil
}

// PubKeyHash returns the canonical SpendPKHash for a SignatureEnvelope's public key.
func PubKeyHash(env *SignatureEnvelope) Hash {
	return HashDomain("pqpay.pkhash.v1", []byte{byte(env.Alg)}, env.PubKey)
}

// EncryptedNote is the post-quantum stealth payload stored on-chain alongside a commitment.
type EncryptedNote struct {
	KEMAlg        KEMAlgorithmID `json:"kem_alg"`
	ViewTag       byte           `json:"view_tag"`
	KEMCiphertext []byte         `json:"kem_ct"`
	Nonce         [12]byte       `json:"nonce"`
	Ciphertext    []byte         `json:"ct"`
}

// NoteOptions attaches optional confidential asset ID and smart-contract predicate metadata.
type NoteOptions struct {
	AssetID       Hash
	PredicateHash Hash
	AppDataHash   Hash
}

// SealedNote holds both the public on-chain output data and secret opening returned to the sender.
type SealedNote struct {
	Commitment    Hash
	AssetID       Hash
	StealthOwner  Hash
	PredicateHash Hash
	AppDataHash   Hash
	Blinding      [32]byte
	SharedSecret  [32]byte
	Encrypted     *EncryptedNote
}

// OpenedNote is the decrypted note recovered by the recipient wallet.
type OpenedNote struct {
	Value         uint64
	AssetID       Hash
	PredicateHash Hash
	AppDataHash   Hash
	Blinding      [32]byte
	StealthOwner  Hash
	SharedSecret  [32]byte
	Memo          []byte
}

// SealNote encrypts a standard native PQP note to recipient using ML-KEM-1024 + AES-256-GCM.
func SealNote(recipient *PublicAddress, value uint64, memo []byte) (*SealedNote, error) {
	return SealNoteWithOptions(recipient, value, memo, NoteOptions{})
}

// SealNoteWithOptions encrypts a native, multi-asset, or smart-contract note to recipient
// using ML-KEM-1024 + AES-256-GCM and binds the ciphertext to the commitment via AEAD AAD.
func SealNoteWithOptions(recipient *PublicAddress, value uint64, memo []byte, opts NoteOptions) (*SealedNote, error) {
	if recipient == nil {
		return nil, errors.New("nil recipient address")
	}
	if len(memo) > MaxMemoSize {
		return nil, fmt.Errorf("memo exceeds %d bytes", MaxMemoSize)
	}
	ek, err := mlkem.NewEncapsulationKey1024(recipient.EncapKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("parse recipient ML-KEM key: %w", err)
	}

	sharedSecret, kemCT := ek.Encapsulate()
	viewTag := ComputeViewTag(sharedSecret)
	stealthOwner := ComputeStealthOwner(recipient.SpendPKHash, sharedSecret)

	var blinding [32]byte
	if _, err := rand.Read(blinding[:]); err != nil {
		return nil, fmt.Errorf("generate blinding: %w", err)
	}
	commitment := ComputeContractNoteCommitment(value, opts.AssetID, stealthOwner, opts.PredicateHash, opts.AppDataHash, blinding)

	aeadKey, err := hkdf.Key(sha3.New256, sharedSecret, kemCT, "pqpay.note.aead.v1", 32)
	if err != nil {
		return nil, fmt.Errorf("derive AEAD key: %w", err)
	}
	block, err := aes.NewCipher(aeadKey)
	if err != nil {
		return nil, fmt.Errorf("init AES-256: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init GCM: %w", err)
	}

	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, fmt.Errorf("generate nonce: %w", err)
	}

	// Plaintext layout (138 + memoLen):
	// value(8) || assetID(32) || predicateHash(32) || appDataHash(32) || blinding(32) || memoLen(2) || memo
	const fixedLen = 8 + 32 + 32 + 32 + 32 + 2
	plain := make([]byte, fixedLen+len(memo))
	binary.LittleEndian.PutUint64(plain[0:8], value)
	copy(plain[8:40], opts.AssetID[:])
	copy(plain[40:72], opts.PredicateHash[:])
	copy(plain[72:104], opts.AppDataHash[:])
	copy(plain[104:136], blinding[:])
	binary.LittleEndian.PutUint16(plain[136:138], uint16(len(memo)))
	copy(plain[138:], memo)

	aad := noteAAD(commitment, kemCT)
	ct := gcm.Seal(nil, nonce[:], plain, aad)

	var ss [32]byte
	copy(ss[:], sharedSecret)

	return &SealedNote{
		Commitment:    commitment,
		AssetID:       opts.AssetID,
		StealthOwner:  stealthOwner,
		PredicateHash: opts.PredicateHash,
		AppDataHash:   opts.AppDataHash,
		Blinding:      blinding,
		SharedSecret:  ss,
		Encrypted: &EncryptedNote{
			KEMAlg:        KEMAlgMLKEM1024,
			ViewTag:       viewTag,
			KEMCiphertext: kemCT,
			Nonce:         nonce,
			Ciphertext:    ct,
		},
	}, nil
}

// OpenNote attempts to decrypt an on-chain EncryptedNote using id.ViewKey.
// Returns (note, true, nil) if the note belongs to id and matches commitment;
// returns (nil, false, nil) if the note does not belong to id.
func OpenNote(id *Identity, commitment Hash, enc *EncryptedNote) (*OpenedNote, bool, error) {
	if id == nil || enc == nil {
		return nil, false, errors.New("nil identity or encrypted note")
	}
	if enc.KEMAlg != KEMAlgMLKEM1024 || len(enc.KEMCiphertext) != mlkem.CiphertextSize1024 {
		return nil, false, nil
	}

	sharedSecret, err := id.ViewKey.Decapsulate(enc.KEMCiphertext)
	if err != nil {
		return nil, false, nil
	}

	// Fast-reject 255/256 non-matching outputs before running HKDF + AES-GCM.
	if ComputeViewTag(sharedSecret) != enc.ViewTag {
		return nil, false, nil
	}

	aeadKey, err := hkdf.Key(sha3.New256, sharedSecret, enc.KEMCiphertext, "pqpay.note.aead.v1", 32)
	if err != nil {
		return nil, false, fmt.Errorf("derive AEAD key: %w", err)
	}
	block, err := aes.NewCipher(aeadKey)
	if err != nil {
		return nil, false, fmt.Errorf("init AES-256: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, false, fmt.Errorf("init GCM: %w", err)
	}

	plain, err := gcm.Open(nil, enc.Nonce[:], enc.Ciphertext, noteAAD(commitment, enc.KEMCiphertext))
	if err != nil {
		// Tag matched by 1/256 chance for another user's note, or corrupted ciphertext.
		return nil, false, nil
	}
	const fixedLen = 138
	if len(plain) < fixedLen {
		return nil, false, nil
	}

	value := binary.LittleEndian.Uint64(plain[0:8])
	var assetID, predHash, appHash Hash
	var blinding [32]byte
	copy(assetID[:], plain[8:40])
	copy(predHash[:], plain[40:72])
	copy(appHash[:], plain[72:104])
	copy(blinding[:], plain[104:136])
	memoLen := int(binary.LittleEndian.Uint16(plain[136:138]))
	if len(plain) != fixedLen+memoLen || memoLen > MaxMemoSize {
		return nil, false, nil
	}
	memo := make([]byte, memoLen)
	copy(memo, plain[fixedLen:])

	// Verify decrypted opening exactly matches the public on-chain commitment.
	stealthOwner := ComputeStealthOwner(id.SpendPKHash, sharedSecret)
	recomputed := ComputeContractNoteCommitment(value, assetID, stealthOwner, predHash, appHash, blinding)
	if subtle.ConstantTimeCompare(recomputed[:], commitment[:]) != 1 {
		return nil, false, nil
	}

	var ss [32]byte
	copy(ss[:], sharedSecret)
	return &OpenedNote{
		Value:         value,
		AssetID:       assetID,
		PredicateHash: predHash,
		AppDataHash:   appHash,
		Blinding:      blinding,
		StealthOwner:  stealthOwner,
		SharedSecret:  ss,
		Memo:          memo,
	}, true, nil
}

func noteAAD(commitment Hash, kemCT []byte) []byte {
	aad := make([]byte, len(commitment)+len(kemCT))
	copy(aad[:32], commitment[:])
	copy(aad[32:], kemCT)
	return aad
}

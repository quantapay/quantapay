package zkpool

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
)

const (
	// ViewingKeyPrefix identifies QuantaPay read-only audit/watch-only viewing keys (ZERO spend authority).
	ViewingKeyPrefix = "qtpvk1"

	// PaymentProofPrefix identifies a selective zero-leak payment receipt proof.
	PaymentProofPrefix = "qtppayproof1"

	// PaymentURIScheme is the standard QR / wallet payment link URI scheme ("quantapay:<addr>?amount=...&memo=...").
	PaymentURIScheme = "quantapay"
)

// ViewingKey grants read-only incoming audit visibility (ML-KEM-1024 decapsulation seed + OwnerPK)
// without containing ANY SpendKey material. Holders can decrypt incoming payments and verify
// Poseidon note commitments, but can NEVER compute nullifiers or spend a single atomic unit.
type ViewingKey struct {
	OwnerPK      stark.Digest
	DecapKeySeed [mlkem.SeedSize]byte
}

// ExportViewingKey extracts a watch-only / auditor ViewingKey from w without exposing w.spendKey.
func (w *ZKWallet) ExportViewingKey() *ViewingKey {
	var seed [mlkem.SeedSize]byte
	copy(seed[:], w.identity.ViewKey.Bytes())
	return &ViewingKey{
		OwnerPK:      w.ownerPK,
		DecapKeySeed: seed,
	}
}

// Encode serializes ViewingKey as "qtpvk1" + hex(OwnerPK(32) || DecapKeySeed(64) || SHA3_chk(4)).
func (vk *ViewingKey) Encode() string {
	pkb := vk.OwnerPK.Bytes()
	raw := make([]byte, 0, 32+mlkem.SeedSize+4)
	raw = append(raw, pkb[:]...)
	raw = append(raw, vk.DecapKeySeed[:]...)
	chk := pqcrypto.HashDomain("pqpay.viewingkey.chk.v1", raw)
	raw = append(raw, chk[:4]...)
	return ViewingKeyPrefix + hex.EncodeToString(raw)
}

// ParseViewingKey validates and decodes a "qtpvk1..." read-only viewing key.
func ParseViewingKey(encoded string) (*ViewingKey, error) {
	encoded = strings.TrimSpace(encoded)
	if !strings.HasPrefix(encoded, ViewingKeyPrefix) {
		return nil, errors.New("viewing key missing qtpvk1 prefix")
	}
	raw, err := hex.DecodeString(strings.TrimPrefix(encoded, ViewingKeyPrefix))
	if err != nil {
		return nil, fmt.Errorf("invalid viewing key hex: %w", err)
	}
	if len(raw) != 32+mlkem.SeedSize+4 {
		return nil, fmt.Errorf("unexpected viewing key length: %d", len(raw))
	}
	body := raw[:len(raw)-4]
	gotChk := raw[len(raw)-4:]
	wantChk := pqcrypto.HashDomain("pqpay.viewingkey.chk.v1", body)
	if subtle.ConstantTimeCompare(gotChk, wantChk[:4]) != 1 {
		return nil, errors.New("viewing key checksum mismatch")
	}
	var ownerPK stark.Digest
	for i := 0; i < 4; i++ {
		v := binary.LittleEndian.Uint64(body[i*8 : (i+1)*8])
		if v >= stark.ModP {
			return nil, errors.New("non-canonical Goldilocks element in viewing key")
		}
		ownerPK[i] = stark.Elem(v)
	}
	var seed [mlkem.SeedSize]byte
	copy(seed[:], body[32:32+mlkem.SeedSize])
	if _, err := mlkem.NewDecapsulationKey1024(seed[:]); err != nil {
		return nil, fmt.Errorf("invalid ML-KEM-1024 viewing seed: %w", err)
	}
	return &ViewingKey{OwnerPK: ownerPK, DecapKeySeed: seed}, nil
}

// AuditedNote is an incoming shielded payment decrypted using a read-only ViewingKey.
type AuditedNote struct {
	BlockHeight uint64        `json:"block_height"`
	LeafIndex   uint64        `json:"leaf_index"`
	Commitment  stark.Digest  `json:"commitment"`
	Value       uint64        `json:"value"`
	ValueQTP    string        `json:"value_qtp"`
	Blinding    [2]stark.Elem `json:"blinding"`
	Memo        string        `json:"memo,omitempty"`
}

// DecryptOutput tries to open a single on-chain ZKOutputRecord with this read-only ViewingKey
// (using 1-byte ViewTag fast-rejection and Poseidon commitment verification).
func (vk *ViewingKey) DecryptOutput(rec ZKOutputRecord) (*AuditedNote, bool, error) {
	if vk == nil || rec.Encrypted == nil {
		return nil, false, nil
	}
	enc := rec.Encrypted
	if enc.KEMAlg != pqcrypto.KEMAlgMLKEM1024 || len(enc.KEMCiphertext) != mlkem.CiphertextSize1024 {
		return nil, false, nil
	}
	dk, err := mlkem.NewDecapsulationKey1024(vk.DecapKeySeed[:])
	if err != nil {
		return nil, false, err
	}
	return vk.decryptWithKey(dk, rec)
}

func (vk *ViewingKey) decryptWithKey(dk *mlkem.DecapsulationKey1024, rec ZKOutputRecord) (*AuditedNote, bool, error) {
	enc := rec.Encrypted
	if enc == nil || enc.KEMAlg != pqcrypto.KEMAlgMLKEM1024 || len(enc.KEMCiphertext) != mlkem.CiphertextSize1024 {
		return nil, false, nil
	}
	sharedSecret, err := dk.Decapsulate(enc.KEMCiphertext)
	if err != nil {
		return nil, false, nil
	}
	if pqcrypto.ComputeViewTag(sharedSecret) != enc.ViewTag {
		return nil, false, nil
	}
	aeadKey, err := hkdf.Key(sha3.New256, sharedSecret, enc.KEMCiphertext, "pqpay.zknote.aead.v2", 32)
	if err != nil {
		return nil, false, err
	}
	blk, err := aes.NewCipher(aeadKey)
	if err != nil {
		return nil, false, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, false, err
	}
	cmBytes := rec.Commitment.Bytes()
	aad := append(cmBytes[:], enc.KEMCiphertext...)
	plain, err := gcm.Open(nil, enc.Nonce[:], enc.Ciphertext, aad)
	if err != nil || len(plain) < 26 {
		return nil, false, nil
	}

	val := binary.LittleEndian.Uint64(plain[0:8])
	b0 := binary.LittleEndian.Uint64(plain[8:16])
	b1 := binary.LittleEndian.Uint64(plain[16:24])
	if b0 >= stark.ModP || b1 >= stark.ModP {
		return nil, false, nil
	}
	memoLen := int(binary.LittleEndian.Uint16(plain[24:26]))
	if len(plain) != 26+memoLen || memoLen > pqcrypto.MaxMemoSize {
		return nil, false, nil
	}
	memo := string(plain[26:])

	blinding := [2]stark.Elem{stark.Elem(b0), stark.Elem(b1)}
	recomputed := stark.PoseidonNoteCommitment(stark.NewElem(val), stark.Zero, blinding, vk.OwnerPK)
	recB := recomputed.Bytes()
	if subtle.ConstantTimeCompare(recB[:], cmBytes[:]) != 1 {
		return nil, false, nil
	}

	return &AuditedNote{
		BlockHeight: rec.BlockHeight,
		LeafIndex:   rec.LeafIndex,
		Commitment:  rec.Commitment,
		Value:       val,
		ValueQTP:    monetary.FormatQTP(val),
		Blinding:    blinding,
		Memo:        memo,
	}, true, nil
}

// AuditOutputs scans a slice of on-chain outputs using this read-only ViewingKey (in parallel
// across CPU cores for large output sets) and returns every cryptographically verified incoming
// note in leaf order plus total received atomic value.
func (vk *ViewingKey) AuditOutputs(outputs []ZKOutputRecord) ([]*AuditedNote, uint64, error) {
	if vk == nil {
		return nil, 0, errors.New("nil ViewingKey")
	}
	dk, err := mlkem.NewDecapsulationKey1024(vk.DecapKeySeed[:])
	if err != nil {
		return nil, 0, err
	}
	workers := runtime.NumCPU()
	if workers < 1 {
		workers = 1
	}
	if workers == 1 || len(outputs) < 256 {
		var notes []*AuditedNote
		var total uint64
		for _, rec := range outputs {
			an, ok, err := vk.decryptWithKey(dk, rec)
			if err != nil {
				return nil, 0, err
			}
			if ok {
				notes = append(notes, an)
				total += an.Value
			}
		}
		return notes, total, nil
	}

	if workers > len(outputs)/64 {
		workers = len(outputs) / 64
	}
	if workers < 2 {
		workers = 2
	}
	perWorker := make([][]*AuditedNote, workers)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	chunk := (len(outputs) + workers - 1) / workers
	for wi := 0; wi < workers; wi++ {
		lo := wi * chunk
		if lo >= len(outputs) {
			break
		}
		hi := lo + chunk
		if hi > len(outputs) {
			hi = len(outputs)
		}
		wg.Add(1)
		go func(idx, from, to int) {
			defer wg.Done()
			local := make([]*AuditedNote, 0)
			for i := from; i < to; i++ {
				an, ok, err := vk.decryptWithKey(dk, outputs[i])
				if err != nil {
					errs[idx] = err
					return
				}
				if ok {
					local = append(local, an)
				}
			}
			perWorker[idx] = local
		}(wi, lo, hi)
	}
	wg.Wait()
	for _, e := range errs {
		if e != nil {
			return nil, 0, e
		}
	}
	var notes []*AuditedNote
	var total uint64
	for _, part := range perWorker {
		for _, an := range part {
			notes = append(notes, an)
			total += an.Value
		}
	}
	return notes, total, nil
}

// PaymentProof is a selective-disclosure receipt proving that a specific shielded commitment
// paid exact amount Value to RecipientOwnerPK without revealing any SpendKey, sender balance,
// or other transactions.
type PaymentProof struct {
	Version          uint8         `json:"version"`
	BlockHeight      uint64        `json:"block_height,omitempty"`
	LeafIndex        uint64        `json:"leaf_index,omitempty"`
	Commitment       stark.Digest  `json:"commitment"`
	RecipientOwnerPK stark.Digest  `json:"recipient_owner_pk"`
	Value            uint64        `json:"value"`
	Blinding         [2]stark.Elem `json:"blinding"`
	Memo             string        `json:"memo,omitempty"`
	NoteDigest       pqcrypto.Hash `json:"note_digest,omitempty"`
}

// EncryptedNoteDigest computes a canonical SHA3-256 fingerprint of an on-chain EncryptedNote.
func EncryptedNoteDigest(enc *pqcrypto.EncryptedNote) pqcrypto.Hash {
	if enc == nil {
		return pqcrypto.Hash{}
	}
	return pqcrypto.HashDomain("pqpay.encnote.digest.v1",
		[]byte{byte(enc.KEMAlg), enc.ViewTag},
		enc.KEMCiphertext,
		enc.Nonce[:],
		enc.Ciphertext,
	)
}

// BuildPaymentProof constructs a verifiable selective-disclosure receipt from a newly created
// or decrypted output note.
func BuildPaymentProof(
	commitment stark.Digest,
	recipientOwnerPK stark.Digest,
	value uint64,
	blinding [2]stark.Elem,
	memo string,
	enc *pqcrypto.EncryptedNote,
) (*PaymentProof, error) {
	if value > stark.MaxShieldedValue {
		return nil, errors.New("value exceeds shielded range bound")
	}
	wantCm := stark.PoseidonNoteCommitment(stark.NewElem(value), stark.Zero, blinding, recipientOwnerPK)
	if wantCm != commitment {
		return nil, errors.New("commitment does not match (value, blinding, recipient_owner_pk)")
	}
	return &PaymentProof{
		Version:          1,
		Commitment:       commitment,
		RecipientOwnerPK: recipientOwnerPK,
		Value:            value,
		Blinding:         blinding,
		Memo:             memo,
		NoteDigest:       EncryptedNoteDigest(enc),
	}, nil
}

// Encode serializes PaymentProof into a self-verifying "qtppayproof1<base64url>.<8-hex-chk>" string.
func (pp *PaymentProof) Encode() (string, error) {
	if pp == nil {
		return "", errors.New("nil PaymentProof")
	}
	raw, err := json.Marshal(pp)
	if err != nil {
		return "", err
	}
	chk := pqcrypto.HashDomain("pqpay.payproof.chk.v1", raw)
	return PaymentProofPrefix + base64.RawURLEncoding.EncodeToString(raw) + "." + hex.EncodeToString(chk[:4]), nil
}

// ParsePaymentProof decodes and checksum-verifies a "qtppayproof1..." receipt string.
func ParsePaymentProof(encoded string) (*PaymentProof, error) {
	encoded = strings.TrimSpace(encoded)
	if !strings.HasPrefix(encoded, PaymentProofPrefix) {
		return nil, errors.New("payment proof missing qtppayproof1 prefix")
	}
	rest := strings.TrimPrefix(encoded, PaymentProofPrefix)
	dot := strings.LastIndexByte(rest, '.')
	if dot <= 0 || dot == len(rest)-1 {
		return nil, errors.New("malformed payment proof checksum separator")
	}
	raw, err := base64.RawURLEncoding.DecodeString(rest[:dot])
	if err != nil {
		return nil, fmt.Errorf("decode payment proof payload: %w", err)
	}
	gotChk, err := hex.DecodeString(rest[dot+1:])
	if err != nil || len(gotChk) != 4 {
		return nil, errors.New("invalid payment proof checksum format")
	}
	wantChk := pqcrypto.HashDomain("pqpay.payproof.chk.v1", raw)
	if subtle.ConstantTimeCompare(gotChk, wantChk[:4]) != 1 {
		return nil, errors.New("payment proof checksum mismatch")
	}
	var pp PaymentProof
	if err := json.Unmarshal(raw, &pp); err != nil {
		return nil, fmt.Errorf("unmarshal payment proof: %w", err)
	}
	if pp.Version != 1 {
		return nil, fmt.Errorf("unsupported payment proof version: %d", pp.Version)
	}
	return &pp, nil
}

// VerifyPaymentProofStrict enforces both a mandatory expectedRecipient AND confirmed
// on-chain output matching, preventing recipient-substitution presentation attacks.
func VerifyPaymentProofStrict(proof *PaymentProof, onChainRec *ZKOutputRecord, expectedRecipient *ZKAddress) error {
	if expectedRecipient == nil {
		return errors.New("expected recipient address is required for strict payment proof verification")
	}
	if onChainRec == nil {
		return errors.New("confirmed on-chain output is required for strict payment proof verification")
	}
	return VerifyPaymentProof(proof, onChainRec, expectedRecipient)
}

// VerifyPaymentProof cryptographically verifies that proof opens Commitment to exact (Value, Recipient).
// When onChainRec is non-nil, it also proves the note is confirmed on-chain at that exact commitment.
func VerifyPaymentProof(proof *PaymentProof, onChainRec *ZKOutputRecord, expectedRecipient *ZKAddress) error {
	if proof == nil {
		return errors.New("nil payment proof")
	}
	if proof.Version != 1 {
		return fmt.Errorf("unsupported payment proof version: %d", proof.Version)
	}
	if proof.Value == 0 || proof.Value > stark.MaxShieldedValue {
		return errors.New("payment proof value out of range")
	}
	if uint64(proof.Blinding[0]) >= stark.ModP || uint64(proof.Blinding[1]) >= stark.ModP {
		return errors.New("non-canonical Goldilocks blinding in payment proof")
	}
	if expectedRecipient != nil && proof.RecipientOwnerPK != expectedRecipient.OwnerPK {
		return errors.New("payment proof recipient does not match expected address")
	}

	recomputed := stark.PoseidonNoteCommitment(stark.NewElem(proof.Value), stark.Zero, proof.Blinding, proof.RecipientOwnerPK)
	if recomputed != proof.Commitment {
		return errors.New("Poseidon commitment opening failed: proof does not match amount or recipient")
	}

	if onChainRec != nil {
		if onChainRec.Commitment != proof.Commitment {
			return errors.New("on-chain commitment mismatch")
		}
		if !proof.NoteDigest.IsZero() && onChainRec.Encrypted != nil {
			if EncryptedNoteDigest(onChainRec.Encrypted) != proof.NoteDigest {
				return errors.New("on-chain encrypted note digest mismatch")
			}
		}
	}
	return nil
}

// PaymentURI holds parsed fields from a standardized "quantapay:<qtpzk1...>?amount=...&memo=..." QR link.
type PaymentURI struct {
	Address     string `json:"address"`
	AmountQTP   string `json:"amount_qtp,omitempty"`
	AmountAtoms uint64 `json:"amount_atoms,omitempty"`
	Memo        string `json:"memo,omitempty"`
}

func validatePaymentURITarget(raw string) (string, error) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return "", errors.New("empty payment URI target")
	}
	lower := strings.ToLower(t)
	if strings.HasPrefix(lower, "qtp1s") && len(lower) == 69 {
		if _, err := hex.DecodeString(lower[5:]); err == nil {
			return lower, nil
		}
		return "", errors.New("invalid qtp1s short pointer hex")
	}
	if strings.HasPrefix(lower, "@") {
		h := lower[1:]
		if len(h) < 3 || len(h) > 32 {
			return "", errors.New("invalid @handle length (must be 3..32 chars)")
		}
		for i := 0; i < len(h); i++ {
			c := h[i]
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
			sep := c == '-' || c == '_' || c == '.'
			if i == 0 || i == len(h)-1 {
				if !ok {
					return "", errors.New("@handle must start and end with letter or digit")
				}
			} else if !ok && !sep {
				return "", errors.New("invalid character in @handle")
			}
		}
		return "@" + h, nil
	}
	if _, err := ParseZKAddress(t); err != nil {
		return "", err
	}
	return t, nil
}

// FormatPaymentURI builds a canonical QR-friendly "quantapay:<addr|qtp1s...|@handle>?amount=...&memo=..." URI.
func FormatPaymentURI(address string, amountAtomic uint64, memo string) (string, error) {
	normAddr, err := validatePaymentURITarget(address)
	if err != nil {
		return "", fmt.Errorf("invalid address for payment URI: %w", err)
	}
	address = normAddr
	if len(memo) > pqcrypto.MaxMemoSize {
		return "", fmt.Errorf("memo exceeds %d bytes", pqcrypto.MaxMemoSize)
	}
	q := url.Values{}
	if amountAtomic > 0 {
		if amountAtomic > monetary.DefaultMaxSupply {
			return "", errors.New("amount exceeds 21M QTP hard cap")
		}
		whole := amountAtomic / monetary.AtomicUnitsPerCoin
		frac := amountAtomic % monetary.AtomicUnitsPerCoin
		if frac == 0 {
			q.Set("amount", strconv.FormatUint(whole, 10))
		} else {
			fracStr := strings.TrimRight(fmt.Sprintf("%08d", frac), "0")
			q.Set("amount", fmt.Sprintf("%d.%s", whole, fracStr))
		}
	}
	if memo != "" {
		q.Set("memo", memo)
	}
	if encodedQ := q.Encode(); encodedQ != "" {
		return PaymentURIScheme + ":" + address + "?" + encodedQ, nil
	}
	return PaymentURIScheme + ":" + address, nil
}

// ParsePaymentURI decodes and strictly validates a "quantapay:<qtpzk1...|qtp1s...|@handle>?amount=...&memo=..." URI.
func ParsePaymentURI(raw string) (*PaymentURI, error) {
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(strings.ToLower(raw), PaymentURIScheme+":") {
		return nil, errors.New("URI must begin with quantapay:")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("parse payment URI: %w", err)
	}
	addr := strings.TrimSpace(u.Opaque)
	if addr == "" {
		addr = strings.TrimPrefix(u.Path, "/")
	}
	normAddr, err := validatePaymentURITarget(addr)
	if err != nil {
		return nil, fmt.Errorf("invalid address in payment URI: %w", err)
	}
	out := &PaymentURI{Address: normAddr}
	q := u.Query()
	if amtStr := strings.TrimSpace(q.Get("amount")); amtStr != "" {
		atoms, err := parseQTPDecimal(amtStr)
		if err != nil {
			return nil, fmt.Errorf("invalid amount in payment URI: %w", err)
		}
		if atoms == 0 || atoms > monetary.DefaultMaxSupply {
			return nil, errors.New("payment URI amount out of (0, 21M QTP] range")
		}
		out.AmountAtoms = atoms
		out.AmountQTP = amtStr
	}
	if memo := q.Get("memo"); memo != "" {
		if len(memo) > pqcrypto.MaxMemoSize {
			return nil, fmt.Errorf("payment URI memo exceeds %d bytes", pqcrypto.MaxMemoSize)
		}
		out.Memo = memo
	}
	return out, nil
}

func parseQTPDecimal(s string) (uint64, error) {
	if s == "" || strings.HasPrefix(s, "-") || strings.HasPrefix(s, "+") {
		return 0, errors.New("amount must be an unsigned decimal")
	}
	parts := strings.Split(s, ".")
	if len(parts) > 2 {
		return 0, errors.New("multiple decimal points")
	}
	whole, err := strconv.ParseUint(parts[0], 10, 64)
	if err != nil {
		return 0, err
	}
	var frac uint64
	if len(parts) == 2 {
		if len(parts[1]) > 8 {
			return 0, errors.New("too many decimal places (max 8)")
		}
		padded := parts[1] + strings.Repeat("0", 8-len(parts[1]))
		frac, err = strconv.ParseUint(padded, 10, 64)
		if err != nil {
			return 0, err
		}
	}
	if whole > monetary.DefaultMaxSupply/monetary.AtomicUnitsPerCoin {
		return 0, errors.New("amount overflows 21M cap")
	}
	return whole*monetary.AtomicUnitsPerCoin + frac, nil
}

// FindOutputByCommitment looks up a confirmed on-chain ZKOutputRecord by its Poseidon commitment.
// Uses O(1) disk LSM + Bloom filter when DiskPoolStore is attached.
func (p *ZKPool) FindOutputByCommitment(cm stark.Digest) (*ZKOutputRecord, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.findOutputByCommitmentLocked(cm)
}

func (p *ZKPool) findOutputByCommitmentLocked(cm stark.Digest) (*ZKOutputRecord, bool) {
	if p.disk != nil {
		return p.disk.FindOutputByCommitment(cm)
	}
	for i := range p.outputs {
		if p.outputs[i].Commitment == cm {
			cp := p.outputs[i]
			return &cp, true
		}
	}
	return nil, false
}

// LightSpendInput pairs one unspent owned note with its externally fetched Depth-32 Merkle path.
type LightSpendInput struct {
	Note *ZKNote
	Path *stark.PoseidonMerklePath
}

// CreateLightZKPayment generates a full 128-bit Goldilocks zk-STARK shielded payment and
// selective PaymentProof receipt using ONLY trustlessly verified 32-level Merkle paths —
// eliminating full-tree downloads/rebuilds in browser WASM and mobile light wallets!
func (w *ZKWallet) CreateLightZKPayment(
	inputs []LightSpendInput,
	expectedRoot stark.Digest,
	recipient *ZKAddress,
	amount, fee uint64,
	memo []byte,
) (*ZKTransaction, *PaymentProof, error) {
	return w.CreateLightZKPaymentForChain("", inputs, expectedRoot, recipient, amount, fee, memo)
}

// CreateLightZKPaymentForChain builds a light-proved 128-bit zk-STARK transaction bound to an
// explicit ChainID (e.g. MainnetChainID) for cross-network replay protection.
func (w *ZKWallet) CreateLightZKPaymentForChain(
	chainID string,
	inputs []LightSpendInput,
	expectedRoot stark.Digest,
	recipient *ZKAddress,
	amount, fee uint64,
	memo []byte,
) (*ZKTransaction, *PaymentProof, error) {
	if recipient == nil || amount == 0 {
		return nil, nil, errors.New("recipient and positive amount required")
	}
	if len(inputs) == 0 {
		return nil, nil, errors.New("at least one spend input required")
	}
	needed := amount + fee
	if needed < amount || needed > stark.MaxShieldedValue {
		return nil, nil, errors.New("amount + fee exceeds 56-bit range bound")
	}

	spendsW := make([]stark.ShieldedSpendWitness, len(inputs))
	anchors := make([]stark.Digest, len(inputs))
	nullifiers := make([]stark.Digest, len(inputs))
	var sumIn uint64
	for i, in := range inputs {
		if in.Note == nil || in.Path == nil {
			return nil, nil, fmt.Errorf("nil note or merkle path at input %d", i)
		}
		if in.Path.Leaf != in.Note.Commitment || !in.Path.Verify() {
			return nil, nil, fmt.Errorf("merkle path cryptographic verification failed for leaf %d", in.Note.LeafIndex)
		}
		if expectedRoot != (stark.Digest{}) && in.Path.Root != expectedRoot {
			return nil, nil, fmt.Errorf("merkle path root mismatch for leaf %d", in.Note.LeafIndex)
		}
		nf := stark.PoseidonNullifier(w.spendKey, in.Note.Commitment, in.Note.LeafIndex)
		sumIn += in.Note.Value
		anchors[i] = in.Path.Root
		nullifiers[i] = nf
		spendsW[i] = stark.ShieldedSpendWitness{
			SpendKey:     w.spendKey,
			SharedSecret: stark.DomainPKDigest,
			Value:        in.Note.Value,
			Blinding:     in.Note.Blinding,
			MerklePath:   in.Path,
		}
	}
	if sumIn < needed {
		return nil, nil, fmt.Errorf("insufficient input value: have %d, need %d", sumIn, needed)
	}

	cmPay, blPay, encPay, err := SealZKNote(recipient, amount, memo)
	if err != nil {
		return nil, nil, err
	}
	outW := []stark.ShieldedOutputWitness{
		{Value: amount, Blinding: blPay, StealthOwner: recipient.OwnerPK},
	}
	outCms := []stark.Digest{cmPay}
	outEncs := []*pqcrypto.EncryptedNote{encPay}

	if change := sumIn - needed; change > 0 {
		cmCh, blCh, encCh, err := SealZKNote(w.Address(), change, []byte("zk-change"))
		if err != nil {
			return nil, nil, err
		}
		outW = append(outW, stark.ShieldedOutputWitness{Value: change, Blinding: blCh, StealthOwner: w.ownerPK})
		outCms = append(outCms, cmCh)
		outEncs = append(outEncs, encCh)
	}

	tx := &ZKTransaction{
		Version:        2,
		AnchorRoots:    anchors,
		Nullifiers:     nullifiers,
		OutCommitments: outCms,
		EncryptedNotes: outEncs,
		Fee:            fee,
	}
	if cid := strings.TrimSpace(chainID); cid != "" && cid != TestnetChainID {
		tx.ChainID = cid
	}
	sighash := tx.SigHash()
	sp, err := stark.ProveShielded(spendsW, outW, fee, sighash)
	if err != nil {
		return nil, nil, fmt.Errorf("ProveShielded: %w", err)
	}
	proofBytes, err := sp.STARK.MarshalBinary()
	if err != nil {
		return nil, nil, fmt.Errorf("encode binary STARK: %w", err)
	}
	tx.ProofBytes = proofBytes

	receipt, err := BuildPaymentProof(cmPay, recipient.OwnerPK, amount, blPay, string(memo), encPay)
	if err != nil {
		return nil, nil, fmt.Errorf("build payment proof: %w", err)
	}
	return tx, receipt, nil
}

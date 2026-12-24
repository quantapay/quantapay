// Package zkpool implements Phase 2 of pqpay: a complete post-quantum,
// zero-knowledge shielded payment pool combining:
//   - Transparent Goldilocks zk-STARKs (zero trusted setup, hides ALL amounts,
//     blinding factors, spend keys, and spent Merkle leaf indices!)
//   - ML-KEM-1024 + AES-256-GCM stealth note delivery (harvest-now-decrypt-later safe)
//   - Hard-capped 21M PQP supply with Zcash-style 20% Epoch-0 streaming founder reward
//   - Parallel multi-core STARK verification & block-level aggregated batch proofs.
package zkpool

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
)

const (
	// AnchorWindow retains recent Poseidon Merkle roots for concurrent tx submission.
	AnchorWindow = 128

	// ZKAddressPrefix identifies QuantaPay (QTP) Phase 2 zero-knowledge receiving addresses.
	ZKAddressPrefix = "qtpzk1"
)

// ZKAddress is a shareable Phase 2 zero-knowledge receiving address containing
// the algebraic OwnerPKDigest (Poseidon(SpendKey, DomainPK)) and ML-KEM-1024 key.
type ZKAddress struct {
	OwnerPK       stark.Digest `json:"owner_pk"`
	EncapKeyBytes []byte       `json:"encap_key"`
}

// Encode serializes ZKAddress with a 4-byte SHA3-256 checksum under the "pqzk1" prefix.
func (a *ZKAddress) Encode() string {
	pkb := a.OwnerPK.Bytes()
	raw := make([]byte, 0, 32+len(a.EncapKeyBytes)+4)
	raw = append(raw, pkb[:]...)
	raw = append(raw, a.EncapKeyBytes...)
	chk := pqcrypto.HashDomain("pqpay.zkaddr.chk.v2", raw)
	raw = append(raw, chk[:4]...)
	return ZKAddressPrefix + hex.EncodeToString(raw)
}

// ParseZKAddress decodes and checksum-verifies a "qtpzk1..." (or uppercase QR alphanumeric) address string.
func ParseZKAddress(encoded string) (*ZKAddress, error) {
	encoded = strings.ToLower(strings.TrimSpace(encoded))
	if !strings.HasPrefix(encoded, ZKAddressPrefix) {
		return nil, errors.New("ZK address missing qtpzk1 prefix")
	}
	raw, err := hex.DecodeString(strings.TrimPrefix(encoded, ZKAddressPrefix))
	if err != nil {
		return nil, fmt.Errorf("invalid ZK address hex: %w", err)
	}
	if len(raw) != 32+mlkem.EncapsulationKeySize1024+4 {
		return nil, fmt.Errorf("unexpected ZK address length: %d", len(raw))
	}
	body := raw[:len(raw)-4]
	gotChk := raw[len(raw)-4:]
	wantChk := pqcrypto.HashDomain("pqpay.zkaddr.chk.v2", body)
	if subtle.ConstantTimeCompare(gotChk, wantChk[:4]) != 1 {
		return nil, errors.New("ZK address checksum mismatch")
	}
	var ownerPK stark.Digest
	for i := 0; i < 4; i++ {
		v := binary.LittleEndian.Uint64(body[i*8 : (i+1)*8])
		if v >= stark.ModP {
			return nil, errors.New("non-canonical Goldilocks element in ZK address")
		}
		ownerPK[i] = stark.Elem(v)
	}
	ek := append([]byte(nil), body[32:]...)
	if _, err := mlkem.NewEncapsulationKey1024(ek); err != nil {
		return nil, fmt.Errorf("invalid ML-KEM-1024 key in ZK address: %w", err)
	}
	return &ZKAddress{OwnerPK: ownerPK, EncapKeyBytes: ek}, nil
}

// ZKWallet holds post-quantum secret keys (SpendKey for zk-STARK proofs + ML-KEM-1024 ViewKey).
type ZKWallet struct {
	scanMu      sync.Mutex // serializes concurrent Scan() calls without blocking Balance/UnspentNotes reads
	mu          sync.Mutex
	identity    *pqcrypto.Identity
	spendKey    stark.Digest
	ownerPK     stark.Digest
	notes       map[stark.Digest]*ZKNote // keyed by deterministic Nullifier
	scannedLeaf uint64
}

// ZKNote is a decrypted Phase 2 shielded note owned by a ZKWallet.
type ZKNote struct {
	LeafIndex  uint64
	Commitment stark.Digest
	Nullifier  stark.Digest
	Value      uint64
	Blinding   [2]stark.Elem
	Memo       []byte
	Spent      bool
}

// NewZKWallet wraps a pqcrypto.Identity, deriving its algebraic Goldilocks SpendKey
// deterministically from the identity's master seed.
func NewZKWallet(id *pqcrypto.Identity) *ZKWallet {
	spendKey := stark.DigestFromBytes("pqpay.zk.spendkey.v2", id.Seed[:])
	ownerPK := stark.PoseidonOwnerPK(spendKey)
	return &ZKWallet{
		identity: id,
		spendKey: spendKey,
		ownerPK:  ownerPK,
		notes:    make(map[stark.Digest]*ZKNote),
	}
}

// GenerateZKWallet creates a fresh Phase 2 zero-knowledge wallet.
func GenerateZKWallet() (*ZKWallet, error) {
	id, err := pqcrypto.GenerateIdentity()
	if err != nil {
		return nil, err
	}
	return NewZKWallet(id), nil
}

func (w *ZKWallet) Address() *ZKAddress {
	ek := w.identity.ViewKey.EncapsulationKey().Bytes()
	cp := make([]byte, len(ek))
	copy(cp, ek)
	return &ZKAddress{
		OwnerPK:       w.ownerPK,
		EncapKeyBytes: cp,
	}
}

// ZKTransaction is the on-chain Phase 2 shielded transfer.
// Notice what is ABSENT on-chain: ZERO amounts, ZERO blinding factors, ZERO spent
const (
	// TestnetChainID is the canonical network identifier for QuantaPay's live research testnet.
	TestnetChainID = "quantapay-testnet-1"
	// MainnetChainID is the canonical network identifier for QuantaPay Mainnet Genesis.
	MainnetChainID = "quantapay-mainnet-1"
)

// ZKTransaction is a 100% shielded post-quantum transaction.
// Merkle leaf indices, and ZERO sender public keys or 4.6 KB spend signatures!
type ZKTransaction struct {
	Version        uint8                     `json:"version"`
	ChainID        string                    `json:"chain_id,omitempty"` // Bound into SigHash & STARK Fiat-Shamir on strict networks (Mainnet)
	AnchorRoots    []stark.Digest            `json:"anchor_roots"`
	Nullifiers     []stark.Digest            `json:"nullifiers"`
	OutCommitments []stark.Digest            `json:"out_commitments"`
	EncryptedNotes []*pqcrypto.EncryptedNote `json:"encrypted_notes"`
	Fee            uint64                    `json:"fee"`
	ProofBytes     []byte                    `json:"proof_bytes"` // Compact binary Goldilocks zk-STARK
}

// SigHash canonically binds every public transaction field into the STARK Fiat-Shamir transcript,
// turning the zk-STARK itself into a post-quantum Signature of Knowledge (SoK).
func (tx *ZKTransaction) SigHash() [32]byte {
	if tx == nil {
		return [32]byte{}
	}
	h := sha3.New256()
	h.Write([]byte("pqpay.zktx.sighash.v2"))
	h.Write([]byte{tx.Version})
	if tx.ChainID != "" {
		h.Write([]byte("pqpay.chain_id.v1:"))
		h.Write([]byte(tx.ChainID))
		h.Write([]byte{0})
	}
	var feeBuf [8]byte
	binary.LittleEndian.PutUint64(feeBuf[:], tx.Fee)
	h.Write(feeBuf[:])
	for _, r := range tx.AnchorRoots {
		b := r.Bytes()
		h.Write(b[:])
	}
	for _, nf := range tx.Nullifiers {
		b := nf.Bytes()
		h.Write(b[:])
	}
	for _, cm := range tx.OutCommitments {
		b := cm.Bytes()
		h.Write(b[:])
	}
	for _, enc := range tx.EncryptedNotes {
		if enc != nil {
			h.Write(enc.KEMCiphertext)
			h.Write(enc.Nonce[:])
			h.Write(enc.Ciphertext)
		}
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// ZKOutputRecord pairs an on-chain Poseidon commitment with its ML-KEM-1024 encrypted payload.
type ZKOutputRecord struct {
	BlockHeight uint64
	LeafIndex   uint64
	Commitment  stark.Digest
	Encrypted   *pqcrypto.EncryptedNote
}

func randomFieldElem() (stark.Elem, error) {
	var buf [8]byte
	for {
		if _, err := rand.Read(buf[:]); err != nil {
			return 0, err
		}
		v := binary.LittleEndian.Uint64(buf[:])
		if v < stark.ModP {
			return stark.Elem(v), nil
		}
	}
}

// SealZKNote encrypts (value, blinding, memo) to recipient using ML-KEM-1024 + AES-256-GCM
// with fresh random blinding and computes the unlinkable algebraic Poseidon commitment.
func SealZKNote(recipient *ZKAddress, value uint64, memo []byte) (cm stark.Digest, blinding [2]stark.Elem, enc *pqcrypto.EncryptedNote, err error) {
	b0, err := randomFieldElem()
	if err != nil {
		return stark.Digest{}, [2]stark.Elem{}, nil, err
	}
	b1, err := randomFieldElem()
	if err != nil {
		return stark.Digest{}, [2]stark.Elem{}, nil, err
	}
	blinding = [2]stark.Elem{b0, b1}
	cm, enc, err = SealZKNoteWithBlinding(recipient, value, blinding, memo)
	return cm, blinding, enc, err
}

// SealZKNoteWithBlinding encrypts (value, blinding, memo) to recipient using ML-KEM-1024 + AES-256-GCM
// with a caller-supplied Goldilocks blinding pair and computes the algebraic Poseidon commitment.
func SealZKNoteWithBlinding(recipient *ZKAddress, value uint64, blinding [2]stark.Elem, memo []byte) (cm stark.Digest, enc *pqcrypto.EncryptedNote, err error) {
	if recipient == nil {
		return stark.Digest{}, nil, errors.New("nil recipient ZKAddress")
	}
	if value > stark.MaxShieldedValue {
		return stark.Digest{}, nil, errors.New("value exceeds 56-bit STARK range bound")
	}
	if len(memo) > pqcrypto.MaxMemoSize {
		return stark.Digest{}, nil, errors.New("memo exceeds max size")
	}
	ek, err := mlkem.NewEncapsulationKey1024(recipient.EncapKeyBytes)
	if err != nil {
		return stark.Digest{}, nil, fmt.Errorf("parse ML-KEM-1024 key: %w", err)
	}
	b0, b1 := blinding[0], blinding[1]
	cm = stark.PoseidonNoteCommitment(stark.NewElem(value), stark.Zero, blinding, recipient.OwnerPK)

	sharedSecret, kemCT := ek.Encapsulate()
	viewTag := pqcrypto.ComputeViewTag(sharedSecret)
	aeadKey, err := hkdf.Key(sha3.New256, sharedSecret, kemCT, "pqpay.zknote.aead.v2", 32)
	if err != nil {
		return stark.Digest{}, nil, err
	}
	blk, err := aes.NewCipher(aeadKey)
	if err != nil {
		return stark.Digest{}, nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return stark.Digest{}, nil, err
	}
	var nonce [12]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return stark.Digest{}, nil, err
	}

	// Plaintext: value(8) || b0(8) || b1(8) || memoLen(2) || memo
	plain := make([]byte, 26+len(memo))
	binary.LittleEndian.PutUint64(plain[0:8], value)
	binary.LittleEndian.PutUint64(plain[8:16], uint64(b0))
	binary.LittleEndian.PutUint64(plain[16:24], uint64(b1))
	binary.LittleEndian.PutUint16(plain[24:26], uint16(len(memo)))
	copy(plain[26:], memo)

	cmBytes := cm.Bytes()
	aad := append(cmBytes[:], kemCT...)
	ct := gcm.Seal(nil, nonce[:], plain, aad)

	return cm, &pqcrypto.EncryptedNote{
		KEMAlg:        pqcrypto.KEMAlgMLKEM1024,
		ViewTag:       viewTag,
		KEMCiphertext: kemCT,
		Nonce:         nonce,
		Ciphertext:    ct,
	}, nil
}

// OpenZKNote tries to decrypt an on-chain ZKOutputRecord using w's ML-KEM-1024 ViewKey
// with 1-byte ViewTag fast-rejection and Poseidon commitment re-verification.
func (w *ZKWallet) OpenZKNote(rec ZKOutputRecord) (*ZKNote, bool, error) {
	enc := rec.Encrypted
	if enc == nil || enc.KEMAlg != pqcrypto.KEMAlgMLKEM1024 || len(enc.KEMCiphertext) != mlkem.CiphertextSize1024 {
		return nil, false, nil
	}
	sharedSecret, err := w.identity.ViewKey.Decapsulate(enc.KEMCiphertext)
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
	memo := append([]byte(nil), plain[26:]...)

	blinding := [2]stark.Elem{stark.Elem(b0), stark.Elem(b1)}
	recomputed := stark.PoseidonNoteCommitment(stark.NewElem(val), stark.Zero, blinding, w.ownerPK)
	recB := recomputed.Bytes()
	if subtle.ConstantTimeCompare(recB[:], cmBytes[:]) != 1 {
		return nil, false, nil
	}

	nf := stark.PoseidonNullifier(w.spendKey, rec.Commitment, rec.LeafIndex)
	return &ZKNote{
		LeafIndex:  rec.LeafIndex,
		Commitment: rec.Commitment,
		Nullifier:  nf,
		Value:      val,
		Blinding:   blinding,
		Memo:       memo,
	}, true, nil
}

// Scan syncs this wallet against the ZKPool using ViewTag-accelerated, multi-core ML-KEM-1024 scanning.
func (w *ZKWallet) Scan(pool *ZKPool) (int, error) {
	w.scanMu.Lock()
	defer w.scanMu.Unlock()

	w.mu.Lock()
	start := w.scannedLeaf
	w.mu.Unlock()

	recs := pool.OutputsSince(start)
	found := make([]*ZKNote, 0)
	workers := runtime.NumCPU()
	if workers < 1 {
		workers = 1
	}
	if workers == 1 || len(recs) < 256 {
		for _, rec := range recs {
			note, ok, err := w.OpenZKNote(rec)
			if err != nil {
				return 0, err
			}
			if ok {
				found = append(found, note)
			}
		}
	} else {
		if workers > len(recs)/64 {
			workers = len(recs) / 64
		}
		if workers < 2 {
			workers = 2
		}
		perWorker := make([][]*ZKNote, workers)
		errs := make([]error, workers)
		var wg sync.WaitGroup
		chunk := (len(recs) + workers - 1) / workers
		for wi := 0; wi < workers; wi++ {
			lo := wi * chunk
			if lo >= len(recs) {
				break
			}
			hi := lo + chunk
			if hi > len(recs) {
				hi = len(recs)
			}
			wg.Add(1)
			go func(idx, from, to int) {
				defer wg.Done()
				local := make([]*ZKNote, 0)
				for i := from; i < to; i++ {
					note, ok, err := w.OpenZKNote(recs[i])
					if err != nil {
						errs[idx] = err
						return
					}
					if ok {
						local = append(local, note)
					}
				}
				perWorker[idx] = local
			}(wi, lo, hi)
		}
		wg.Wait()
		for _, e := range errs {
			if e != nil {
				return 0, e
			}
		}
		for _, part := range perWorker {
			found = append(found, part...)
		}
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	added := 0
	for _, n := range found {
		if _, exists := w.notes[n.Nullifier]; !exists {
			w.notes[n.Nullifier] = n
			added++
		}
	}
	if len(recs) > 0 {
		w.scannedLeaf = recs[len(recs)-1].LeafIndex + 1
	}
	for _, n := range w.notes {
		if !n.Spent && pool.HasNullifier(n.Nullifier) {
			n.Spent = true
		}
	}
	return added, nil
}

// SpendKey returns the wallet's algebraic Goldilocks spend key (for ZK voting proofs).
func (w *ZKWallet) SpendKey() stark.Digest {
	return w.spendKey
}

// UnspentNotes returns a snapshot of spendable ZKNotes (used by wallet UI & ZK governance voting).
func (w *ZKWallet) UnspentNotes() []*ZKNote {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]*ZKNote, 0, len(w.notes))
	for _, n := range w.notes {
		if !n.Spent {
			cp := *n
			out = append(out, &cp)
		}
	}
	return out
}

// Balance returns the sum of unspent zero-knowledge notes owned by this wallet.
func (w *ZKWallet) Balance() uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	var sum uint64
	for _, n := range w.notes {
		if !n.Spent {
			sum += n.Value
		}
	}
	return sum
}

// Zeroize overwrites in-memory spend keys, note secrets, and underlying PQ identity material.
func (w *ZKWallet) Zeroize() {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.spendKey = stark.Digest{}
	w.ownerPK = stark.Digest{}
	for k, n := range w.notes {
		if n != nil {
			n.Value = 0
			n.Blinding = [2]stark.Elem{}
			clear(n.Memo)
			n.Memo = nil
		}
		delete(w.notes, k)
	}
	w.scannedLeaf = 0
	if w.identity != nil {
		w.identity.Zeroize()
		w.identity = nil
	}
}

// CreateZKPayment constructs a fully zero-knowledge post-quantum payment transaction
// proving ownership, Merkle membership, 56-bit value range checks, and balance conservation
// via a transparent Goldilocks zk-STARK without leaking amounts or spent leaf indices!
func (w *ZKWallet) CreateZKPayment(
	pool *ZKPool,
	recipient *ZKAddress,
	amount uint64,
	fee uint64,
	memo []byte,
) (*ZKTransaction, error) {
	tx, _, err := w.CreateZKPaymentWithReceipt(pool, recipient, amount, fee, memo)
	return tx, err
}

// CreateZKPaymentWithReceipt builds a shielded ZKTransaction and also returns a selective-disclosure
// PaymentProof ("qtppayproof1...") so the sender can prove payment to the recipient or an auditor
// without revealing any other wallet activity or SpendKey.
func (w *ZKWallet) CreateZKPaymentWithReceipt(
	pool *ZKPool,
	recipient *ZKAddress,
	amount uint64,
	fee uint64,
	memo []byte,
) (*ZKTransaction, *PaymentProof, error) {
	if recipient == nil || amount == 0 {
		return nil, nil, errors.New("recipient and positive amount required")
	}
	needed := amount + fee
	if needed < amount || needed > stark.MaxShieldedValue {
		return nil, nil, errors.New("amount + fee exceeds 56-bit range bound")
	}
	if _, err := w.Scan(pool); err != nil {
		return nil, nil, err
	}

	w.mu.Lock()
	var selected []*ZKNote
	var sumIn uint64
	for _, n := range w.notes {
		if !n.Spent {
			cp := *n
			selected = append(selected, &cp)
			sumIn += n.Value
			if sumIn >= needed {
				break
			}
		}
	}
	w.mu.Unlock()
	if sumIn < needed {
		return nil, nil, fmt.Errorf("insufficient ZK balance: have %d, need %d", sumIn, needed)
	}

	// Build private Merkle witnesses and public anchor/nullifier lists.
	spendsW := make([]stark.ShieldedSpendWitness, len(selected))
	anchors := make([]stark.Digest, len(selected))
	nullifiers := make([]stark.Digest, len(selected))
	for i, n := range selected {
		path, err := pool.PathForLeaf(n.LeafIndex)
		if err != nil {
			return nil, nil, fmt.Errorf("merkle path for leaf %d: %w", n.LeafIndex, err)
		}
		anchors[i] = path.Root
		nullifiers[i] = n.Nullifier
		spendsW[i] = stark.ShieldedSpendWitness{
			SpendKey:     w.spendKey,
			SharedSecret: stark.DomainPKDigest,
			Value:        n.Value,
			Blinding:     n.Blinding,
			MerklePath:   path,
		}
	}

	// Seal recipient note + stealth change note via ML-KEM-1024 + AES-256-GCM.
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
	if pool != nil && pool.StrictChainID() {
		tx.ChainID = pool.ChainID()
	}
	sighash := tx.SigHash()

	// Generate transparent Goldilocks zk-STARK bound to tx.SigHash()!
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
		return nil, nil, fmt.Errorf("build payment proof receipt: %w", err)
	}

	w.mu.Lock()
	for _, n := range selected {
		if own, ok := w.notes[n.Nullifier]; ok {
			own.Spent = true
		}
	}
	w.mu.Unlock()
	return tx, receipt, nil
}

const (
	// VotePhaseCommit (0) is a final BFT commit vote included in a block's QuorumCert.
	// Keeping Commit=0 preserves full backwards compatibility with persisted QuorumCerts.
	VotePhaseCommit uint8 = 0
	// VotePhasePrevote (1) is a Phase-1 BFT prepare/prevote establishing a 2/3 Polka lock
	// so two conflicting blocks can never both achieve a 2/3 Commit QuorumCert at the same height.
	VotePhasePrevote uint8 = 1
)

// ZKVote is a validator's ML-DSA-65 BFT vote for a candidate ZKBlock at (Height, Round, Phase).
type ZKVote struct {
	Height      uint64                      `json:"height"`
	Round       uint64                      `json:"round"`
	Phase       uint8                       `json:"phase,omitempty"`
	BlockDigest pqcrypto.Hash               `json:"block_digest"`
	VoterID     pqcrypto.Hash               `json:"voter_id"`
	Sig         *pqcrypto.SignatureEnvelope `json:"sig"`
}

// VoteDigest computes the canonical SHA3-256 digest signed by a validator's ML-DSA-65 key.
func (v *ZKVote) VoteDigest() pqcrypto.Hash {
	if v == nil {
		return pqcrypto.Hash{}
	}
	var buf [16]byte
	binary.LittleEndian.PutUint64(buf[0:8], v.Height)
	binary.LittleEndian.PutUint64(buf[8:16], v.Round)
	parts := [][]byte{buf[:], v.BlockDigest[:], v.VoterID[:]}
	if v.Phase != VotePhaseCommit {
		parts = append(parts, []byte{v.Phase})
	}
	return pqcrypto.HashDomain("pqpay.zkvote.v2", parts...)
}

// SignZKVote creates an ML-DSA-65 signed finality Commit vote for a candidate ZKBlock.
func SignZKVote(voter *pqcrypto.Identity, height, round uint64, blockDigest pqcrypto.Hash) (*ZKVote, error) {
	return SignZKPhaseVote(voter, height, round, VotePhaseCommit, blockDigest)
}

// SignZKPhaseVote creates an ML-DSA-65 signed BFT vote for the specified phase (Prevote or Commit).
func SignZKPhaseVote(voter *pqcrypto.Identity, height, round uint64, phase uint8, blockDigest pqcrypto.Hash) (*ZKVote, error) {
	if voter == nil {
		return nil, errors.New("voter identity required")
	}
	voterID := pqcrypto.HashDomain("pqpay.pkhash.v1", []byte{byte(pqcrypto.SigAlgMLDSA65)}, voter.ConsensusKey.PublicKey().Bytes())
	v := &ZKVote{
		Height:      height,
		Round:       round,
		Phase:       phase,
		BlockDigest: blockDigest,
		VoterID:     voterID,
	}
	d := v.VoteDigest()
	sig, err := pqcrypto.SignMessage(voter.ConsensusKey, pqcrypto.CtxBlockVote, d[:])
	if err != nil {
		return nil, fmt.Errorf("sign ZKVote: %w", err)
	}
	v.Sig = sig
	return v, nil
}

// VerifyZKVote cryptographically verifies a validator's ML-DSA-65 finality vote.
func VerifyZKVote(v *ZKVote) error {
	if v == nil || v.Sig == nil {
		return errors.New("missing ZKVote or signature")
	}
	if v.Sig.Alg != pqcrypto.SigAlgMLDSA65 {
		return fmt.Errorf("unexpected ZKVote signature algorithm: %d", v.Sig.Alg)
	}
	if pqcrypto.PubKeyHash(v.Sig) != v.VoterID {
		return errors.New("ZKVote voter ID does not match public key")
	}
	d := v.VoteDigest()
	if err := pqcrypto.VerifyMessage(v.Sig, pqcrypto.CtxBlockVote, d[:]); err != nil {
		return fmt.Errorf("invalid ZKVote ML-DSA-65 signature: %w", err)
	}
	return nil
}

// QuorumThreshold returns the strict supermajority threshold ceil(2N/3):
// N=1 -> 1, N=2 -> 2, N=3 -> 2 (tolerates 1 offline node without split-brain), N=4 -> 3, N=7 -> 5.
func QuorumThreshold(n int) int {
	if n <= 1 {
		return 1
	}
	return (2*n + 2) / 3
}

// WeightedQuorumThreshold returns the overflow-safe stake supermajority threshold ceil(2*S/3).
// Splitting stake across many Sybil validator IDs yields zero extra voting power.
func WeightedQuorumThreshold(totalStake uint64) uint64 {
	return WeightedQuorumThresholdFor(totalStake, false)
}

// StrictWeightedQuorumThreshold returns the strict Byzantine stake supermajority threshold
// floor(2*S/3) + 1 (enforcing 3*S_voted > 2*S_total without uint64 overflow) so even when
// totalStake is divisible by 3, an attacker holding exactly 1/3 stake cannot bridge two
// competing quorums.
func StrictWeightedQuorumThreshold(totalStake uint64) uint64 {
	return WeightedQuorumThresholdFor(totalStake, true)
}

// WeightedQuorumThresholdFor returns the overflow-safe stake quorum threshold for either
// strict (> 2/3, Mainnet) or non-strict (>= 2/3) consensus verification.
func WeightedQuorumThresholdFor(totalStake uint64, strict bool) uint64 {
	if totalStake <= 1 {
		return totalStake
	}
	q := totalStake / 3
	r := totalStake % 3
	if strict {
		return 2*q + (2*r)/3 + 1
	}
	return 2*q + (2*r+2)/3
}

// ZKBlock is a replicable, ML-DSA-65 signed Phase 2 zero-knowledge block with optional BFT QuorumCert.
type ZKBlock struct {
	Height              uint64                      `json:"height"`
	Round               uint64                      `json:"round,omitempty"`
	TimestampUnix       int64                       `json:"timestamp_unix"`
	ParentRoot          stark.Digest                `json:"parent_root"`
	NewRoot             stark.Digest                `json:"new_root"`
	TotalMinted         uint64                      `json:"total_minted"`
	FounderMinted       uint64                      `json:"founder_minted"`
	FeeVaultBalance     uint64                      `json:"fee_vault_balance"`
	ValidatorPay        uint64                      `json:"validator_pay"`
	FounderPay          uint64                      `json:"founder_pay"`
	ValPayoutMinted     uint64                      `json:"val_payout_minted,omitempty"`
	FounderPayoutMinted uint64                      `json:"founder_payout_minted,omitempty"`
	ValPayoutOwnerPK    stark.Digest                `json:"val_payout_owner_pk,omitempty"`
	ValOutput           *ZKOutputRecord             `json:"val_output,omitempty"`
	FounderOutput       *ZKOutputRecord             `json:"founder_output,omitempty"`
	Txs                 []*ZKTransaction            `json:"txs,omitempty"`
	StateOps            []StateOp                   `json:"state_ops,omitempty"`
	EscrowReleases      []*ZKOutputRecord           `json:"escrow_releases,omitempty"` // Zero-inflation L1 swap escrow settlement payouts
	WitnessRoot         pqcrypto.Hash               `json:"witness_root,omitempty"`
	BlockAggProof       []byte                      `json:"block_agg_proof,omitempty"`
	ProposerPKHash      pqcrypto.Hash               `json:"proposer_pk_hash"`
	ProposerSig         *pqcrypto.SignatureEnvelope `json:"proposer_sig,omitempty"`
	QuorumCert          []*ZKVote                   `json:"quorum_cert,omitempty"`
	AppStateRoot        pqcrypto.Hash               `json:"app_state_root,omitempty"`       // Canonical auxiliary state commitment on strict networks (Mainnet)
	PendingRewardsRoot  pqcrypto.Hash               `json:"pending_rewards_root,omitempty"` // Canonical epoch-batched unminted rewards commitment (Mainnet/strict)
	ChainID             string                      `json:"chain_id,omitempty"`             // Bound into HeaderDigest & QC on strict networks (Mainnet)
}

// HeaderDigest computes the canonical SHA3-256 digest signed by ProposerSig and QuorumCert votes.
func (b *ZKBlock) HeaderDigest() pqcrypto.Hash {
	if b == nil {
		return pqcrypto.Hash{}
	}
	hashes := make([]pqcrypto.Hash, len(b.Txs))
	for i, tx := range b.Txs {
		if tx != nil {
			hashes[i] = pqcrypto.Hash(tx.SigHash())
		}
	}
	return b.HeaderDigestWithTxHashes(hashes)
}

// HeaderDigestWithTxHashes computes the exact same canonical SHA3-256 block digest given
// pre-extracted transaction SigHashes (used by BIP-152 Compact Blocks before tx reconstruction).
func (b *ZKBlock) HeaderDigestWithTxHashes(txHashes []pqcrypto.Hash) pqcrypto.Hash {
	if b == nil {
		return pqcrypto.Hash{}
	}
	var buf [56]byte
	binary.LittleEndian.PutUint64(buf[0:8], b.Height)
	binary.LittleEndian.PutUint64(buf[8:16], uint64(b.TimestampUnix))
	binary.LittleEndian.PutUint64(buf[16:24], b.TotalMinted)
	binary.LittleEndian.PutUint64(buf[24:32], b.FounderMinted)
	binary.LittleEndian.PutUint64(buf[32:40], b.FeeVaultBalance)
	binary.LittleEndian.PutUint64(buf[40:48], b.ValidatorPay)
	binary.LittleEndian.PutUint64(buf[48:56], b.FounderPay)
	pr := b.ParentRoot.Bytes()
	nr := b.NewRoot.Bytes()
	parts := [][]byte{buf[:], pr[:], nr[:], b.ProposerPKHash[:]}
	if b.Round > 0 {
		var rb [8]byte
		binary.LittleEndian.PutUint64(rb[:], b.Round)
		parts = append(parts, rb[:])
	}
	if b.ValPayoutMinted > 0 || b.FounderPayoutMinted > 0 || b.ValPayoutOwnerPK != (stark.Digest{}) {
		var ep [48]byte
		binary.LittleEndian.PutUint64(ep[0:8], b.ValPayoutMinted)
		binary.LittleEndian.PutUint64(ep[8:16], b.FounderPayoutMinted)
		opk := b.ValPayoutOwnerPK.Bytes()
		copy(ep[16:48], opk[:])
		parts = append(parts, ep[:])
	}
	if b.ValOutput != nil {
		c := b.ValOutput.Commitment.Bytes()
		parts = append(parts, c[:])
	}
	if b.FounderOutput != nil {
		c := b.FounderOutput.Commitment.Bytes()
		parts = append(parts, c[:])
	}
	for i := range txHashes {
		parts = append(parts, txHashes[i][:])
	}
	for i := range b.StateOps {
		id := b.StateOps[i].OpID()
		parts = append(parts, id[:])
	}
	if len(b.EscrowReleases) > 0 {
		parts = append(parts, []byte("pqpay.escrow_releases.v1:"))
		for _, rel := range b.EscrowReleases {
			if rel != nil {
				c := rel.Commitment.Bytes()
				parts = append(parts, c[:])
			} else {
				var zero [32]byte
				parts = append(parts, zero[:])
			}
		}
	}
	if !b.AppStateRoot.IsZero() {
		parts = append(parts, []byte("pqpay.app_state_root.v1:"), b.AppStateRoot[:])
	}
	if !b.PendingRewardsRoot.IsZero() {
		parts = append(parts, []byte("pqpay.pending_rewards_root.v1:"), b.PendingRewardsRoot[:])
	}
	if b.ChainID != "" {
		parts = append(parts, []byte("pqpay.chain_id.v1:"+b.ChainID))
	}
	return pqcrypto.HashDomain("pqpay.zkblock.v2", parts...)
}

// VerifyWeightedQuorumCert verifies in parallel across CPU cores that a finalized ZKBlock carries
// valid ML-DSA-65 Commit votes representing at least ceil(2/3) of total active bonded QTP stake.
func VerifyWeightedQuorumCert(b *ZKBlock, activeWeights map[pqcrypto.Hash]uint64) error {
	return VerifyWeightedQuorumCertStrict(b, activeWeights, false)
}

// VerifyWeightedQuorumCertStrict verifies in parallel across CPU cores that a finalized ZKBlock
// carries valid ML-DSA-65 Commit votes meeting the quorum threshold (strict > 2/3 when strict=true).
// Every vote in QuorumCert must share a uniform round qcRound >= b.Round, supporting Tendermint
// higher-round re-vote recovery on Polka-backed blocks.
func VerifyWeightedQuorumCertStrict(b *ZKBlock, activeWeights map[pqcrypto.Hash]uint64, strict bool) error {
	if b == nil {
		return errors.New("nil ZKBlock")
	}
	qcRound := b.Round
	if len(b.QuorumCert) > 0 {
		if b.QuorumCert[0] == nil {
			return errors.New("invalid QC vote: nil vote")
		}
		qcRound = b.QuorumCert[0].Round
		if qcRound < b.Round {
			return fmt.Errorf("QC vote round %d < block round %d", qcRound, b.Round)
		}
	}
	return verifyWeightedVotesParallelWithMode(b.QuorumCert, b.Height, qcRound, VotePhaseCommit, b.HeaderDigest(), activeWeights, strict)
}

// VerifyQuorumCert verifies that a finalized ZKBlock carries at least `quorum` distinct
// valid ML-DSA-65 votes from validators in activeSet.
func VerifyQuorumCert(b *ZKBlock, activeSet map[pqcrypto.Hash]struct{}, quorum int) error {
	if b == nil {
		return errors.New("nil ZKBlock")
	}
	if quorum <= 0 || len(activeSet) == 0 {
		return errors.New("cannot verify quorum: empty active validator set or non-positive threshold")
	}
	qcRound := b.Round
	if len(b.QuorumCert) > 0 && b.QuorumCert[0] != nil {
		qcRound = b.QuorumCert[0].Round
		if qcRound < b.Round {
			return fmt.Errorf("QC vote round %d < block round %d", qcRound, b.Round)
		}
	}
	hd := b.HeaderDigest()
	seen := make(map[pqcrypto.Hash]struct{}, len(b.QuorumCert))
	for _, v := range b.QuorumCert {
		if err := VerifyZKVote(v); err != nil {
			return fmt.Errorf("invalid QC vote: %w", err)
		}
		if v.Phase != VotePhaseCommit {
			return errors.New("QC contains non-commit prevote")
		}
		if v.Height != b.Height || v.Round != qcRound || v.BlockDigest != hd {
			return errors.New("QC vote height/round/digest mismatch")
		}
		if _, authorized := activeSet[v.VoterID]; !authorized {
			return fmt.Errorf("QC vote from unauthorized validator %s", v.VoterID.Short())
		}
		seen[v.VoterID] = struct{}{}
	}
	if len(seen) < quorum {
		return fmt.Errorf("insufficient ML-DSA-65 quorum votes: got %d, need %d", len(seen), quorum)
	}
	return nil
}

// PoolSnapshot captures full deterministic ZKPool state for crash-safe disk persistence.
type PoolSnapshot struct {
	Height               uint64                   `json:"height"`
	StateRoot            stark.Digest             `json:"state_root"`
	TotalMinted          uint64                   `json:"total_minted"`
	FounderMinted        uint64                   `json:"founder_minted"`
	FeeVaultBalance      uint64                   `json:"fee_vault_balance"`
	PendingValRewards    []PendingValidatorReward `json:"pending_val_rewards,omitempty"`
	PendingFounderReward uint64                   `json:"pending_founder_reward,omitempty"`
	AnchorQueue          []stark.Digest           `json:"anchor_queue"`
	Nullifiers           []stark.Digest           `json:"nullifiers"`
	Outputs              []ZKOutputRecord         `json:"outputs"`
	RecentBlocks         []*ZKBlock               `json:"recent_blocks,omitempty"`
	AuxStateJSON         json.RawMessage          `json:"aux_state_json,omitempty"`
}

// ZKPool manages the Phase 2 zero-knowledge shielded UTXO commitment tree, nullifier set,
// 21M hard-capped monetary policy with Zcash-style Epoch-0 founder streaming + Fee Smoothing
// Vault, Phase 9.5 epoch-batched reward accrual, and parallel multi-core zk-STARK verification.
type ZKPool struct {
	mu                   sync.RWMutex
	chainID              string
	appStateRoot         pqcrypto.Hash
	policy               monetary.Policy
	tree                 *stark.PoseidonTree
	disk                 *DiskPoolStore // Optional Phase 9.4 pure-Go disk-backed LSM/output store (keeps RAM bounded forever)
	nullifiers           map[stark.Digest]struct{}
	anchorQueue          []stark.Digest
	anchorSet            map[stark.Digest]struct{}
	outputs              []ZKOutputRecord
	blocks               []*ZKBlock
	height               uint64
	totalMinted          uint64
	founderMinted        uint64
	feeVaultBalance      uint64
	pendingValRewards    map[pqcrypto.Hash]uint64
	lastValPayoutEpoch   map[pqcrypto.Hash]uint64
	pendingFounderReward uint64
	wsCheckpoints        map[uint64]stark.Digest
	founderAddr          *ZKAddress
	vtxCache             *verifiedTxCache
	archiveProofs        bool
	blockAggBuilt        atomic.Uint64
	blockAggVerified     atomic.Uint64
	witnessBlocksPruned  atomic.Uint64
	witnessBytesPruned   atomic.Uint64
}

// NewZKPool creates a Phase 2 zero-knowledge pool with 0% Genesis pre-mine.
func NewZKPool(policy monetary.Policy, founderAddr *ZKAddress) *ZKPool {
	tree := stark.NewPoseidonTree()
	p := &ZKPool{
		policy:             policy,
		tree:               tree,
		nullifiers:         make(map[stark.Digest]struct{}),
		anchorQueue:        make([]stark.Digest, 0, AnchorWindow),
		anchorSet:          make(map[stark.Digest]struct{}, AnchorWindow),
		pendingValRewards:  make(map[pqcrypto.Hash]uint64),
		lastValPayoutEpoch: make(map[pqcrypto.Hash]uint64),
		wsCheckpoints:      make(map[uint64]stark.Digest),
		founderAddr:        founderAddr,
		vtxCache:           newVerifiedTxCache(DefaultVerifiedTxCacheCap),
	}
	p.recordAnchorLocked(tree.Root())
	return p
}

func (p *ZKPool) recordAnchorLocked(root stark.Digest) {
	if _, ok := p.anchorSet[root]; ok {
		return
	}
	if len(p.anchorQueue) >= AnchorWindow {
		evict := p.anchorQueue[0]
		p.anchorQueue = p.anchorQueue[1:]
		delete(p.anchorSet, evict)
	}
	p.anchorQueue = append(p.anchorQueue, root)
	p.anchorSet[root] = struct{}{}
}

func (p *ZKPool) Height() uint64 {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.height
}

// SetChainID configures the network ChainID for cross-network replay protection.
// Empty or TestnetChainID retains full rolling-upgrade compatibility with legacy testnet
// blocks/txs while rejecting Mainnet or foreign ChainIDs; MainnetChainID (or any custom
// non-testnet ChainID) strictly requires every tx and block to bind that exact ChainID.
func (p *ZKPool) SetChainID(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.chainID = strings.TrimSpace(id)
}

// ChainID returns the configured ChainID (empty means legacy testnet compatibility mode).
func (p *ZKPool) ChainID() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.chainID
}

// EffectiveChainID returns the configured ChainID, defaulting to TestnetChainID when unset.
func (p *ZKPool) EffectiveChainID() string {
	if id := p.ChainID(); id != "" {
		return id
	}
	return TestnetChainID
}

// StrictChainID reports whether this pool requires explicit ChainID binding on all txs and blocks.
func (p *ZKPool) StrictChainID() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.strictChainIDLocked()
}

func (p *ZKPool) strictChainIDLocked() bool {
	return p.chainID != "" && p.chainID != TestnetChainID
}

// SetAppStateRoot records the deterministic pre-block auxiliary application state root
// committed into subsequent strict-network candidate and produced block headers.
func (p *ZKPool) SetAppStateRoot(root pqcrypto.Hash) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.appStateRoot = root
}

// AppStateRoot returns the last configured auxiliary application state root.
func (p *ZKPool) AppStateRoot() pqcrypto.Hash {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.appStateRoot
}

func (p *ZKPool) checkTxChainIDLocked(tx *ZKTransaction) error {
	if p.strictChainIDLocked() {
		if tx.ChainID != p.chainID {
			return fmt.Errorf("tx chain_id mismatch: got %q, want %q (cross-network replay blocked)", tx.ChainID, p.chainID)
		}
		return nil
	}
	if tx.ChainID != "" && tx.ChainID != TestnetChainID {
		return fmt.Errorf("foreign tx chain_id %q rejected on %s", tx.ChainID, TestnetChainID)
	}
	return nil
}

func (p *ZKPool) checkBlockChainIDLocked(b *ZKBlock) error {
	if p.strictChainIDLocked() {
		if b.ChainID != p.chainID {
			return fmt.Errorf("block chain_id mismatch: got %q, want %q (cross-network block blocked)", b.ChainID, p.chainID)
		}
		return nil
	}
	if b.ChainID != "" && b.ChainID != TestnetChainID {
		return fmt.Errorf("foreign block chain_id %q rejected on %s", b.ChainID, TestnetChainID)
	}
	return nil
}

func (p *ZKPool) Root() stark.Digest {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.tree.Root()
}

func (p *ZKPool) TotalMinted() uint64 {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.totalMinted
}

func (p *ZKPool) FounderMinted() uint64 {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.founderMinted
}

// FeeVaultBalance returns the current balance held in the zero-inflation Fee Smoothing Vault.
func (p *ZKPool) FeeVaultBalance() uint64 {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.feeVaultBalance
}

func (p *ZKPool) hasNullifierLocked(nf stark.Digest) bool {
	if p.disk != nil {
		return p.disk.HasNullifier(nf)
	}
	_, ok := p.nullifiers[nf]
	return ok
}

func (p *ZKPool) addNullifierLocked(nf stark.Digest) {
	if p.disk != nil {
		_ = p.disk.PutNullifier(nf)
		return
	}
	if p.nullifiers == nil {
		p.nullifiers = make(map[stark.Digest]struct{})
	}
	p.nullifiers[nf] = struct{}{}
}

func (p *ZKPool) appendOutputLocked(rec ZKOutputRecord) {
	if p.disk != nil {
		_ = p.disk.AppendOutput(rec)
		return
	}
	p.outputs = append(p.outputs, rec)
}

// AttachDiskStore binds a crash-safe pure-Go DiskPoolStore to this pool, seamlessly migrating
// or catching up any in-RAM outputs/nullifiers onto disk and freeing the unbounded heap slices/maps!
func (p *ZKPool) AttachDiskStore(ds *DiskPoolStore) error {
	if ds == nil {
		return errors.New("nil disk store")
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	memCount := uint64(len(p.outputs))
	diskCount := ds.OutputCount()

	canReuse := false
	if diskCount == memCount {
		if memCount == 0 {
			canReuse = true
		} else if tip, err := ds.GetOutput(memCount - 1); err == nil && tip.Commitment == p.outputs[memCount-1].Commitment {
			canReuse = true
		}
	} else if diskCount > 0 && diskCount < memCount {
		if boundary, err := ds.GetOutput(diskCount - 1); err == nil && boundary.Commitment == p.outputs[diskCount-1].Commitment {
			canReuse = true
			for i := diskCount; i < memCount; i++ {
				if err := ds.AppendOutput(p.outputs[i]); err != nil {
					return fmt.Errorf("catch up disk outputs at leaf %d: %w", i, err)
				}
			}
		}
	}

	if canReuse {
		// Ensure every nullifier from WAL replay is present in the LSM.
		for nf := range p.nullifiers {
			if !ds.HasNullifier(nf) {
				if err := ds.PutNullifier(nf); err != nil {
					return fmt.Errorf("catch up disk nullifier: %w", err)
				}
			}
		}
	} else {
		nfs := make([]stark.Digest, 0, len(p.nullifiers))
		for nf := range p.nullifiers {
			nfs = append(nfs, nf)
		}
		if err := ds.ResetFromBulk(p.outputs, nfs); err != nil {
			return fmt.Errorf("migrate outputs/nullifiers to disk kv: %w", err)
		}
	}
	if err := ds.Sync(); err != nil {
		return err
	}

	p.disk = ds
	// Release unbounded in-RAM slices/maps so Go GC immediately reclaims RAM!
	p.outputs = nil
	p.nullifiers = nil
	return nil
}

// CloseDiskStore flushes and closes the attached DiskPoolStore (if any).
func (p *ZKPool) CloseDiskStore() error {
	p.mu.Lock()
	ds := p.disk
	p.disk = nil
	p.mu.Unlock()
	if ds != nil {
		return ds.Close()
	}
	return nil
}

// DiskKVStats returns bounded-RAM disk KV metrics (Enabled=false for pure in-memory pools).
func (p *ZKPool) DiskKVStats() DiskKVStats {
	p.mu.RLock()
	ds := p.disk
	outN := uint64(len(p.outputs))
	nfN := uint64(len(p.nullifiers))
	p.mu.RUnlock()
	if ds != nil {
		return ds.Stats()
	}
	return DiskKVStats{
		Enabled:         false,
		OutputsOnDisk:   0,
		HotCacheOutputs: int(outN),
		NullifiersCount: nfN,
	}
}

func (p *ZKPool) HasNullifier(nf stark.Digest) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.hasNullifierLocked(nf)
}

// IsZKTransactionCommitted reports whether every nullifier of tx is already spent and
// every output commitment of tx is present in p.
func (p *ZKPool) IsZKTransactionCommitted(tx *ZKTransaction) bool {
	if tx == nil || len(tx.Nullifiers) == 0 || len(tx.OutCommitments) == 0 {
		return false
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, nf := range tx.Nullifiers {
		if !p.hasNullifierLocked(nf) {
			return false
		}
	}
	for _, cm := range tx.OutCommitments {
		if _, ok := p.findOutputByCommitmentLocked(cm); !ok {
			return false
		}
	}
	return true
}

// VerifyZKTransactionProof validates basic bounds, ChainID, and the binary zk-STARK proof
// of tx without checking whether its nullifiers are already spent (safe for committed txs).
func (p *ZKPool) VerifyZKTransactionProof(tx *ZKTransaction) error {
	if err := ValidateZKTxBasic(tx); err != nil {
		return err
	}
	p.mu.RLock()
	chainErr := p.checkTxChainIDLocked(tx)
	p.mu.RUnlock()
	if chainErr != nil {
		return chainErr
	}
	for i, enc := range tx.EncryptedNotes {
		if enc == nil || enc.KEMAlg != pqcrypto.KEMAlgMLKEM1024 || len(enc.KEMCiphertext) != mlkem.CiphertextSize1024 {
			return fmt.Errorf("output %d invalid ML-KEM-1024 ciphertext", i)
		}
	}
	return p.verifyTxSTARK(tx)
}

func (p *ZKPool) PathForLeaf(leafIdx uint64) (*stark.PoseidonMerklePath, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.tree.Path(leafIdx)
}

// PathBatchForLeaves returns 32-level Poseidon Merkle authentication paths for all requested
// leaf indices under a single read lock, guaranteeing every path shares the exact same Root.
func (p *ZKPool) PathBatchForLeaves(leafIdxs []uint64) (stark.Digest, map[uint64]*stark.PoseidonMerklePath, error) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	root := p.tree.Root()
	out := make(map[uint64]*stark.PoseidonMerklePath, len(leafIdxs))
	for _, idx := range leafIdxs {
		if _, exists := out[idx]; exists {
			continue
		}
		path, err := p.tree.Path(idx)
		if err != nil {
			return stark.Digest{}, nil, err
		}
		out[idx] = path
	}
	return root, out, nil
}

// SnapshotTree returns an isolated clone of the current Poseidon Merkle tree and its root
// so governance proposals can generate valid historical inclusion proofs even as new blocks arrive.
func (p *ZKPool) SnapshotTree() (*stark.PoseidonTree, stark.Digest) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	cp := p.tree.Clone()
	return cp, cp.Root()
}

func (p *ZKPool) OutputCount() uint64 {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.disk != nil {
		return p.disk.OutputCount()
	}
	return uint64(len(p.outputs))
}

// OutputsRange reads up to limit confirmed shielded outputs starting at start leaf index
// directly from hot cache or disk without copying the entire chain into RAM.
func (p *ZKPool) OutputsRange(start uint64, limit int) ([]ZKOutputRecord, bool) {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.disk != nil {
		return p.disk.OutputsRange(start, limit)
	}
	if int(start) >= len(p.outputs) {
		return nil, false
	}
	rem := p.outputs[start:]
	hasMore := false
	if limit > 0 && len(rem) > limit {
		rem = rem[:limit]
		hasMore = true
	}
	res := make([]ZKOutputRecord, len(rem))
	copy(res, rem)
	return res, hasMore
}

func (p *ZKPool) OutputsSince(start uint64) []ZKOutputRecord {
	res, _ := p.OutputsRange(start, 0)
	return res
}

// VerifyZKTransaction verifies a single Phase 2 shielded transaction (zero amounts or leaf
// indices revealed!) by checking nullifiers, historical anchor roots, and the binary zk-STARK.
func (p *ZKPool) VerifyZKTransaction(tx *ZKTransaction) error {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.verifyTxLocked(tx)
}

// ValidateZKTxBasic performs stateless structural & range-bound validation on a ZKTransaction,
// enforcing MaxShieldedSpends, MaxShieldedOutputs, and 56-bit Fee limits before STARK/wire work.
func ValidateZKTxBasic(tx *ZKTransaction) error {
	if tx == nil {
		return errors.New("nil ZKTransaction")
	}
	if tx.Version != 2 {
		return fmt.Errorf("unsupported ZK tx version: %d", tx.Version)
	}
	if len(tx.Nullifiers) == 0 || len(tx.AnchorRoots) != len(tx.Nullifiers) {
		return errors.New("invalid spend nullifier/anchor count")
	}
	if len(tx.Nullifiers) > stark.MaxShieldedSpends {
		return fmt.Errorf("spend count %d exceeds MaxShieldedSpends (%d)", len(tx.Nullifiers), stark.MaxShieldedSpends)
	}
	if len(tx.OutCommitments) == 0 || len(tx.OutCommitments) != len(tx.EncryptedNotes) {
		return errors.New("invalid output commitment/encrypted note count")
	}
	if len(tx.OutCommitments) > stark.MaxShieldedOutputs {
		return fmt.Errorf("output count %d exceeds MaxShieldedOutputs (%d)", len(tx.OutCommitments), stark.MaxShieldedOutputs)
	}
	if tx.Fee > stark.MaxShieldedValue {
		return fmt.Errorf("tx fee %d exceeds 56-bit range bound", tx.Fee)
	}
	for i, enc := range tx.EncryptedNotes {
		if enc == nil {
			return fmt.Errorf("output %d has nil encrypted note", i)
		}
		if len(enc.Ciphertext) > MaxEncryptedNoteCiphertextBytes {
			return fmt.Errorf("output %d encrypted note ciphertext %d exceeds limit %d", i, len(enc.Ciphertext), MaxEncryptedNoteCiphertextBytes)
		}
	}
	if len(tx.ProofBytes) > MaxZKProofBytes {
		return fmt.Errorf("tx proof bytes %d exceeds limit %d", len(tx.ProofBytes), MaxZKProofBytes)
	}
	return nil
}

const (
	// MainnetMaxBlockBytes caps total estimated transaction wire bytes per block on Mainnet (2 MiB,
	// ~12-13 STARK v6 transactions fitting comfortably inside 3s Tor and clearnet BFT slots).
	MainnetMaxBlockBytes = 2 << 20
	// DefaultMaxBlockBytes caps total estimated transaction wire bytes per block on Testnet/Devnet (16 MiB).
	DefaultMaxBlockBytes = 16 << 20
	// MaxEncryptedNoteCiphertextBytes bounds per-note AEAD ciphertext length (nonce + memo + payload + GCM tag).
	MaxEncryptedNoteCiphertextBytes = 4096
	// MaxZKProofBytes bounds per-transaction serialized STARK proof bytes.
	MaxZKProofBytes = 2 << 20
)

// EstimateTxWireBytes returns a deterministic wire-size estimate for tx used for block byte-cap enforcement.
func EstimateTxWireBytes(tx *ZKTransaction) int {
	if tx == nil {
		return 0
	}
	sz := 64 + len(tx.ProofBytes) + (len(tx.Nullifiers)+len(tx.OutCommitments)+len(tx.AnchorRoots))*32
	for _, enc := range tx.EncryptedNotes {
		if enc != nil {
			sz += len(enc.KEMCiphertext) + len(enc.Nonce) + len(enc.Ciphertext) + 32
		}
	}
	return sz
}

// EstimateBlockTxBytes sums EstimateTxWireBytes across all transactions in a block.
func EstimateBlockTxBytes(txs []*ZKTransaction) int {
	total := 0
	for _, tx := range txs {
		total += EstimateTxWireBytes(tx)
	}
	return total
}

func (p *ZKPool) maxBlockBytesLocked() int {
	if p.chainID == MainnetChainID {
		return MainnetMaxBlockBytes
	}
	return DefaultMaxBlockBytes
}

// ValidateZKBlockBasic performs stateless structural validation on a ZKBlock and its transactions,
// rejecting nil blocks, nil transactions, oversized tx batches, and malformed tx bounds.
func ValidateZKBlockBasic(b *ZKBlock) error {
	if b == nil {
		return errors.New("nil ZKBlock")
	}
	if len(b.Txs) > stark.MaxBlockAggTxs {
		return fmt.Errorf("block tx count %d exceeds MaxBlockAggTxs (%d)", len(b.Txs), stark.MaxBlockAggTxs)
	}
	for i, tx := range b.Txs {
		if err := ValidateZKTxBasic(tx); err != nil {
			return fmt.Errorf("tx %d invalid: %w", i, err)
		}
	}
	if len(b.EscrowReleases) > MaxStateOpsPerBlock {
		return fmt.Errorf("block escrow releases %d exceeds MaxStateOpsPerBlock (%d)", len(b.EscrowReleases), MaxStateOpsPerBlock)
	}
	if len(b.EscrowReleases) > 0 && len(b.StateOps) == 0 {
		return errors.New("block carries EscrowReleases without StateOps")
	}
	for i, rel := range b.EscrowReleases {
		if rel == nil || rel.Encrypted == nil || rel.Encrypted.KEMAlg != pqcrypto.KEMAlgMLKEM1024 || len(rel.Encrypted.KEMCiphertext) != mlkem.CiphertextSize1024 || len(rel.Encrypted.Ciphertext) < 26 {
			return fmt.Errorf("escrow release %d invalid ML-KEM-1024 note", i)
		}
	}
	return nil
}

func (p *ZKPool) verifyTxStatefulLocked(tx *ZKTransaction) error {
	if err := ValidateZKTxBasic(tx); err != nil {
		return err
	}
	if err := p.checkTxChainIDLocked(tx); err != nil {
		return err
	}
	seen := make(map[stark.Digest]struct{}, len(tx.Nullifiers))
	for i, nf := range tx.Nullifiers {
		if _, dup := seen[nf]; dup {
			return fmt.Errorf("duplicate nullifier in tx at spend %d", i)
		}
		seen[nf] = struct{}{}
		if p.hasNullifierLocked(nf) {
			return fmt.Errorf("double-spend detected: nullifier %s already spent", nf.Short())
		}
		if _, ok := p.anchorSet[tx.AnchorRoots[i]]; !ok {
			return fmt.Errorf("unknown or expired ZK anchor root %s", tx.AnchorRoots[i].Short())
		}
	}
	for i, enc := range tx.EncryptedNotes {
		if enc == nil || enc.KEMAlg != pqcrypto.KEMAlgMLKEM1024 || len(enc.KEMCiphertext) != mlkem.CiphertextSize1024 {
			return fmt.Errorf("output %d invalid ML-KEM-1024 ciphertext", i)
		}
	}
	return nil
}

// verifyTxSTARK cryptographically verifies the stateless 128-bit Goldilocks zk-STARK
// proof of a transaction, accelerating mempool-admitted transactions via the bounded
// (SigHash, SHA3(ProofBytes)) cache without ever skipping stateful consensus checks.
func (p *ZKPool) verifyTxSTARK(tx *ZKTransaction) error {
	if tx == nil || len(tx.ProofBytes) == 0 {
		return errors.New("missing binary STARK proof")
	}
	key := verifiedTxCacheKey(tx)
	if p.vtxCache != nil && p.vtxCache.Has(key) {
		return nil
	}
	starkProof, err := stark.UnmarshalProofBinary(tx.ProofBytes)
	if err != nil {
		return fmt.Errorf("decode binary STARK proof: %w", err)
	}
	if p.strictChainIDLocked() && starkProof.Version < stark.STARKProofVersionV6 {
		return fmt.Errorf("strict network requires Johnson-hardened STARK v%d+, got v%d",
			stark.STARKProofVersionV6, starkProof.Version)
	}
	pub := stark.ShieldedPublicInputs{
		AnchorRoots:    tx.AnchorRoots,
		Nullifiers:     tx.Nullifiers,
		OutCommitments: tx.OutCommitments,
		TotalFee:       tx.Fee,
		BindingDigest:  tx.SigHash(),
	}
	if err := stark.VerifyShielded(&stark.ShieldedProof{Public: pub, STARK: starkProof}); err != nil {
		return err
	}
	if p.vtxCache != nil {
		p.vtxCache.Put(key)
	}
	return nil
}

func (p *ZKPool) verifyTxLocked(tx *ZKTransaction) error {
	if err := p.verifyTxStatefulLocked(tx); err != nil {
		return err
	}
	return p.verifyTxSTARK(tx)
}

// VerifyBatchParallel verifies all zk-STARK transactions in a block concurrently across CPU cores,
// atomically detecting intra-batch double-spends!
func (p *ZKPool) VerifyBatchParallel(txs []*ZKTransaction, workers int) error {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.verifyBatchLocked(txs, workers)
}

func (p *ZKPool) verifyBatchLocked(txs []*ZKTransaction, workers int) error {
	if len(txs) == 0 {
		return nil
	}
	batchNF := make(map[stark.Digest]struct{}, len(txs)*2)
	for i, tx := range txs {
		if tx == nil {
			return fmt.Errorf("nil tx at %d", i)
		}
		for _, nf := range tx.Nullifiers {
			if p.hasNullifierLocked(nf) {
				return fmt.Errorf("tx %d double-spend of spent nullifier %s", i, nf.Short())
			}
			if _, dup := batchNF[nf]; dup {
				return fmt.Errorf("tx %d intra-batch double-spend on nullifier %s", i, nf.Short())
			}
			batchNF[nf] = struct{}{}
		}
	}

	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	if workers > len(txs) {
		workers = len(txs)
	}
	jobs := make(chan int, len(txs))
	for i := range txs {
		jobs <- i
	}
	close(jobs)

	var (
		wg       sync.WaitGroup
		errOnce  sync.Once
		firstErr error
	)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range jobs {
				if err := p.verifyTxLocked(txs[idx]); err != nil {
					errOnce.Do(func() {
						firstErr = fmt.Errorf("zk tx %d invalid: %w", idx, err)
					})
				}
			}
		}()
	}
	wg.Wait()
	return firstErr
}

// ApplyZKBlock atomically verifies all zk-STARK transactions in parallel, enforces the
// 21M hard cap + Zcash-style 80/20 Epoch-0 founder stream, and commits all shielded outputs.
func (p *ZKPool) ApplyZKBlock(validatorAddr *ZKAddress, txs []*ZKTransaction) (valPayout, founderPayout uint64, err error) {
	if validatorAddr == nil {
		return 0, 0, errors.New("validator ZKAddress required")
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	if err := p.verifyBatchLocked(txs, 0); err != nil {
		return 0, 0, err
	}

	var totalFees uint64
	for _, tx := range txs {
		var carry uint64
		totalFees, carry = bits.Add64(totalFees, tx.Fee, 0)
		if carry != 0 {
			return 0, 0, errors.New("block fee sum overflow")
		}
	}

	nextHeight := p.height + 1
	parentRoot := p.tree.Root()
	valSub, fndSub := p.policy.BlockSubsidySplit(nextHeight, p.totalMinted, p.founderMinted)
	if p.founderAddr == nil {
		fndSub = 0
	}
	feePayout, nextVault, err := p.policy.ComputeFeeSmoothing(p.feeVaultBalance, totalFees)
	if err != nil {
		return 0, 0, err
	}
	valPayout, carry := bits.Add64(valSub, feePayout, 0)
	if carry != 0 {
		return 0, 0, errors.New("validator payout overflow")
	}
	founderPayout = fndSub

	newlyMinted, founderNewly, err := p.policy.ValidateCoinbaseWithVault(
		nextHeight, p.totalMinted, p.founderMinted, valPayout, founderPayout, feePayout,
	)
	if err != nil {
		return 0, 0, err
	}

	opkBytes := validatorAddr.OwnerPK.Bytes()
	proposerID := pqcrypto.HashDomain("pqpay.valaddr.v1", opkBytes[:])
	plan, err := p.planCoinbaseLocked(nextHeight, proposerID, valPayout, founderPayout)
	if err != nil {
		return 0, 0, err
	}

	// Seal publicly auditable coinbase + Epoch-0 founder stream directly into ZK shielded notes!
	// Under Phase 9.5 epoch batching, non-payout blocks accrue O(1) in consensus state and skip
	// per-block dust notes, slashing chain output growth by ~95-99%.
	if plan.flushVal && plan.valMintAmount > 0 {
		var cmVal stark.Digest
		var encVal *pqcrypto.EncryptedNote
		if plan.batchingActive {
			valBlinding := DeterministicValidatorBlinding(nextHeight, parentRoot, proposerID)
			cmVal, encVal, err = SealZKNoteWithBlinding(validatorAddr, plan.valMintAmount, valBlinding, []byte("zk-coinbase-epoch"))
		} else {
			cmVal, _, encVal, err = SealZKNote(validatorAddr, plan.valMintAmount, []byte("zk-coinbase"))
		}
		if err != nil {
			return 0, 0, err
		}
		idx, _ := p.tree.Append(cmVal)
		p.appendOutputLocked(ZKOutputRecord{
			BlockHeight: nextHeight,
			LeafIndex:   idx,
			Commitment:  cmVal,
			Encrypted:   encVal,
		})
	}
	if plan.flushFnd && plan.fndMintAmount > 0 && p.founderAddr != nil {
		fndBlinding := DeterministicFounderBlinding(nextHeight, parentRoot)
		memo := []byte("zk-founders-stream")
		if plan.batchingActive {
			memo = []byte("zk-founders-epoch")
		}
		cmFnd, encFnd, err := SealZKNoteWithBlinding(p.founderAddr, plan.fndMintAmount, fndBlinding, memo)
		if err != nil {
			return 0, 0, err
		}
		idx, _ := p.tree.Append(cmFnd)
		p.appendOutputLocked(ZKOutputRecord{
			BlockHeight: nextHeight,
			LeafIndex:   idx,
			Commitment:  cmFnd,
			Encrypted:   encFnd,
		})
	}

	// Commit all transaction nullifiers and zero-knowledge output commitments.
	for _, tx := range txs {
		for _, nf := range tx.Nullifiers {
			p.addNullifierLocked(nf)
		}
		for i, cm := range tx.OutCommitments {
			idx, _ := p.tree.Append(cm)
			p.appendOutputLocked(ZKOutputRecord{
				BlockHeight: nextHeight,
				LeafIndex:   idx,
				Commitment:  cm,
				Encrypted:   tx.EncryptedNotes[i],
			})
		}
	}

	p.commitCoinbaseAccrualLocked(proposerID, plan)
	p.height = nextHeight
	p.totalMinted += newlyMinted
	p.founderMinted += founderNewly
	p.feeVaultBalance = nextVault
	p.recordAnchorLocked(p.tree.Root())
	return valPayout, founderPayout, nil
}

// Policy returns the active monetary policy.
func (p *ZKPool) Policy() monetary.Policy {
	return p.policy
}

// SetPolicy updates the active monetary policy (used by forkless governance upgrades).
func (p *ZKPool) SetPolicy(policy monetary.Policy) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.policy = policy
}

// RecentBlocks returns up to maxCount latest blocks (newest first) for explorer & sync.
func (p *ZKPool) RecentBlocks(maxCount int) []*ZKBlock {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if maxCount <= 0 || maxCount > len(p.blocks) {
		maxCount = len(p.blocks)
	}
	out := make([]*ZKBlock, 0, maxCount)
	for i := len(p.blocks) - 1; i >= len(p.blocks)-maxCount; i-- {
		out = append(out, p.blocks[i])
	}
	return out
}

// BlocksSince returns finalized blocks with Height > afterHeight in ascending order.
// Blocks whose raw per-tx STARK witnesses were pruned on a non-archive node are skipped so
// P2P sync peers automatically fast-sync via verified chunked snapshots instead of receiving
// pruned historical blocks.
func (p *ZKPool) BlocksSince(afterHeight uint64) []*ZKBlock {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]*ZKBlock, 0)
	for _, b := range p.blocks {
		if b.Height <= afterHeight {
			continue
		}
		if len(b.Txs) > 0 && !blockHasAllWitnesses(b.Txs) {
			continue
		}
		out = append(out, b)
	}
	return out
}

// BuildCandidateBlock constructs and ML-DSA-65 signs a candidate ZKBlock for multi-validator
// BFT consensus WITHOUT mutating live pool state. Commit it via ApplyReplicatedBlock once quorum is reached.
func (p *ZKPool) BuildCandidateBlock(proposer *pqcrypto.Identity, validatorAddr *ZKAddress, candidates []*ZKTransaction, round uint64) (*ZKBlock, error) {
	return p.BuildCandidateBlockWithOps(proposer, validatorAddr, candidates, nil, round)
}

// BuildCandidateBlockWithOps constructs a signed candidate ZKBlock carrying both shielded ZKTransactions
// and consensus-replicated StateOps (e.g., permissionless staking registrations/delegations).
func (p *ZKPool) BuildCandidateBlockWithOps(proposer *pqcrypto.Identity, validatorAddr *ZKAddress, candidates []*ZKTransaction, stateOps []StateOp, round uint64) (*ZKBlock, error) {
	return p.BuildCandidateBlockWithOpsAndReleases(proposer, validatorAddr, candidates, stateOps, nil, round)
}

// BuildCandidateBlockWithOpsAndReleases constructs a signed candidate ZKBlock carrying shielded
// ZKTransactions, consensus StateOps, and deterministic zero-inflation swap EscrowReleases.
func (p *ZKPool) BuildCandidateBlockWithOpsAndReleases(proposer *pqcrypto.Identity, validatorAddr *ZKAddress, candidates []*ZKTransaction, stateOps []StateOp, escrowReleases []*ZKOutputRecord, round uint64) (*ZKBlock, error) {
	if proposer == nil || validatorAddr == nil {
		return nil, errors.New("proposer identity and validator ZKAddress required")
	}
	if len(escrowReleases) > MaxStateOpsPerBlock {
		return nil, fmt.Errorf("escrow releases %d exceeds MaxStateOpsPerBlock (%d)", len(escrowReleases), MaxStateOpsPerBlock)
	}
	if len(escrowReleases) > 0 && len(stateOps) == 0 {
		return nil, errors.New("escrow releases require matching swap StateOps")
	}
	var acceptedOps []StateOp
	if len(stateOps) > 0 {
		limit := len(stateOps)
		if limit > MaxStateOpsPerBlock {
			limit = MaxStateOpsPerBlock
		}
		seenOp := make(map[pqcrypto.Hash]struct{}, limit)
		for _, op := range stateOps {
			if len(acceptedOps) >= limit {
				break
			}
			if err := op.ValidateBasic(); err != nil {
				continue
			}
			oid := op.OpID()
			if _, dup := seenOp[oid]; dup {
				continue
			}
			seenOp[oid] = struct{}{}
			acceptedOps = append(acceptedOps, StateOp{Kind: op.Kind, Payload: append([]byte(nil), op.Payload...)})
		}
	}
	if len(escrowReleases) > 0 && len(acceptedOps) == 0 {
		return nil, errors.New("escrow releases require at least one valid StateOp")
	}

	p.mu.RLock()
	defer p.mu.RUnlock()

	accepted, totalFees := p.filterValidCandidatesLocked(candidates)

	nextHeight := p.height + 1
	parentRoot := p.tree.Root()
	valSub, fndSub := p.policy.BlockSubsidySplit(nextHeight, p.totalMinted, p.founderMinted)
	if p.founderAddr == nil {
		fndSub = 0
	}
	feePayout, nextVault, err := p.policy.ComputeFeeSmoothing(p.feeVaultBalance, totalFees)
	if err != nil {
		return nil, err
	}
	valPay, carry := bits.Add64(valSub, feePayout, 0)
	if carry != 0 {
		return nil, errors.New("validator payout overflow")
	}
	newlyMinted, founderNewly, err := p.policy.ValidateCoinbaseWithVault(
		nextHeight, p.totalMinted, p.founderMinted, valPay, fndSub, feePayout,
	)
	if err != nil {
		return nil, err
	}

	proposerPKHash := pqcrypto.HashDomain("pqpay.pkhash.v1", []byte{byte(pqcrypto.SigAlgMLDSA65)}, proposer.ConsensusKey.PublicKey().Bytes())
	plan, err := p.planCoinbaseLocked(nextHeight, proposerPKHash, valPay, fndSub)
	if err != nil {
		return nil, err
	}

	sim := p.tree.Clone()
	var valRec, fndRec *ZKOutputRecord
	var valPayoutMinted, fndPayoutMinted uint64
	var valPayoutOwnerPK stark.Digest
	if plan.flushVal && plan.valMintAmount > 0 {
		var cmVal stark.Digest
		var encVal *pqcrypto.EncryptedNote
		if plan.batchingActive {
			valBlinding := DeterministicValidatorBlinding(nextHeight, parentRoot, proposerPKHash)
			cmVal, encVal, err = SealZKNoteWithBlinding(validatorAddr, plan.valMintAmount, valBlinding, []byte("zk-coinbase-epoch"))
			valPayoutMinted = plan.valMintAmount
			valPayoutOwnerPK = validatorAddr.OwnerPK
		} else {
			cmVal, _, encVal, err = SealZKNote(validatorAddr, plan.valMintAmount, []byte("zk-coinbase"))
		}
		if err != nil {
			return nil, err
		}
		idx, _ := sim.Append(cmVal)
		rec := ZKOutputRecord{BlockHeight: nextHeight, LeafIndex: idx, Commitment: cmVal, Encrypted: encVal}
		valRec = &rec
	}
	if plan.flushFnd && plan.fndMintAmount > 0 && p.founderAddr != nil {
		fndBlinding := DeterministicFounderBlinding(nextHeight, parentRoot)
		memo := []byte("zk-founders-stream")
		if plan.batchingActive {
			memo = []byte("zk-founders-epoch")
			fndPayoutMinted = plan.fndMintAmount
		}
		cmFnd, encFnd, err := SealZKNoteWithBlinding(p.founderAddr, plan.fndMintAmount, fndBlinding, memo)
		if err != nil {
			return nil, err
		}
		idx, _ := sim.Append(cmFnd)
		rec := ZKOutputRecord{BlockHeight: nextHeight, LeafIndex: idx, Commitment: cmFnd, Encrypted: encFnd}
		fndRec = &rec
	}
	for _, tx := range accepted {
		for _, cm := range tx.OutCommitments {
			_, _ = sim.Append(cm)
		}
	}
	var copiedReleases []*ZKOutputRecord
	if len(escrowReleases) > 0 {
		copiedReleases = make([]*ZKOutputRecord, 0, len(escrowReleases))
		for _, rel := range escrowReleases {
			if rel == nil {
				return nil, errors.New("nil swap escrow release output")
			}
			idx, _ := sim.Append(rel.Commitment)
			cp := *rel
			cp.BlockHeight = nextHeight
			cp.LeafIndex = idx
			copiedReleases = append(copiedReleases, &cp)
		}
	}

	blk := &ZKBlock{
		Height:              nextHeight,
		Round:               round,
		TimestampUnix:       time.Now().Unix(),
		ParentRoot:          parentRoot,
		NewRoot:             sim.Root(),
		TotalMinted:         p.totalMinted + newlyMinted,
		FounderMinted:       p.founderMinted + founderNewly,
		FeeVaultBalance:     nextVault,
		ValidatorPay:        valPay,
		FounderPay:          fndSub,
		ValPayoutMinted:     valPayoutMinted,
		FounderPayoutMinted: fndPayoutMinted,
		ValPayoutOwnerPK:    valPayoutOwnerPK,
		ValOutput:           valRec,
		FounderOutput:       fndRec,
		Txs:                 accepted,
		StateOps:            acceptedOps,
		EscrowReleases:      copiedReleases,
		ProposerPKHash:      proposerPKHash,
	}
	if p.strictChainIDLocked() {
		blk.ChainID = p.chainID
		if !p.appStateRoot.IsZero() {
			blk.AppStateRoot = p.appStateRoot
		}
		if p.policy.RewardBatchEpochBlocks > 1 {
			blk.PendingRewardsRoot = p.pendingRewardsRootAfterPlanLocked(proposerPKHash, plan)
		}
	}
	if len(accepted) > 0 {
		if err := AttachBlockAggProof(blk); err != nil {
			return nil, fmt.Errorf("candidate block agg STARK: %w", err)
		}
		p.blockAggBuilt.Add(1)
	}
	hd := blk.HeaderDigest()
	sig, err := pqcrypto.SignMessage(proposer.ConsensusKey, pqcrypto.CtxBlockPropose, hd[:])
	if err != nil {
		return nil, fmt.Errorf("sign candidate ZKBlock: %w", err)
	}
	blk.ProposerSig = sig
	return blk, nil
}

// VerifyCandidateBlock validates a proposed ZKBlock against current state without mutating it.
func (p *ZKPool) VerifyCandidateBlock(b *ZKBlock) error {
	if b == nil {
		return errors.New("nil ZKBlock")
	}
	if len(b.StateOps) > MaxStateOpsPerBlock {
		return fmt.Errorf("candidate block carries %d state ops (max %d)", len(b.StateOps), MaxStateOpsPerBlock)
	}
	for i, op := range b.StateOps {
		if err := op.ValidateBasic(); err != nil {
			return fmt.Errorf("candidate state op %d invalid: %w", i, err)
		}
	}
	p.mu.RLock()
	defer p.mu.RUnlock()

	if b.Height != p.height+1 {
		return fmt.Errorf("candidate height mismatch: got %d, want %d", b.Height, p.height+1)
	}
	if err := p.checkBlockChainIDLocked(b); err != nil {
		return err
	}
	if b.ParentRoot != p.tree.Root() {
		return fmt.Errorf("candidate parent root mismatch at height %d", b.Height)
	}
	if b.ProposerSig == nil {
		return errors.New("missing ML-DSA proposer signature")
	}
	hd := b.HeaderDigest()
	if err := pqcrypto.VerifyMessage(b.ProposerSig, pqcrypto.CtxBlockPropose, hd[:]); err != nil {
		return fmt.Errorf("invalid block proposer signature: %w", err)
	}
	if pqcrypto.PubKeyHash(b.ProposerSig) != b.ProposerPKHash {
		return errors.New("proposer PK hash mismatch")
	}
	if len(b.Txs) > 0 {
		if est, capBytes := EstimateBlockTxBytes(b.Txs), p.maxBlockBytesLocked(); est > capBytes {
			return fmt.Errorf("candidate block tx bytes %d exceeds MaxBlockBytes (%d)", est, capBytes)
		}
	}
	if err := p.verifyBatchLocked(b.Txs, 0); err != nil {
		return fmt.Errorf("candidate STARK batch failed: %w", err)
	}
	if err := VerifyBlockAggProofStrict(b, p.strictChainIDLocked()); err != nil {
		return fmt.Errorf("candidate block agg STARK failed: %w", err)
	}
	if len(b.BlockAggProof) > 0 {
		p.blockAggVerified.Add(1)
	}
	var totalFees uint64
	for _, tx := range b.Txs {
		var carry uint64
		totalFees, carry = bits.Add64(totalFees, tx.Fee, 0)
		if carry != 0 {
			return errors.New("block fees overflow")
		}
	}
	feePayout, nextVault, err := p.policy.ComputeFeeSmoothing(p.feeVaultBalance, totalFees)
	if err != nil {
		return err
	}
	newlyMinted, founderNewly, err := p.policy.ValidateCoinbaseWithVault(
		b.Height, p.totalMinted, p.founderMinted, b.ValidatorPay, b.FounderPay, feePayout,
	)
	if err != nil {
		return err
	}
	if b.TotalMinted != p.totalMinted+newlyMinted || b.FounderMinted != p.founderMinted+founderNewly || b.FeeVaultBalance != nextVault {
		return errors.New("candidate supply/vault counters mismatch")
	}
	plan, err := p.verifyCoinbaseOutputsLocked(b)
	if err != nil {
		return err
	}
	if !b.PendingRewardsRoot.IsZero() {
		wantPR := p.pendingRewardsRootAfterPlanLocked(b.ProposerPKHash, plan)
		if b.PendingRewardsRoot != wantPR {
			return fmt.Errorf("candidate pending_rewards_root mismatch: got %s, want %s",
				b.PendingRewardsRoot.Short(), wantPR.Short())
		}
	} else if p.strictChainIDLocked() && p.policy.RewardBatchEpochBlocks > 1 {
		return errors.New("candidate block missing required pending_rewards_root on strict epoch-batched chain")
	}
	sim := p.tree.Clone()
	if b.ValOutput != nil {
		sim.Append(b.ValOutput.Commitment)
	}
	if b.FounderOutput != nil {
		sim.Append(b.FounderOutput.Commitment)
	}
	if len(b.EscrowReleases) > MaxStateOpsPerBlock {
		return fmt.Errorf("candidate block carries %d escrow releases (max %d)", len(b.EscrowReleases), MaxStateOpsPerBlock)
	}
	if len(b.EscrowReleases) > 0 && len(b.StateOps) == 0 {
		return errors.New("candidate block carries EscrowReleases without StateOps")
	}
	for i, rel := range b.EscrowReleases {
		if rel == nil || rel.Encrypted == nil || rel.Encrypted.KEMAlg != pqcrypto.KEMAlgMLKEM1024 || len(rel.Encrypted.KEMCiphertext) != mlkem.CiphertextSize1024 || len(rel.Encrypted.Ciphertext) < 26 {
			return fmt.Errorf("candidate escrow release %d invalid ML-KEM-1024 note", i)
		}
	}
	for _, tx := range b.Txs {
		for _, cm := range tx.OutCommitments {
			sim.Append(cm)
		}
	}
	for _, rel := range b.EscrowReleases {
		sim.Append(rel.Commitment)
	}
	if sim.Root() != b.NewRoot {
		return fmt.Errorf("candidate Poseidon root mismatch: got %s, want %s", sim.Root().Short(), b.NewRoot.Short())
	}
	if err := p.verifyWeakSubjectivityBlockLocked(b.Height, b.NewRoot); err != nil {
		return err
	}
	return nil
}

// ProduceBlock builds, ML-DSA-65 signs, and commits the next replicable ZKBlock.
func (p *ZKPool) ProduceBlock(proposer *pqcrypto.Identity, validatorAddr *ZKAddress, candidates []*ZKTransaction) (*ZKBlock, error) {
	return p.ProduceBlockWithOps(proposer, validatorAddr, candidates, nil)
}

// FilterValidCandidates returns validated, non-conflicting mempool transactions under read lock
// so consensus block planning sees the exact same transaction set that block assembly commits.
func (p *ZKPool) FilterValidCandidates(candidates []*ZKTransaction) []*ZKTransaction {
	p.mu.RLock()
	defer p.mu.RUnlock()
	accepted, _ := p.filterValidCandidatesLocked(candidates)
	return accepted
}

// ProduceBlockWithOps builds, signs, and commits a ZKBlock carrying optional consensus StateOps.
func (p *ZKPool) ProduceBlockWithOps(proposer *pqcrypto.Identity, validatorAddr *ZKAddress, candidates []*ZKTransaction, stateOps []StateOp) (*ZKBlock, error) {
	return p.ProduceBlockWithOpsAndReleases(proposer, validatorAddr, candidates, stateOps, nil)
}

// ProduceBlockWithOpsAndReleases builds, signs, and commits a ZKBlock carrying optional consensus
// StateOps and deterministic zero-inflation swap EscrowReleases.
func (p *ZKPool) ProduceBlockWithOpsAndReleases(proposer *pqcrypto.Identity, validatorAddr *ZKAddress, candidates []*ZKTransaction, stateOps []StateOp, escrowReleases []*ZKOutputRecord) (*ZKBlock, error) {
	if proposer == nil || validatorAddr == nil {
		return nil, errors.New("proposer identity and validator ZKAddress required")
	}
	if len(escrowReleases) > MaxStateOpsPerBlock {
		return nil, fmt.Errorf("escrow releases %d exceeds MaxStateOpsPerBlock (%d)", len(escrowReleases), MaxStateOpsPerBlock)
	}
	if len(escrowReleases) > 0 && len(stateOps) == 0 {
		return nil, errors.New("escrow releases require matching swap StateOps")
	}
	var acceptedOps []StateOp
	if len(stateOps) > 0 {
		limit := len(stateOps)
		if limit > MaxStateOpsPerBlock {
			limit = MaxStateOpsPerBlock
		}
		seenOp := make(map[pqcrypto.Hash]struct{}, limit)
		for _, op := range stateOps {
			if len(acceptedOps) >= limit {
				break
			}
			if err := op.ValidateBasic(); err != nil {
				continue
			}
			oid := op.OpID()
			if _, dup := seenOp[oid]; dup {
				continue
			}
			seenOp[oid] = struct{}{}
			acceptedOps = append(acceptedOps, StateOp{Kind: op.Kind, Payload: append([]byte(nil), op.Payload...)})
		}
	}
	if len(escrowReleases) > 0 && len(acceptedOps) == 0 {
		return nil, errors.New("escrow releases require at least one valid StateOp")
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	// Filter & parallel-verify valid, non-conflicting transactions from mempool candidates.
	accepted, totalFees := p.filterValidCandidatesLocked(candidates)

	nextHeight := p.height + 1
	parentRoot := p.tree.Root()
	valSub, fndSub := p.policy.BlockSubsidySplit(nextHeight, p.totalMinted, p.founderMinted)
	if p.founderAddr == nil {
		fndSub = 0
	}
	feePayout, nextVault, err := p.policy.ComputeFeeSmoothing(p.feeVaultBalance, totalFees)
	if err != nil {
		return nil, err
	}
	valPay, carry := bits.Add64(valSub, feePayout, 0)
	if carry != 0 {
		return nil, errors.New("validator payout overflow")
	}
	newlyMinted, founderNewly, err := p.policy.ValidateCoinbaseWithVault(
		nextHeight, p.totalMinted, p.founderMinted, valPay, fndSub, feePayout,
	)
	if err != nil {
		return nil, err
	}

	proposerPKHash := pqcrypto.HashDomain("pqpay.pkhash.v1", []byte{byte(pqcrypto.SigAlgMLDSA65)}, proposer.ConsensusKey.PublicKey().Bytes())
	plan, err := p.planCoinbaseLocked(nextHeight, proposerPKHash, valPay, fndSub)
	if err != nil {
		return nil, err
	}

	var valRec, fndRec *ZKOutputRecord
	var valPayoutMinted, fndPayoutMinted uint64
	var valPayoutOwnerPK stark.Digest
	if plan.flushVal && plan.valMintAmount > 0 {
		var cmVal stark.Digest
		var encVal *pqcrypto.EncryptedNote
		if plan.batchingActive {
			valBlinding := DeterministicValidatorBlinding(nextHeight, parentRoot, proposerPKHash)
			cmVal, encVal, err = SealZKNoteWithBlinding(validatorAddr, plan.valMintAmount, valBlinding, []byte("zk-coinbase-epoch"))
			valPayoutMinted = plan.valMintAmount
			valPayoutOwnerPK = validatorAddr.OwnerPK
		} else {
			cmVal, _, encVal, err = SealZKNote(validatorAddr, plan.valMintAmount, []byte("zk-coinbase"))
		}
		if err != nil {
			return nil, err
		}
		idx, _ := p.tree.Append(cmVal)
		rec := ZKOutputRecord{BlockHeight: nextHeight, LeafIndex: idx, Commitment: cmVal, Encrypted: encVal}
		p.appendOutputLocked(rec)
		valRec = &rec
	}
	if plan.flushFnd && plan.fndMintAmount > 0 && p.founderAddr != nil {
		fndBlinding := DeterministicFounderBlinding(nextHeight, parentRoot)
		memo := []byte("zk-founders-stream")
		if plan.batchingActive {
			memo = []byte("zk-founders-epoch")
			fndPayoutMinted = plan.fndMintAmount
		}
		cmFnd, encFnd, err := SealZKNoteWithBlinding(p.founderAddr, plan.fndMintAmount, fndBlinding, memo)
		if err != nil {
			return nil, err
		}
		idx, _ := p.tree.Append(cmFnd)
		rec := ZKOutputRecord{BlockHeight: nextHeight, LeafIndex: idx, Commitment: cmFnd, Encrypted: encFnd}
		p.appendOutputLocked(rec)
		fndRec = &rec
	}

	for _, tx := range accepted {
		for _, nf := range tx.Nullifiers {
			p.addNullifierLocked(nf)
		}
		for i, cm := range tx.OutCommitments {
			idx, _ := p.tree.Append(cm)
			p.appendOutputLocked(ZKOutputRecord{
				BlockHeight: nextHeight,
				LeafIndex:   idx,
				Commitment:  cm,
				Encrypted:   tx.EncryptedNotes[i],
			})
		}
	}
	var copiedReleases []*ZKOutputRecord
	if len(escrowReleases) > 0 {
		copiedReleases = make([]*ZKOutputRecord, 0, len(escrowReleases))
		for _, rel := range escrowReleases {
			if rel == nil {
				return nil, errors.New("nil swap escrow release output")
			}
			idx, _ := p.tree.Append(rel.Commitment)
			rec := ZKOutputRecord{
				BlockHeight: nextHeight,
				LeafIndex:   idx,
				Commitment:  rel.Commitment,
				Encrypted:   rel.Encrypted,
			}
			p.appendOutputLocked(rec)
			cp := rec
			copiedReleases = append(copiedReleases, &cp)
		}
	}

	p.commitCoinbaseAccrualLocked(proposerPKHash, plan)
	p.height = nextHeight
	p.totalMinted += newlyMinted
	p.founderMinted += founderNewly
	p.feeVaultBalance = nextVault
	newRoot := p.tree.Root()
	p.recordAnchorLocked(newRoot)

	blk := &ZKBlock{
		Height:              nextHeight,
		TimestampUnix:       time.Now().Unix(),
		ParentRoot:          parentRoot,
		NewRoot:             newRoot,
		TotalMinted:         p.totalMinted,
		FounderMinted:       p.founderMinted,
		FeeVaultBalance:     p.feeVaultBalance,
		ValidatorPay:        valPay,
		FounderPay:          fndSub,
		ValPayoutMinted:     valPayoutMinted,
		FounderPayoutMinted: fndPayoutMinted,
		ValPayoutOwnerPK:    valPayoutOwnerPK,
		ValOutput:           valRec,
		FounderOutput:       fndRec,
		Txs:                 accepted,
		StateOps:            acceptedOps,
		EscrowReleases:      copiedReleases,
		ProposerPKHash:      proposerPKHash,
	}
	if p.strictChainIDLocked() {
		blk.ChainID = p.chainID
		if !p.appStateRoot.IsZero() {
			blk.AppStateRoot = p.appStateRoot
		}
		if p.policy.RewardBatchEpochBlocks > 1 {
			blk.PendingRewardsRoot = p.pendingRewardsRootLocked()
		}
	}
	if len(accepted) > 0 {
		if err := AttachBlockAggProof(blk); err != nil {
			return nil, fmt.Errorf("produce block agg STARK: %w", err)
		}
		p.blockAggBuilt.Add(1)
	}
	hd := blk.HeaderDigest()
	sig, err := pqcrypto.SignMessage(proposer.ConsensusKey, pqcrypto.CtxBlockPropose, hd[:])
	if err != nil {
		return nil, fmt.Errorf("sign ZKBlock: %w", err)
	}
	blk.ProposerSig = sig
	p.blocks = append(p.blocks, blk)
	p.pruneInMemoryBlocksLocked()
	return blk, nil
}

// pruneInMemoryBlocksLocked trims raw per-tx STARK ProofBytes from historical blocks
// outside RecentFullWitnessWindow when archive mode is disabled, and caps the in-memory
// block ring at MaxInMemoryBlocks so RSS stays flat over multi-week daemon runs.
func (p *ZKPool) pruneInMemoryBlocksLocked() {
	if !p.archiveProofs && len(p.blocks) > RecentFullWitnessWindow {
		idx := len(p.blocks) - RecentFullWitnessWindow - 1
		pruned, saved := PruneBlockWitnesses(p.blocks[idx])
		if saved > 0 {
			p.blocks[idx] = pruned
			p.witnessBlocksPruned.Add(1)
			p.witnessBytesPruned.Add(saved)
		}
	}
	if len(p.blocks) > MaxInMemoryBlocks {
		drop := len(p.blocks) - MaxInMemoryBlocks
		copy(p.blocks, p.blocks[drop:])
		clear(p.blocks[MaxInMemoryBlocks:])
		p.blocks = p.blocks[:MaxInMemoryBlocks]
	}
}

// ApplyReplicatedBlock atomically verifies and applies a live ZKBlock received from a remote peer
// or BFT consensus. Untrusted remote blocks MUST carry full per-tx 128-bit STARK proofs.
func (p *ZKPool) ApplyReplicatedBlock(b *ZKBlock) error {
	return p.applyBlockInternal(b, false)
}

// ApplyWALBlock replays a locally persisted finalized block from blocks.wal during node startup.
// Supports Phase 10.3 witness-pruned WAL blocks by cryptographically verifying the block's
// 128-bit Goldilocks BlockAggProof, WitnessRoot, ProposerSig, stateful nullifier/anchor rules,
// and exact Poseidon Merkle root transition.
func (p *ZKPool) ApplyWALBlock(b *ZKBlock) error {
	return p.applyBlockInternal(b, true)
}

func (p *ZKPool) applyBlockInternal(b *ZKBlock, allowPrunedWAL bool) error {
	if b == nil {
		return errors.New("nil ZKBlock")
	}
	if len(b.Txs) > stark.MaxBlockAggTxs {
		return fmt.Errorf("replicated block carries %d txs (max %d)", len(b.Txs), stark.MaxBlockAggTxs)
	}
	for i, tx := range b.Txs {
		if tx == nil {
			return fmt.Errorf("replicated block contains nil tx at %d", i)
		}
		if !allowPrunedWAL {
			if err := ValidateZKTxBasic(tx); err != nil {
				return fmt.Errorf("replicated block tx %d invalid: %w", i, err)
			}
		}
	}
	if len(b.StateOps) > MaxStateOpsPerBlock {
		return fmt.Errorf("replicated block carries %d state ops (max %d)", len(b.StateOps), MaxStateOpsPerBlock)
	}
	for i, op := range b.StateOps {
		if err := op.ValidateBasic(); err != nil {
			return fmt.Errorf("replicated block state op %d invalid: %w", i, err)
		}
	}
	if len(b.EscrowReleases) > MaxStateOpsPerBlock {
		return fmt.Errorf("replicated block carries %d escrow releases (max %d)", len(b.EscrowReleases), MaxStateOpsPerBlock)
	}
	if len(b.EscrowReleases) > 0 && len(b.StateOps) == 0 {
		return errors.New("replicated block carries EscrowReleases without StateOps")
	}
	for i, rel := range b.EscrowReleases {
		if rel == nil || rel.Encrypted == nil || rel.Encrypted.KEMAlg != pqcrypto.KEMAlgMLKEM1024 || len(rel.Encrypted.KEMCiphertext) != mlkem.CiphertextSize1024 || len(rel.Encrypted.Ciphertext) < 26 {
			return fmt.Errorf("replicated block escrow release %d invalid ML-KEM-1024 note", i)
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	if b.Height <= p.height {
		return nil // Already have this height
	}
	if b.Height != p.height+1 {
		return fmt.Errorf("block height gap: got %d, want %d", b.Height, p.height+1)
	}
	if err := p.checkBlockChainIDLocked(b); err != nil {
		return err
	}
	if b.ParentRoot != p.tree.Root() {
		return fmt.Errorf("parent root mismatch at height %d", b.Height)
	}
	if b.ProposerSig == nil {
		return errors.New("missing ML-DSA proposer signature")
	}
	hd := b.HeaderDigest()
	if err := pqcrypto.VerifyMessage(b.ProposerSig, pqcrypto.CtxBlockPropose, hd[:]); err != nil {
		return fmt.Errorf("invalid block proposer signature: %w", err)
	}
	if pqcrypto.PubKeyHash(b.ProposerSig) != b.ProposerPKHash {
		return errors.New("proposer PK hash mismatch")
	}
	if len(b.Txs) > 0 {
		if est, capBytes := EstimateBlockTxBytes(b.Txs), p.maxBlockBytesLocked(); est > capBytes {
			return fmt.Errorf("replicated block tx bytes %d exceeds MaxBlockBytes (%d)", est, capBytes)
		}
	}
	if len(b.Txs) > 0 {
		if allowPrunedWAL && !blockHasAllWitnesses(b.Txs) {
			// Locally pruned post-finality WAL block: enforce all stateful checks + 128-bit BlockAggProof.
			batchNF := make(map[stark.Digest]struct{}, len(b.Txs)*2)
			for i, tx := range b.Txs {
				if err := p.verifyTxStatefulLocked(tx); err != nil {
					return fmt.Errorf("pruned WAL tx %d invalid: %w", i, err)
				}
				for _, nf := range tx.Nullifiers {
					if _, dup := batchNF[nf]; dup {
						return fmt.Errorf("pruned WAL tx %d intra-batch double-spend on %s", i, nf.Short())
					}
					batchNF[nf] = struct{}{}
				}
			}
		} else {
			if err := p.verifyBatchLocked(b.Txs, 0); err != nil {
				return fmt.Errorf("replicated block STARK batch failed: %w", err)
			}
		}
		if err := VerifyBlockAggProofStrict(b, p.strictChainIDLocked()); err != nil {
			return fmt.Errorf("replicated block agg STARK failed: %w", err)
		}
		if len(b.BlockAggProof) > 0 {
			p.blockAggVerified.Add(1)
		}
	} else if !b.WitnessRoot.IsZero() || len(b.BlockAggProof) > 0 {
		return errors.New("empty block carries unexpected WitnessRoot or BlockAggProof")
	}

	var totalFees uint64
	for _, tx := range b.Txs {
		var carry uint64
		totalFees, carry = bits.Add64(totalFees, tx.Fee, 0)
		if carry != 0 {
			return errors.New("block fees overflow")
		}
	}
	feePayout, nextVault, err := p.policy.ComputeFeeSmoothing(p.feeVaultBalance, totalFees)
	if err != nil {
		return err
	}
	newlyMinted, founderNewly, err := p.policy.ValidateCoinbaseWithVault(
		b.Height, p.totalMinted, p.founderMinted, b.ValidatorPay, b.FounderPay, feePayout,
	)
	if err != nil {
		return err
	}
	if b.TotalMinted != p.totalMinted+newlyMinted || b.FounderMinted != p.founderMinted+founderNewly || b.FeeVaultBalance != nextVault {
		return errors.New("replicated block supply/vault counters mismatch")
	}
	plan, err := p.verifyCoinbaseOutputsLocked(b)
	if err != nil {
		return err
	}
	if !b.PendingRewardsRoot.IsZero() {
		wantPR := p.pendingRewardsRootAfterPlanLocked(b.ProposerPKHash, plan)
		if b.PendingRewardsRoot != wantPR {
			return fmt.Errorf("replicated block pending_rewards_root mismatch: got %s, want %s",
				b.PendingRewardsRoot.Short(), wantPR.Short())
		}
	} else if p.strictChainIDLocked() && p.policy.RewardBatchEpochBlocks > 1 {
		return errors.New("replicated block missing required pending_rewards_root on strict epoch-batched chain")
	}

	// Verify exact Merkle root transition via zero-copy overlay without cloning the entire tree.
	var pending []stark.Digest
	if b.ValOutput != nil {
		pending = append(pending, b.ValOutput.Commitment)
	}
	if b.FounderOutput != nil {
		pending = append(pending, b.FounderOutput.Commitment)
	}
	for _, tx := range b.Txs {
		pending = append(pending, tx.OutCommitments...)
	}
	for _, rel := range b.EscrowReleases {
		pending = append(pending, rel.Commitment)
	}
	gotRoot := p.tree.PreviewAppendRoot(pending)
	if gotRoot != b.NewRoot {
		return fmt.Errorf("replicated block Poseidon root mismatch: got %s, want %s",
			gotRoot.Short(), b.NewRoot.Short())
	}
	if err := p.verifyWeakSubjectivityBlockLocked(b.Height, b.NewRoot); err != nil {
		return err
	}

	// Commit atomically.
	if b.ValOutput != nil {
		idx, _ := p.tree.Append(b.ValOutput.Commitment)
		rec := *b.ValOutput
		rec.LeafIndex = idx
		p.appendOutputLocked(rec)
	}
	if b.FounderOutput != nil {
		idx, _ := p.tree.Append(b.FounderOutput.Commitment)
		rec := *b.FounderOutput
		rec.LeafIndex = idx
		p.appendOutputLocked(rec)
	}
	for _, tx := range b.Txs {
		for _, nf := range tx.Nullifiers {
			p.addNullifierLocked(nf)
		}
		for i, cm := range tx.OutCommitments {
			idx, _ := p.tree.Append(cm)
			p.appendOutputLocked(ZKOutputRecord{
				BlockHeight: b.Height,
				LeafIndex:   idx,
				Commitment:  cm,
				Encrypted:   tx.EncryptedNotes[i],
			})
		}
	}
	for _, rel := range b.EscrowReleases {
		idx, _ := p.tree.Append(rel.Commitment)
		rec := *rel
		rec.BlockHeight = b.Height
		rec.LeafIndex = idx
		p.appendOutputLocked(rec)
	}

	p.commitCoinbaseAccrualLocked(b.ProposerPKHash, plan)
	p.height = b.Height
	p.totalMinted += newlyMinted
	p.founderMinted += founderNewly
	p.feeVaultBalance = nextVault
	p.recordAnchorLocked(p.tree.Root())
	p.blocks = append(p.blocks, b)
	p.pruneInMemoryBlocksLocked()
	return nil
}

// Snapshot exports the complete ZKPool state for crash-safe disk persistence.
func (p *ZKPool) Snapshot() *PoolSnapshot {
	p.mu.RLock()
	defer p.mu.RUnlock()

	var nfs []stark.Digest
	var outputs []ZKOutputRecord
	if p.disk != nil {
		nfs = p.disk.AllNullifiers()
		outputs, _ = p.disk.OutputsRange(0, 0)
	} else {
		nfs = make([]stark.Digest, 0, len(p.nullifiers))
		for nf := range p.nullifiers {
			nfs = append(nfs, nf)
		}
		outputs = append([]ZKOutputRecord(nil), p.outputs...)
	}
	anchors := append([]stark.Digest(nil), p.anchorQueue...)
	recent := p.blocks
	if len(recent) > 64 {
		recent = recent[len(recent)-64:]
	}
	blocksCopy := make([]*ZKBlock, len(recent))
	keepUnprunedTail := 8
	for i, blk := range recent {
		if !p.archiveProofs && i < len(recent)-keepUnprunedTail && blk != nil && len(blk.Txs) > 0 {
			pruned, _ := PruneBlockWitnesses(blk)
			blocksCopy[i] = pruned
		} else {
			blocksCopy[i] = blk
		}
	}

	return &PoolSnapshot{
		Height:               p.height,
		StateRoot:            p.tree.Root(),
		TotalMinted:          p.totalMinted,
		FounderMinted:        p.founderMinted,
		FeeVaultBalance:      p.feeVaultBalance,
		PendingValRewards:    p.snapshotPendingValRewardsLocked(),
		PendingFounderReward: p.pendingFounderReward,
		AnchorQueue:          anchors,
		Nullifiers:           nfs,
		Outputs:              outputs,
		RecentBlocks:         blocksCopy,
	}
}

// RestoreFromSnapshot deterministically rebuilds the Poseidon Merkle tree, anchor window,
// and nullifier set from disk, verifying cryptographic root integrity on load.
// It also seamlessly migrates verified legacy v0.6-v0.7 depth-16 snapshots to depth-32
// (4.29B shielded notes) without losing any outputs, nullifiers, or balances.
func RestoreFromSnapshot(policy monetary.Policy, founderAddr *ZKAddress, snap *PoolSnapshot) (*ZKPool, error) {
	if snap == nil {
		return NewZKPool(policy, founderAddr), nil
	}
	p := NewZKPool(policy, founderAddr)
	p.anchorQueue = make([]stark.Digest, 0, AnchorWindow)
	p.anchorSet = make(map[stark.Digest]struct{}, AnchorWindow)

	leaves := make([]stark.Digest, len(snap.Outputs))
	p.outputs = make([]ZKOutputRecord, len(snap.Outputs))
	for i, rec := range snap.Outputs {
		leaves[i] = rec.Commitment
		p.outputs[i] = rec
	}
	p.tree = stark.NewPoseidonTreeFromLeaves(leaves)
	migratedFromLegacyDepth := false
	if p.tree.Root() != snap.StateRoot {
		if p.tree.Size() <= (uint64(1)<<stark.LegacyZKTreeDepth) &&
			p.tree.SubtreeRootAt(stark.LegacyZKTreeDepth) == snap.StateRoot {
			migratedFromLegacyDepth = true
		} else {
			return nil, fmt.Errorf("corrupted disk snapshot: rebuilt root %s != saved root %s",
				p.tree.Root().Short(), snap.StateRoot.Short())
		}
	}
	for _, nf := range snap.Nullifiers {
		p.nullifiers[nf] = struct{}{}
	}
	if !migratedFromLegacyDepth {
		for _, anc := range snap.AnchorQueue {
			p.recordAnchorLocked(anc)
		}
	}
	p.recordAnchorLocked(p.tree.Root())
	p.height = snap.Height
	p.totalMinted = snap.TotalMinted
	p.founderMinted = snap.FounderMinted
	p.feeVaultBalance = snap.FeeVaultBalance
	p.pendingFounderReward = snap.PendingFounderReward
	for _, pr := range snap.PendingValRewards {
		if pr.PendingAtomic > 0 {
			p.pendingValRewards[pr.ValidatorID] = pr.PendingAtomic
		}
		if pr.LastPayoutEpoch > 0 {
			p.lastValPayoutEpoch[pr.ValidatorID] = pr.LastPayoutEpoch
		}
	}
	p.blocks = append([]*ZKBlock(nil), snap.RecentBlocks...)
	return p, nil
}

// ReplaceFromSnapshot atomically verifies and installs a remote PoolSnapshot under lock,
// enabling thread-safe fast-sync when joining a chain whose earliest blocks were pruned.
// Requires valid block continuity, ChainID binding, ML-DSA proposer signature, and a
// valid >= 2/3 stake-weighted ML-DSA-65 Commit QuorumCert over trustedWeights.
func (p *ZKPool) ReplaceFromSnapshot(snap *PoolSnapshot, trustedWeights map[pqcrypto.Hash]uint64) error {
	if snap == nil {
		return errors.New("nil snapshot")
	}
	if len(snap.RecentBlocks) == 0 {
		return errors.New("snapshot missing signed tip block for verification")
	}
	for i, b := range snap.RecentBlocks {
		if err := ValidateZKBlockBasic(b); err != nil {
			return fmt.Errorf("snapshot recent block %d invalid: %w", i, err)
		}
		if i > 0 {
			prev := snap.RecentBlocks[i-1]
			if b.Height != prev.Height+1 || b.ParentRoot != prev.NewRoot {
				return fmt.Errorf("snapshot block continuity broken at #%d", b.Height)
			}
		}
	}
	tip := snap.RecentBlocks[len(snap.RecentBlocks)-1]
	if tip == nil || tip.Height != snap.Height || tip.NewRoot != snap.StateRoot {
		return errors.New("snapshot tip block height/root mismatch")
	}
	if snap.TotalMinted != tip.TotalMinted || snap.FounderMinted != tip.FounderMinted || snap.FeeVaultBalance != tip.FeeVaultBalance {
		return fmt.Errorf("snapshot supply/vault counters mismatch tip block (minted %d!=%d, founder %d!=%d, vault %d!=%d)",
			snap.TotalMinted, tip.TotalMinted, snap.FounderMinted, tip.FounderMinted, snap.FeeVaultBalance, tip.FeeVaultBalance)
	}
	if tip.ProposerSig == nil {
		return errors.New("snapshot tip block missing ML-DSA proposer signature")
	}
	hd := tip.HeaderDigest()
	if err := pqcrypto.VerifyMessage(tip.ProposerSig, pqcrypto.CtxBlockPropose, hd[:]); err != nil {
		return fmt.Errorf("snapshot tip block invalid ML-DSA signature: %w", err)
	}
	if pqcrypto.PubKeyHash(tip.ProposerSig) != tip.ProposerPKHash {
		return errors.New("snapshot tip proposer PK hash mismatch")
	}
	if err := VerifySnapshotTipWeightedQCStrict(tip, trustedWeights, p.StrictChainID()); err != nil {
		return fmt.Errorf("snapshot tip failed weighted quorum cert: %w", err)
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	for _, b := range snap.RecentBlocks {
		if err := p.checkBlockChainIDLocked(b); err != nil {
			return fmt.Errorf("snapshot block #%d ChainID rejected: %w", b.Height, err)
		}
	}
	if snap.Height <= p.height {
		return nil
	}
	if err := p.verifyWeakSubjectivitySnapshotLocked(snap); err != nil {
		return err
	}
	// Never trust unauthenticated snap.AnchorQueue from remote peers: derive anchors solely
	// from the authenticated RecentBlocks chain + verified StateRoot.
	authSnap := *snap
	authSnap.AnchorQueue = nil
	if snap.PendingFounderReward > snap.FounderMinted {
		return fmt.Errorf("snapshot pending founder reward %d exceeds founder_minted %d",
			snap.PendingFounderReward, snap.FounderMinted)
	}
	if p.policy.FounderMaxTotal > 0 && snap.PendingFounderReward > p.policy.FounderMaxTotal {
		return fmt.Errorf("snapshot pending founder reward %d exceeds FounderMaxTotal %d",
			snap.PendingFounderReward, p.policy.FounderMaxTotal)
	}
	seenRewardVal := make(map[pqcrypto.Hash]struct{}, len(snap.PendingValRewards))
	var sumPendingVal uint64
	for _, pr := range snap.PendingValRewards {
		if _, dup := seenRewardVal[pr.ValidatorID]; dup {
			return fmt.Errorf("snapshot contains duplicate pending_val_rewards entry for %s", pr.ValidatorID.Short())
		}
		seenRewardVal[pr.ValidatorID] = struct{}{}
		nextSum, carry := bits.Add64(sumPendingVal, pr.PendingAtomic, 0)
		if carry != 0 {
			return errors.New("snapshot pending_val_rewards overflow")
		}
		sumPendingVal = nextSum
	}
	rebuilt, err := RestoreFromSnapshot(p.policy, p.founderAddr, &authSnap)
	if err != nil {
		return err
	}
	if rebuilt.tree.Root() != snap.StateRoot {
		return errors.New("remote snapshot root does not match current depth-32 Merkle tree")
	}
	if !tip.PendingRewardsRoot.IsZero() || (p.strictChainIDLocked() && p.policy.RewardBatchEpochBlocks > 1) {
		gotPR := rebuilt.pendingRewardsRootLocked()
		if gotPR != tip.PendingRewardsRoot {
			return fmt.Errorf("snapshot pending_rewards_root mismatch: got %s, tip=%s",
				gotPR.Short(), tip.PendingRewardsRoot.Short())
		}
	}
	// Reconstruct AnchorQueue exclusively from authenticated RecentBlocks + rebuilt StateRoot.
	rebuilt.anchorQueue = make([]stark.Digest, 0, AnchorWindow)
	rebuilt.anchorSet = make(map[stark.Digest]struct{}, AnchorWindow)
	if first := snap.RecentBlocks[0]; first != nil && first.ParentRoot != (stark.Digest{}) {
		rebuilt.recordAnchorLocked(first.ParentRoot)
	}
	for _, b := range snap.RecentBlocks {
		if b != nil {
			rebuilt.recordAnchorLocked(b.NewRoot)
		}
	}
	rebuilt.recordAnchorLocked(rebuilt.tree.Root())
	if p.disk != nil {
		if err := p.disk.ResetFromBulk(snap.Outputs, snap.Nullifiers); err != nil {
			return fmt.Errorf("reset disk kv from snapshot: %w", err)
		}
		p.nullifiers = nil
		p.outputs = nil
	} else {
		p.nullifiers = rebuilt.nullifiers
		p.outputs = rebuilt.outputs
	}
	p.tree = rebuilt.tree
	p.anchorQueue = rebuilt.anchorQueue
	p.anchorSet = rebuilt.anchorSet
	p.height = rebuilt.height
	p.totalMinted = rebuilt.totalMinted
	p.founderMinted = rebuilt.founderMinted
	p.feeVaultBalance = rebuilt.feeVaultBalance
	p.pendingValRewards = rebuilt.pendingValRewards
	p.lastValPayoutEpoch = rebuilt.lastValPayoutEpoch
	p.pendingFounderReward = rebuilt.pendingFounderReward
	p.blocks = rebuilt.blocks
	return nil
}

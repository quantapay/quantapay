package zkpool

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha3"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
)

const (
	// SwapEscrowMemoPrefix identifies an on-chain Goldilocks zk-STARK funding output locked
	// inside the unspendable protocol swap escrow vault.
	SwapEscrowMemoPrefix = "QTP_SWAP:"

	SwapReleaseBranchClaim  uint8 = 1
	SwapReleaseBranchRefund uint8 = 2
	SwapReleaseBranchPunish uint8 = 3
)

var (
	swapEscrowOnce     sync.Once
	swapEscrowAddr     *ZKAddress
	swapEscrowDecapKey *mlkem.DecapsulationKey1024
)

func initSwapEscrow() {
	swapEscrowOnce.Do(func() {
		// Deterministic protocol viewing key (ML-KEM-1024) so every consensus validator and full
		// node can audit incoming L1 swap escrow locks without any trusted coordinator, paired
		// with an unspendable nothing-up-my-sleeve OwnerPK whose SpendKey preimage is unknown.
		xof := sha3.NewSHAKE256()
		_, _ = xof.Write([]byte("pqpay.protocol.swap.escrow.mlkem1024.v1"))
		var kemSeed [mlkem.SeedSize]byte
		_, _ = xof.Read(kemSeed[:])
		dk, err := mlkem.NewDecapsulationKey1024(kemSeed[:])
		if err != nil {
			panic("pqpay: failed to derive deterministic swap escrow ML-KEM-1024 key: " + err.Error())
		}
		swapEscrowDecapKey = dk
		ek := dk.EncapsulationKey().Bytes()
		cp := make([]byte, len(ek))
		copy(cp, ek)
		ownerPK := stark.DigestFromBytes(
			"pqpay.protocol.swap.escrow.ownerpk.v1",
			[]byte("unspendable-protocol-swap-escrow"),
		)
		swapEscrowAddr = &ZKAddress{
			OwnerPK:       ownerPK,
			EncapKeyBytes: cp,
		}
	})
}

// SwapEscrowAddress returns the deterministic protocol-locked swap escrow ZKAddress.
func SwapEscrowAddress() *ZKAddress {
	initSwapEscrow()
	cp := make([]byte, len(swapEscrowAddr.EncapKeyBytes))
	copy(cp, swapEscrowAddr.EncapKeyBytes)
	return &ZKAddress{
		OwnerPK:       swapEscrowAddr.OwnerPK,
		EncapKeyBytes: cp,
	}
}

// HashLockToGoldilocksDigest bijectively packs a 256-bit NIST SHA-256 hashLock (or XMR
// Ed25519 claim point P_A) as eight unsigned 32-bit big-endian words (< 2^32 << ModP,
// zero modular reduction collisions) into an 8-element Poseidon-Goldilocks state and
// returns the split-boundary algebraic digest used by L1 shielded escrow predicates.
func HashLockToGoldilocksDigest(hashLock [32]byte) stark.Digest {
	var st [stark.PoseidonWidth]stark.Elem
	for i := 0; i < 8; i++ {
		w := binary.BigEndian.Uint32(hashLock[i*4 : (i+1)*4])
		st[i] = stark.NewElem(uint64(w))
	}
	out := stark.PoseidonPermute(st)
	return stark.Digest{out[0], out[1], out[2], out[3]}
}

// FormatSwapEscrowMemo constructs a compact 73-byte canonical memo cryptographically binding
// an L1 swap escrow funding note to its swapID, native Go/VM predicateHash, Split-Boundary
// 8x32-bit Poseidon hashLock commitment, target/refund shielded addresses, exact QTP amount,
// and relative timelock lengths (all known deterministically before mining).
func FormatSwapEscrowMemo(
	swapID pqcrypto.Hash,
	predicateHash pqcrypto.Hash,
	hashLockDigest stark.Digest,
	recipientAddr string,
	refundAddr string,
	amountAtomic uint64,
	refundBlocks uint64,
	punishBlocks uint64,
) []byte {
	var numBuf [24]byte
	binary.LittleEndian.PutUint64(numBuf[0:8], amountAtomic)
	binary.LittleEndian.PutUint64(numBuf[8:16], refundBlocks)
	binary.LittleEndian.PutUint64(numBuf[16:24], punishBlocks)
	hlb := hashLockDigest.Bytes()
	bind := pqcrypto.HashDomain(
		"pqpay.swap.escrow.bind.v1",
		swapID[:],
		predicateHash[:],
		hlb[:],
		[]byte(recipientAddr),
		[]byte{0},
		[]byte(refundAddr),
		numBuf[:],
	)
	return []byte(SwapEscrowMemoPrefix + bind.Hex())
}

// CreateSwapFundingTx builds a full 128-bit Goldilocks zk-STARK transaction locking `amountAtomic`
// QTP into SwapEscrowAddress() with the deterministic split-boundary escrow memo.
func CreateSwapFundingTx(
	w *ZKWallet,
	pool *ZKPool,
	memo []byte,
	amountAtomic uint64,
	fee uint64,
) (*ZKTransaction, error) {
	if w == nil || pool == nil {
		return nil, errors.New("wallet and pool required")
	}
	if amountAtomic == 0 {
		return nil, errors.New("positive swap escrow amount required")
	}
	if len(memo) == 0 || len(memo) > pqcrypto.MaxMemoSize {
		return nil, fmt.Errorf("invalid swap escrow memo length: %d", len(memo))
	}
	return w.CreateZKPayment(pool, SwapEscrowAddress(), amountAtomic, fee, memo)
}

// VerifySwapFundingTx cryptographically verifies that `tx` is either already committed on-chain
// in `pool`, included in `blockTxs` (already STARK-verified same-block atomic lock), or (only when
// allowMempool=true during RPC/P2P admission) passes live VerifyZKTransaction, and locks exact
// `wantAmount` atomic QTP to SwapEscrowAddress() with exact `wantMemo`.
func VerifySwapFundingTx(
	pool *ZKPool,
	blockTxs []*ZKTransaction,
	tx *ZKTransaction,
	wantMemo []byte,
	wantAmount uint64,
	allowMempool bool,
) (lockedAtomic uint64, txHash pqcrypto.Hash, err error) {
	lockedAtomic, txHash, _, err = VerifySwapFundingTxWithCommitments(pool, blockTxs, tx, wantMemo, wantAmount, allowMempool)
	return lockedAtomic, txHash, err
}

// VerifySwapFundingTxWithCommitments matches VerifySwapFundingTx and also returns the exact
// verified escrow output commitments so registries can permanently guard against replay even
// after settled swap metadata is pruned.
func VerifySwapFundingTxWithCommitments(
	pool *ZKPool,
	blockTxs []*ZKTransaction,
	tx *ZKTransaction,
	wantMemo []byte,
	wantAmount uint64,
	allowMempool bool,
) (lockedAtomic uint64, txHash pqcrypto.Hash, escrowCms []stark.Digest, err error) {
	if pool == nil || tx == nil {
		return 0, pqcrypto.Hash{}, nil, errors.New("pool and funding_tx required")
	}
	if wantAmount == 0 {
		return 0, pqcrypto.Hash{}, nil, errors.New("wantAmount must be positive")
	}
	sigHash := pqcrypto.Hash(tx.SigHash())

	committedOnChain := pool.IsZKTransactionCommitted(tx)
	inBlock := false
	for _, btx := range blockTxs {
		if btx != nil && pqcrypto.Hash(btx.SigHash()) == sigHash {
			inBlock = true
			break
		}
	}

	if committedOnChain && !inBlock {
		// Prevent FundingTx malleability (mutating Fee/AnchorRoots/change outputs to forge a fresh
		// SigHash while reusing already-mined nullifiers & escrow commitment): always verify the
		// STARK proof bound to tx.SigHash() unless this exact tx was already verified in blockTxs.
		if err := pool.VerifyZKTransactionProof(tx); err != nil {
			return 0, pqcrypto.Hash{}, nil, fmt.Errorf("committed funding_tx zk-STARK proof verification failed: %w", err)
		}
	} else if !committedOnChain && !inBlock {
		if !allowMempool {
			return 0, pqcrypto.Hash{}, nil, errors.New("swap funding_tx must be committed on-chain or included in the same verified block")
		}
		if err := pool.VerifyZKTransaction(tx); err != nil {
			return 0, pqcrypto.Hash{}, nil, fmt.Errorf("funding_tx zk-STARK verification failed: %w", err)
		}
	}

	if len(tx.OutCommitments) != len(tx.EncryptedNotes) || len(tx.OutCommitments) == 0 {
		return 0, pqcrypto.Hash{}, nil, errors.New("funding_tx has malformed outputs")
	}

	initSwapEscrow()
	var totalLocked uint64
	for i, enc := range tx.EncryptedNotes {
		if enc == nil || enc.KEMAlg != pqcrypto.KEMAlgMLKEM1024 || len(enc.KEMCiphertext) != mlkem.CiphertextSize1024 {
			continue
		}
		sharedSecret, derr := swapEscrowDecapKey.Decapsulate(enc.KEMCiphertext)
		if derr != nil {
			continue
		}
		if pqcrypto.ComputeViewTag(sharedSecret) != enc.ViewTag {
			continue
		}
		aeadKey, kerr := hkdf.Key(sha3.New256, sharedSecret, enc.KEMCiphertext, "pqpay.zknote.aead.v2", 32)
		if kerr != nil {
			continue
		}
		blk, cerr := aes.NewCipher(aeadKey)
		if cerr != nil {
			continue
		}
		gcm, gerr := cipher.NewGCM(blk)
		if gerr != nil {
			continue
		}
		cmBytes := tx.OutCommitments[i].Bytes()
		aad := append(cmBytes[:], enc.KEMCiphertext...)
		plain, oerr := gcm.Open(nil, enc.Nonce[:], enc.Ciphertext, aad)
		if oerr != nil || len(plain) < 26 {
			continue
		}
		val := binary.LittleEndian.Uint64(plain[0:8])
		b0 := binary.LittleEndian.Uint64(plain[8:16])
		b1 := binary.LittleEndian.Uint64(plain[16:24])
		if b0 >= stark.ModP || b1 >= stark.ModP {
			continue
		}
		memoLen := int(binary.LittleEndian.Uint16(plain[24:26]))
		if len(plain) != 26+memoLen || memoLen > pqcrypto.MaxMemoSize {
			continue
		}
		memo := plain[26:]
		blinding := [2]stark.Elem{stark.Elem(b0), stark.Elem(b1)}
		recomputed := stark.PoseidonNoteCommitment(stark.NewElem(val), stark.Zero, blinding, swapEscrowAddr.OwnerPK)
		recB := recomputed.Bytes()
		if subtle.ConstantTimeCompare(recB[:], cmBytes[:]) != 1 {
			continue
		}
		if subtle.ConstantTimeCompare(memo, wantMemo) != 1 {
			continue
		}
		if totalLocked+val < totalLocked {
			return 0, pqcrypto.Hash{}, nil, errors.New("swap funding_tx amount overflow")
		}
		totalLocked += val
		escrowCms = append(escrowCms, tx.OutCommitments[i])
	}

	if totalLocked == 0 {
		return 0, pqcrypto.Hash{}, nil, errors.New("funding_tx does not lock any valid note into protocol swap escrow for this swap")
	}
	if totalLocked != wantAmount {
		return 0, pqcrypto.Hash{}, nil, fmt.Errorf("funding_tx locked %d atomic units, want exact %d", totalLocked, wantAmount)
	}
	return totalLocked, sigHash, escrowCms, nil
}

// DeterministicSwapReleaseBlinding derives canonical Poseidon note blinding factors for an
// L1 swap escrow settlement output at (height, parentRoot, swapID, branch) so every node verifies
// exact Poseidon commitment conservation with zero hidden inflation.
func DeterministicSwapReleaseBlinding(height uint64, parentRoot stark.Digest, swapID pqcrypto.Hash, branch uint8) [2]stark.Elem {
	var hbuf [9]byte
	binary.LittleEndian.PutUint64(hbuf[0:8], height)
	hbuf[8] = branch
	pr := parentRoot.Bytes()
	xof := sha3.NewSHAKE256()
	_, _ = xof.Write([]byte("pqpay.swap.release.blinding.v1"))
	_, _ = xof.Write(hbuf[:])
	_, _ = xof.Write(pr[:])
	_, _ = xof.Write(swapID[:])
	var out [2]stark.Elem
	var buf [8]byte
	for i := 0; i < 2; i++ {
		for {
			_, _ = xof.Read(buf[:])
			v := binary.LittleEndian.Uint64(buf[:])
			if v < stark.ModP {
				out[i] = stark.Elem(v)
				break
			}
		}
	}
	return out
}

// BuildSwapEscrowReleaseNote creates the deterministic zero-inflation shielded payout output
// releasing previously locked escrow funds to targetAddr on Claim, Refund, or Punish.
func BuildSwapEscrowReleaseNote(
	height uint64,
	parentRoot stark.Digest,
	swapID pqcrypto.Hash,
	branch uint8,
	targetAddr *ZKAddress,
	amountAtomic uint64,
) (*ZKOutputRecord, error) {
	if targetAddr == nil {
		return nil, errors.New("nil release target ZKAddress")
	}
	if amountAtomic == 0 || amountAtomic > stark.MaxShieldedValue {
		return nil, fmt.Errorf("invalid swap release amount %d", amountAtomic)
	}
	var prefix string
	switch branch {
	case SwapReleaseBranchClaim:
		prefix = "zk-swap-claim:"
	case SwapReleaseBranchRefund:
		prefix = "zk-swap-refund:"
	case SwapReleaseBranchPunish:
		prefix = "zk-swap-punish:"
	default:
		return nil, fmt.Errorf("unknown swap release branch %d", branch)
	}
	blinding := DeterministicSwapReleaseBlinding(height, parentRoot, swapID, branch)
	memo := []byte(prefix + swapID.Short())
	cm, enc, err := SealZKNoteWithBlinding(targetAddr, amountAtomic, blinding, memo)
	if err != nil {
		return nil, fmt.Errorf("seal swap release note: %w", err)
	}
	return &ZKOutputRecord{
		BlockHeight: height,
		Commitment:  cm,
		Encrypted:   enc,
	}, nil
}

// MatchEscrowReleaseRecord verifies that a received block's EscrowReleases entry matches the
// locally derived deterministic Poseidon Commitment, BlockHeight, and ML-KEM-1024 ciphertext format.
func MatchEscrowReleaseRecord(got, want *ZKOutputRecord) error {
	if got == nil || want == nil {
		return errors.New("nil escrow release output record")
	}
	if got.BlockHeight != want.BlockHeight {
		return fmt.Errorf("escrow release block height mismatch: got %d, want %d", got.BlockHeight, want.BlockHeight)
	}
	if got.Commitment != want.Commitment {
		return fmt.Errorf("escrow release commitment mismatch: got %s, want %s", got.Commitment.Short(), want.Commitment.Short())
	}
	enc := got.Encrypted
	if enc == nil || enc.KEMAlg != pqcrypto.KEMAlgMLKEM1024 || len(enc.KEMCiphertext) != mlkem.CiphertextSize1024 || len(enc.Ciphertext) < 26+16 {
		return errors.New("malformed ML-KEM-1024 encrypted escrow release note")
	}
	return nil
}

// RecoverDeterministicNote cryptographically recovers a deterministic shielded note (e.g. a swap
// escrow release whose ML-KEM-1024 ciphertext triggered FIPS 203 implicit rejection due to a
// Byzantine block proposer) by recomputing its Poseidon commitment directly from (amount, blinding)
// and matching it against the committed pool leaf. Zero privacy loss, zero consensus change.
func (w *ZKWallet) RecoverDeterministicNote(
	pool *ZKPool,
	expectedHeight uint64,
	amountAtomic uint64,
	blinding [2]stark.Elem,
	memo []byte,
) (*ZKNote, error) {
	if w == nil || pool == nil {
		return nil, errors.New("wallet and pool required")
	}
	if amountAtomic == 0 || amountAtomic > stark.MaxShieldedValue {
		return nil, fmt.Errorf("invalid deterministic note amount %d", amountAtomic)
	}
	if blinding[0] >= stark.Elem(stark.ModP) || blinding[1] >= stark.Elem(stark.ModP) {
		return nil, errors.New("non-canonical Goldilocks blinding factor")
	}
	cm := stark.PoseidonNoteCommitment(stark.NewElem(amountAtomic), stark.Zero, blinding, w.ownerPK)
	rec, ok := pool.FindOutputByCommitment(cm)
	if !ok {
		return nil, errors.New("deterministic note commitment not found in shielded pool")
	}
	if expectedHeight > 0 && rec.BlockHeight != expectedHeight {
		return nil, fmt.Errorf("deterministic note block height mismatch: got %d, want %d", rec.BlockHeight, expectedHeight)
	}
	nf := stark.PoseidonNullifier(w.spendKey, cm, rec.LeafIndex)
	note := &ZKNote{
		LeafIndex:  rec.LeafIndex,
		Commitment: cm,
		Nullifier:  nf,
		Value:      amountAtomic,
		Blinding:   blinding,
		Memo:       append([]byte(nil), memo...),
		Spent:      pool.HasNullifier(nf),
	}

	w.mu.Lock()
	if existing, exists := w.notes[nf]; exists {
		if note.Spent && !existing.Spent {
			existing.Spent = true
		}
		cp := *existing
		w.mu.Unlock()
		return &cp, nil
	}
	w.notes[nf] = note
	cp := *note
	w.mu.Unlock()
	return &cp, nil
}

// RecoverSwapEscrowReleaseNote recovers an L1 swap escrow payout note for Claim, Refund, or Punish
// directly from deterministic on-chain consensus parameters even if a malicious block proposer
// supplied a corrupted ML-KEM-1024 ciphertext triggering FIPS 203 implicit rejection.
func RecoverSwapEscrowReleaseNote(
	w *ZKWallet,
	pool *ZKPool,
	height uint64,
	parentRoot stark.Digest,
	swapID pqcrypto.Hash,
	branch uint8,
	amountAtomic uint64,
) (*ZKNote, error) {
	var prefix string
	switch branch {
	case SwapReleaseBranchClaim:
		prefix = "zk-swap-claim:"
	case SwapReleaseBranchRefund:
		prefix = "zk-swap-refund:"
	case SwapReleaseBranchPunish:
		prefix = "zk-swap-punish:"
	default:
		return nil, fmt.Errorf("unknown swap release branch %d", branch)
	}
	blinding := DeterministicSwapReleaseBlinding(height, parentRoot, swapID, branch)
	memo := []byte(prefix + swapID.Short())
	return w.RecoverDeterministicNote(pool, height, amountAtomic, blinding, memo)
}

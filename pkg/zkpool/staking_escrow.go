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

// BondMemoPrefix binds an on-chain Goldilocks zk-STARK staking bond transaction
// cryptographically to a specific ML-DSA-65 validator identity.
const (
	BondMemoPrefix     = "QTP_BOND:"
	DelegateMemoPrefix = "QTP_DEL:"
)

var (
	stakingEscrowOnce     sync.Once
	stakingEscrowAddr     *ZKAddress
	stakingEscrowDecapKey *mlkem.DecapsulationKey1024
)

func initStakingEscrow() {
	stakingEscrowOnce.Do(func() {
		// Deterministic protocol viewing key (ML-KEM-1024) so every node can audit
		// incoming validator stake bonds without needing a trusted party, paired with
		// a nothing-up-my-sleeve OwnerPK whose SpendKey preimage is cryptographically unknown
		// (preimage-resistant Poseidon / SHA3 domain hash), ensuring bonded QTP cannot be
		// unilaterally spent back out while locked.
		xof := sha3.NewSHAKE256()
		_, _ = xof.Write([]byte("pqpay.protocol.staking.escrow.mlkem1024.v1"))
		var kemSeed [mlkem.SeedSize]byte
		_, _ = xof.Read(kemSeed[:])
		dk, err := mlkem.NewDecapsulationKey1024(kemSeed[:])
		if err != nil {
			panic("pqpay: failed to derive deterministic staking escrow ML-KEM-1024 key: " + err.Error())
		}
		stakingEscrowDecapKey = dk
		ek := dk.EncapsulationKey().Bytes()
		cp := make([]byte, len(ek))
		copy(cp, ek)
		ownerPK := stark.DigestFromBytes(
			"pqpay.protocol.staking.escrow.ownerpk.v1",
			[]byte("unspendable-protocol-bond-vault"),
		)
		stakingEscrowAddr = &ZKAddress{
			OwnerPK:       ownerPK,
			EncapKeyBytes: cp,
		}
	})
}

// StakingEscrowAddress returns the deterministic protocol-locked staking escrow ZKAddress.
func StakingEscrowAddress() *ZKAddress {
	initStakingEscrow()
	cp := make([]byte, len(stakingEscrowAddr.EncapKeyBytes))
	copy(cp, stakingEscrowAddr.EncapKeyBytes)
	return &ZKAddress{
		OwnerPK:       stakingEscrowAddr.OwnerPK,
		EncapKeyBytes: cp,
	}
}

// FormatBondMemo constructs the canonical bond memo binding a shielded bond output to validatorID.
func FormatBondMemo(validatorID pqcrypto.Hash) []byte {
	return []byte(BondMemoPrefix + validatorID.Hex())
}

// FormatDelegationMemo constructs a compact 72-byte canonical memo cryptographically binding
// an on-chain delegation bond output to both (validatorID, delegatorPKHash) well within MaxMemoSize.
func FormatDelegationMemo(validatorID, delegatorPKHash pqcrypto.Hash) []byte {
	bind := pqcrypto.HashDomain("pqpay.delegate.bind.v1", validatorID[:], delegatorPKHash[:])
	return []byte(DelegateMemoPrefix + bind.Hex())
}

// CreateStakingBondTx builds a full Goldilocks zk-STARK transaction locking `stakeAtomic` QTP
// into the protocol's unspendable staking escrow, bound to `validatorID`.
func CreateStakingBondTx(
	w *ZKWallet,
	pool *ZKPool,
	validatorID pqcrypto.Hash,
	stakeAtomic uint64,
	fee uint64,
) (*ZKTransaction, error) {
	if w == nil || pool == nil {
		return nil, errors.New("wallet and pool required")
	}
	if validatorID.IsZero() {
		return nil, errors.New("validator_id required")
	}
	if stakeAtomic == 0 {
		return nil, errors.New("positive stake amount required")
	}
	return w.CreateZKPayment(pool, StakingEscrowAddress(), stakeAtomic, fee, FormatBondMemo(validatorID))
}

// CreateDelegationBondTx builds a full Goldilocks zk-STARK transaction locking `amountAtomic` QTP
// into the protocol staking escrow, bound to `(validatorID, delegatorPKHash)`.
func CreateDelegationBondTx(
	w *ZKWallet,
	pool *ZKPool,
	validatorID pqcrypto.Hash,
	delegatorPKHash pqcrypto.Hash,
	amountAtomic uint64,
	fee uint64,
) (*ZKTransaction, error) {
	if w == nil || pool == nil {
		return nil, errors.New("wallet and pool required")
	}
	if validatorID.IsZero() || delegatorPKHash.IsZero() {
		return nil, errors.New("validator_id and delegator_pk_hash required")
	}
	if amountAtomic == 0 {
		return nil, errors.New("positive delegation amount required")
	}
	return w.CreateZKPayment(pool, StakingEscrowAddress(), amountAtomic, fee, FormatDelegationMemo(validatorID, delegatorPKHash))
}

// VerifyStakingBondTx cryptographically verifies that `tx` is a valid Goldilocks zk-STARK
// transaction against `pool` (valid Merkle anchor, unspent nullifiers, value conservation)
// that locks at least `minStake` atomic units into the protocol's StakingEscrowAddress with
// memo `QTP_BOND:<validatorID>`.
func VerifyStakingBondTx(
	pool *ZKPool,
	tx *ZKTransaction,
	validatorID pqcrypto.Hash,
	minStake uint64,
) (bondedAtomic uint64, txHash pqcrypto.Hash, err error) {
	if validatorID.IsZero() {
		return 0, pqcrypto.Hash{}, errors.New("validator_id required")
	}
	return verifyEscrowMemoTx(pool, tx, FormatBondMemo(validatorID), minStake, "validator_id", false)
}

// VerifyStakingBondTxCommitted verifies a staking BondTx that may either still be unspent in
// mempool OR already committed on-chain in `pool` (used during consensus block StateOp apply & WAL replay).
func VerifyStakingBondTxCommitted(
	pool *ZKPool,
	tx *ZKTransaction,
	validatorID pqcrypto.Hash,
	minStake uint64,
) (bondedAtomic uint64, txHash pqcrypto.Hash, err error) {
	if validatorID.IsZero() {
		return 0, pqcrypto.Hash{}, errors.New("validator_id required")
	}
	return verifyEscrowMemoTx(pool, tx, FormatBondMemo(validatorID), minStake, "validator_id", true)
}

// VerifyDelegationBondTx cryptographically verifies a Goldilocks zk-STARK delegation bond tx
// locking at least `minAmount` atomic units into protocol staking escrow for `(validatorID, delegatorPKHash)`.
func VerifyDelegationBondTx(
	pool *ZKPool,
	tx *ZKTransaction,
	validatorID pqcrypto.Hash,
	delegatorPKHash pqcrypto.Hash,
	minAmount uint64,
) (bondedAtomic uint64, txHash pqcrypto.Hash, err error) {
	if validatorID.IsZero() || delegatorPKHash.IsZero() {
		return 0, pqcrypto.Hash{}, errors.New("validator_id and delegator_pk_hash required")
	}
	return verifyEscrowMemoTx(pool, tx, FormatDelegationMemo(validatorID, delegatorPKHash), minAmount, "delegation", false)
}

// VerifyDelegationBondTxCommitted verifies a delegation BondTx that may either be unspent OR
// already committed on-chain in `pool` (used during consensus block StateOp apply & WAL replay).
func VerifyDelegationBondTxCommitted(
	pool *ZKPool,
	tx *ZKTransaction,
	validatorID pqcrypto.Hash,
	delegatorPKHash pqcrypto.Hash,
	minAmount uint64,
) (bondedAtomic uint64, txHash pqcrypto.Hash, err error) {
	if validatorID.IsZero() || delegatorPKHash.IsZero() {
		return 0, pqcrypto.Hash{}, errors.New("validator_id and delegator_pk_hash required")
	}
	return verifyEscrowMemoTx(pool, tx, FormatDelegationMemo(validatorID, delegatorPKHash), minAmount, "delegation", true)
}

func verifyEscrowMemoTx(
	pool *ZKPool,
	tx *ZKTransaction,
	wantMemo []byte,
	minAmount uint64,
	label string,
	allowCommitted bool,
) (bondedAtomic uint64, txHash pqcrypto.Hash, err error) {
	if pool == nil || tx == nil {
		return 0, pqcrypto.Hash{}, errors.New("pool and bond_tx required")
	}
	if err := pool.VerifyZKTransaction(tx); err != nil {
		confirmedOnChain := false
		if allowCommitted && len(tx.Nullifiers) > 0 && len(tx.OutCommitments) > 0 {
			allSpent := true
			for _, nf := range tx.Nullifiers {
				if !pool.HasNullifier(nf) {
					allSpent = false
					break
				}
			}
			allCommitted := allSpent
			if allCommitted {
				for _, cm := range tx.OutCommitments {
					if _, ok := pool.FindOutputByCommitment(cm); !ok {
						allCommitted = false
						break
					}
				}
			}
			confirmedOnChain = allCommitted
		}
		if !confirmedOnChain {
			return 0, pqcrypto.Hash{}, fmt.Errorf("bond_tx zk-STARK verification failed: %w", err)
		}
	}
	if len(tx.OutCommitments) != len(tx.EncryptedNotes) || len(tx.OutCommitments) == 0 {
		return 0, pqcrypto.Hash{}, errors.New("bond_tx has malformed outputs")
	}

	initStakingEscrow()
	var totalBonded uint64

	for i, enc := range tx.EncryptedNotes {
		if enc == nil || enc.KEMAlg != pqcrypto.KEMAlgMLKEM1024 || len(enc.KEMCiphertext) != mlkem.CiphertextSize1024 {
			continue
		}
		sharedSecret, derr := stakingEscrowDecapKey.Decapsulate(enc.KEMCiphertext)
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
		recomputed := stark.PoseidonNoteCommitment(stark.NewElem(val), stark.Zero, blinding, stakingEscrowAddr.OwnerPK)
		recB := recomputed.Bytes()
		if subtle.ConstantTimeCompare(recB[:], cmBytes[:]) != 1 {
			continue
		}
		if subtle.ConstantTimeCompare(memo, wantMemo) != 1 {
			continue
		}
		if totalBonded+val < totalBonded {
			return 0, pqcrypto.Hash{}, errors.New("bond_tx amount overflow")
		}
		totalBonded += val
	}

	if totalBonded == 0 {
		return 0, pqcrypto.Hash{}, fmt.Errorf("bond_tx does not contain any valid output locked to protocol staking escrow for this %s", label)
	}
	if totalBonded < minAmount {
		return 0, pqcrypto.Hash{}, fmt.Errorf("bond_tx locked %d atomic units, below required %d", totalBonded, minAmount)
	}
	return totalBonded, pqcrypto.Hash(tx.SigHash()), nil
}

// VerifyHandleFeeTx verifies a shielded ZKTransaction whose tx.Fee pays at least minFee atomic
// units (routed natively into the zero-inflation Fee Smoothing Vault via ZKBlock.TotalFees)
// for Mainnet @handle anti-squatting registration or renewal.
func VerifyHandleFeeTx(pool *ZKPool, tx *ZKTransaction, minFee uint64, allowCommitted bool) (pqcrypto.Hash, error) {
	if pool == nil || tx == nil {
		return pqcrypto.Hash{}, errors.New("pool and fee_tx required")
	}
	if tx.Fee < minFee {
		return pqcrypto.Hash{}, fmt.Errorf("handle fee_tx fee %d below required %d atomic units", tx.Fee, minFee)
	}
	if err := pool.VerifyZKTransaction(tx); err != nil {
		confirmedOnChain := false
		if allowCommitted && len(tx.Nullifiers) > 0 && len(tx.OutCommitments) > 0 {
			allSpent := true
			for _, nf := range tx.Nullifiers {
				if !pool.HasNullifier(nf) {
					allSpent = false
					break
				}
			}
			allCommitted := allSpent
			if allCommitted {
				for _, cm := range tx.OutCommitments {
					if _, ok := pool.FindOutputByCommitment(cm); !ok {
						allCommitted = false
						break
					}
				}
			}
			confirmedOnChain = allCommitted
		}
		if !confirmedOnChain {
			return pqcrypto.Hash{}, fmt.Errorf("handle fee_tx zk-STARK verification failed: %w", err)
		}
	}
	return pqcrypto.Hash(tx.SigHash()), nil
}

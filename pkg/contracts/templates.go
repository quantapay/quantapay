package contracts

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"pqpay/pkg/pqcrypto"
)

// Builder ergonomically assembles verified Note-Predicate bytecode programs.
type Builder struct {
	buf bytes.Buffer
}

// NewBuilder returns a new bytecode builder.
func NewBuilder() *Builder {
	return &Builder{}
}

func (b *Builder) Op(op OpCode) *Builder {
	b.buf.WriteByte(byte(op))
	return b
}

func (b *Builder) PushBytes(data []byte) *Builder {
	b.buf.WriteByte(byte(OpPushBytes))
	var lenBuf [2]byte
	binary.LittleEndian.PutUint16(lenBuf[:], uint16(len(data)))
	b.buf.Write(lenBuf[:])
	b.buf.Write(data)
	return b
}

func (b *Builder) PushHash(h pqcrypto.Hash) *Builder {
	return b.PushBytes(h[:])
}

func (b *Builder) PushU64(v uint64) *Builder {
	b.buf.WriteByte(byte(OpPushU64))
	var buf [8]byte
	binary.LittleEndian.PutUint64(buf[:], v)
	b.buf.Write(buf[:])
	return b
}

func (b *Builder) PushWitness(idx uint16) *Builder {
	b.buf.WriteByte(byte(OpPushWitness))
	var buf [2]byte
	binary.LittleEndian.PutUint16(buf[:], idx)
	b.buf.Write(buf[:])
	return b
}

func (b *Builder) Program() *Program {
	code := make([]byte, b.buf.Len())
	copy(code, b.buf.Bytes())
	return &Program{
		Version:  1,
		Bytecode: code,
	}
}

// HashLock computes the canonical SHA3-256 lock digest for an HTLC preimage.
func HashLock(preimage []byte) pqcrypto.Hash {
	return pqcrypto.HashDomain("pqpay.htlc.sha3.v1", preimage)
}

// CrossChainHashLock computes the standard NIST SHA-256 digest of preimage,
// byte-for-byte identical to Solidity sha256(abi.encodePacked(preimage)) on
// Ethereum/Base/Arbitrum/Polygon, Bitcoin OP_SHA256, and Solana hash().
func CrossChainHashLock(preimage []byte) pqcrypto.Hash {
	return pqcrypto.Hash(sha256.Sum256(preimage))
}

// NewCrossChainHTLCPredicate constructs a trustless QTP <-> EVM (USDC/USDT) HTLC
// verified by OpSHA256 + ML-DSA-87 so the exact same 32-byte preimage unlocks both
// QuantaPay and QuantaPayHTLC.sol on Ethereum/Base/Arbitrum/Polygon:
//   - Witness.StackItems[0] == [1] (Claim branch):
//     Witness.StackItems[1] = 32-byte preimage with SHA-256(preimage) == hashLock,
//     Witness.Signatures[0] = recipientPKHash ML-DSA-87 signature.
//   - Witness.StackItems[0] == [0] (Refund branch):
//     BlockHeight >= refundHeight AND Witness.Signatures[0] = refundPKHash ML-DSA-87 signature.
func NewCrossChainHTLCPredicate(hashLock, recipientPKHash, refundPKHash pqcrypto.Hash, refundHeight uint64) *Program {
	return NewBuilder().
		PushWitness(0).
		Op(OpIf).
		PushWitness(1).
		Op(OpSHA256).
		PushHash(hashLock).
		Op(OpEqualVerify).
		PushU64(0).
		PushHash(recipientPKHash).
		Op(OpCheckSigMLDSA).
		Op(OpElse).
		PushU64(refundHeight).
		Op(OpCheckHeightGTE).
		Op(OpVerify).
		PushU64(0).
		PushHash(refundPKHash).
		Op(OpCheckSigMLDSA).
		Op(OpEndIf).
		Program()
}

// NewXMREd25519SwapPredicate constructs QuantaPay's trustless QTP <-> Monero (XMR)
// 3-branch split-key atomic swap contract (COMIT / EigenWallet Cancel-Refund-Punish model)
// verified natively by OpEd25519PubCheck + ML-DSA-87:
//   - Claim branch (Witness.StackItems = [[1], s_A]):
//     Reveals Monero spend-key share s_A with s_A*B == xmrClaimPub (P_A) + recipient ML-DSA-87 sig.
//     Initiator combines (s_A + s_B mod L) to sweep the locked XMR!
//   - Refund-Reveal branch (Witness.StackItems = [[0], [1], s_B], BlockHeight >= refundHeight):
//     Initiator reclaims QTP ONLY by revealing s_B with s_B*B == xmrRefundPub (P_B) + initiator ML-DSA-87 sig.
//     XMR holder combines (s_A + s_B mod L) to recover 100% of their XMR!
//   - Punish branch (Witness.StackItems = [[0], [0]], BlockHeight >= punishHeight):
//     If initiator refuses to reveal s_B past punishHeight (> refundHeight), recipient seizes the QTP!
func NewXMREd25519SwapPredicate(
	xmrClaimPub, xmrRefundPub, recipientPKHash, initiatorPKHash pqcrypto.Hash,
	refundHeight, punishHeight uint64,
) *Program {
	return NewBuilder().
		PushWitness(0).
		Op(OpIf).
		PushWitness(1).
		Op(OpEd25519PubCheck).
		PushHash(xmrClaimPub).
		Op(OpEqualVerify).
		PushU64(0).
		PushHash(recipientPKHash).
		Op(OpCheckSigMLDSA).
		Op(OpElse).
		PushWitness(1).
		Op(OpIf).
		PushU64(refundHeight).
		Op(OpCheckHeightGTE).
		Op(OpVerify).
		PushWitness(2).
		Op(OpEd25519PubCheck).
		PushHash(xmrRefundPub).
		Op(OpEqualVerify).
		PushU64(0).
		PushHash(initiatorPKHash).
		Op(OpCheckSigMLDSA).
		Op(OpElse).
		PushU64(punishHeight).
		Op(OpCheckHeightGTE).
		Op(OpVerify).
		PushU64(0).
		PushHash(recipientPKHash).
		Op(OpCheckSigMLDSA).
		Op(OpEndIf).
		Op(OpEndIf).
		Program()
}

// NewTimelockPredicate locks a shielded note until BlockHeight >= unlockHeight,
// after which ownerPKHash can spend it with a valid ML-DSA-87 signature (Witness.Signatures[0]).
func NewTimelockPredicate(ownerPKHash pqcrypto.Hash, unlockHeight uint64) *Program {
	return NewBuilder().
		PushU64(unlockHeight).
		Op(OpCheckHeightGTE).
		Op(OpVerify).
		PushU64(0).
		PushHash(ownerPKHash).
		Op(OpCheckSigMLDSA).
		Program()
}

// NewMultiSigPredicate creates a post-quantum M-of-N ML-DSA-87 threshold contract
// (e.g. 2-of-3 DAO treasury or shared company wallet).
func NewMultiSigPredicate(thresholdM uint64, signerPKHashes []pqcrypto.Hash) (*Program, error) {
	n := uint64(len(signerPKHashes))
	if thresholdM == 0 || n == 0 || thresholdM > n || n > 16 {
		return nil, errors.New("invalid M-of-N multisig parameters")
	}
	b := NewBuilder()
	for _, h := range signerPKHashes {
		b.PushHash(h)
	}
	b.PushU64(n).
		PushU64(thresholdM).
		Op(OpCheckMultiSig)
	return b.Program(), nil
}

// NewHTLCPredicate constructs a Post-Quantum Hashed Time-Lock Contract for trustless
// private atomic swaps across assets or chains:
//   - Witness.StackItems[0] == [1] (Claim branch):
//     Witness.StackItems[1] = preimage with HashLock(preimage) == hashLock,
//     Witness.Signatures[0] = recipient ML-DSA-87 signature.
//   - Witness.StackItems[0] == [0] (Refund branch):
//     BlockHeight >= refundHeight AND Witness.Signatures[0] = refundPKHash ML-DSA-87 signature.
func NewHTLCPredicate(hashLock, recipientPKHash, refundPKHash pqcrypto.Hash, refundHeight uint64) *Program {
	return NewBuilder().
		PushWitness(0). // Branch selector: non-zero => claim, zero => refund
		Op(OpIf).
		PushWitness(1). // Secret preimage
		Op(OpSHA3).
		PushHash(hashLock).
		Op(OpEqualVerify).
		PushU64(0).
		PushHash(recipientPKHash).
		Op(OpCheckSigMLDSA).
		Op(OpElse).
		PushU64(refundHeight).
		Op(OpCheckHeightGTE).
		Op(OpVerify).
		PushU64(0).
		PushHash(refundPKHash).
		Op(OpCheckSigMLDSA).
		Op(OpEndIf).
		Program()
}

// NewEscrowPredicate builds a 3-party private marketplace escrow contract:
//   - Witness.StackItems[0] == [1] (Settlement branch): any 2-of-3 ML-DSA-87 signatures
//     from {buyer, seller, arbiter} settle the trade (happy path or arbitration).
//   - Witness.StackItems[0] == [0] (Timeout refund branch): if unsettled by refundHeight,
//     buyer can reclaim funds with their ML-DSA-87 signature.
func NewEscrowPredicate(buyerPKHash, sellerPKHash, arbiterPKHash pqcrypto.Hash, refundHeight uint64) *Program {
	return NewBuilder().
		PushWitness(0).
		Op(OpIf).
		PushHash(buyerPKHash).
		PushHash(sellerPKHash).
		PushHash(arbiterPKHash).
		PushU64(3).
		PushU64(2).
		Op(OpCheckMultiSig).
		Op(OpElse).
		PushU64(refundHeight).
		Op(OpCheckHeightGTE).
		Op(OpVerify).
		PushU64(0).
		PushHash(buyerPKHash).
		Op(OpCheckSigMLDSA).
		Op(OpEndIf).
		Program()
}

// NewCovenantVaultPredicate enforces a spending covenant:
//   - Witness.StackItems[0] == [1] (Cold key override): coldPKHash can spend freely.
//   - Witness.StackItems[0] == [0] (Hot key restricted spend): hotPKHash may spend ONLY IF
//     the transaction pays at least minReturnAmount of assetID to an output tagged with recoveryTag.
func NewCovenantVaultPredicate(hotPKHash, coldPKHash, recoveryTag, assetID pqcrypto.Hash, minReturnAmount uint64) *Program {
	return NewBuilder().
		PushWitness(0).
		Op(OpIf).
		PushU64(0).
		PushHash(coldPKHash).
		Op(OpCheckSigMLDSA).
		Op(OpElse).
		PushU64(0).
		PushHash(hotPKHash).
		Op(OpCheckSigMLDSA).
		Op(OpVerify).
		PushHash(recoveryTag).
		PushHash(assetID).
		PushU64(minReturnAmount).
		Op(OpCheckOutputMin).
		Op(OpEndIf).
		Program()
}

// NewSocialRecoveryPredicate creates a Post-Quantum Timelocked Social Recovery Vault contract:
//   - Witness.StackItems[0] == [1] (Normal owner branch): ownerPKHash can spend/cancel immediately.
//   - Witness.StackItems[0] == [0] (Timelocked guardian recovery branch): BlockHeight >= unlockHeight
//     AND at least guardianThreshold distinct ML-DSA-87 guardian signatures from guardianPKHashes.
func NewSocialRecoveryPredicate(ownerPKHash pqcrypto.Hash, guardianThreshold uint64, guardianPKHashes []pqcrypto.Hash, unlockHeight uint64) (*Program, error) {
	n := uint64(len(guardianPKHashes))
	if guardianThreshold < 2 || n < guardianThreshold || n > 16 {
		return nil, errors.New("invalid social recovery guardian threshold (require 2 <= M <= N <= 16)")
	}
	b := NewBuilder().
		PushWitness(0).
		Op(OpIf).
		PushU64(0).
		PushHash(ownerPKHash).
		Op(OpCheckSigMLDSA).
		Op(OpElse).
		PushU64(unlockHeight).
		Op(OpCheckHeightGTE).
		Op(OpVerify)
	for _, h := range guardianPKHashes {
		b.PushHash(h)
	}
	b.PushU64(n).
		PushU64(guardianThreshold).
		Op(OpCheckMultiSig).
		Op(OpEndIf)
	return b.Program(), nil
}

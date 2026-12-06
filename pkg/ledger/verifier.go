package ledger

import (
	"crypto/mlkem"
	"errors"
	"fmt"
	"math/bits"

	"pqpay/pkg/contracts"
	"pqpay/pkg/merkle"
	"pqpay/pkg/pqcrypto"
)

// VerifyContext supplies read-only consensus state needed during parallel tx verification.
type VerifyContext struct {
	BlockHeight uint64
	HasAnchor   func(pqcrypto.Hash) bool
	GetAsset    func(pqcrypto.Hash) (AssetState, bool)
}

// ProofVerifier is the clean seam between Phase 1 (transparent witness + ML-DSA-87 + VM)
// and Phase 2 (zero-knowledge Circle STARKs + recursive block folding).
type ProofVerifier interface {
	Name() string
	VerifyTransaction(tx *Transaction, ctx VerifyContext) error
}

// Phase1PQVerifier verifies ML-DSA-87 spend authorizations, Note-Predicate VM execution,
// Merkle commitment inclusion, nullifier derivation, confidential asset mint caps,
// ML-KEM-1024 encrypted note structure, and strict per-asset value conservation.
type Phase1PQVerifier struct{}

func (Phase1PQVerifier) Name() string {
	return "phase1.5-pq-mldsa87-contract-verifier"
}

func (Phase1PQVerifier) VerifyTransaction(tx *Transaction, ctx VerifyContext) error {
	if tx == nil {
		return errors.New("nil transaction")
	}
	if tx.Version != 1 {
		return fmt.Errorf("unsupported tx version: %d", tx.Version)
	}
	if len(tx.Spends) == 0 {
		return errors.New("transaction must have at least one spend input")
	}
	if len(tx.Outputs) == 0 {
		return errors.New("transaction must have at least one output")
	}
	if ctx.HasAnchor == nil || !ctx.HasAnchor(tx.AnchorRoot) {
		return fmt.Errorf("unknown or expired anchor root: %s", tx.AnchorRoot.Short())
	}

	sighash := tx.SigHash()

	// Validate outputs first so covenant predicates (OpCheckOutputMin) receive verified OutputSummaries.
	outByAsset := make(map[pqcrypto.Hash]uint64, len(tx.Outputs))
	outputSummaries := make([]contracts.OutputSummary, len(tx.Outputs))
	for i := range tx.Outputs {
		out := &tx.Outputs[i]
		if err := VerifyNoteOutput(out); err != nil {
			return fmt.Errorf("output %d: %w", i, err)
		}
		op := out.Phase1Opening
		sum, carry := bits.Add64(outByAsset[op.AssetID], op.Value, 0)
		if carry != 0 {
			return fmt.Errorf("output value sum overflow for asset %s", op.AssetID.Short())
		}
		outByAsset[op.AssetID] = sum
		outputSummaries[i] = contracts.OutputSummary{
			AssetID:      op.AssetID,
			Value:        op.Value,
			StealthOwner: op.StealthOwner,
			AppDataHash:  op.AppDataHash,
		}
	}

	// Validate confidential custom asset mints (never native PQP).
	mintedByAsset := make(map[pqcrypto.Hash]uint64, len(tx.AssetMints))
	for i := range tx.AssetMints {
		m := &tx.AssetMints[i]
		if len(m.Ticker) == 0 || len(m.Ticker) > 16 {
			return fmt.Errorf("asset mint %d: invalid ticker length", i)
		}
		if m.MaxSupply == 0 || m.Amount == 0 || m.Amount > m.MaxSupply {
			return fmt.Errorf("asset mint %d: invalid amount=%d maxSupply=%d", i, m.Amount, m.MaxSupply)
		}
		if m.IssuerAuth == nil || m.IssuerAuth.Alg != pqcrypto.SigAlgMLDSA87 {
			return fmt.Errorf("asset mint %d: issuer must sign with ML-DSA-87", i)
		}
		if err := pqcrypto.VerifyMessage(m.IssuerAuth, pqcrypto.CtxAssetMint, sighash[:]); err != nil {
			return fmt.Errorf("asset mint %d: invalid issuer signature: %w", i, err)
		}
		assetID := m.AssetID()
		if assetID == pqcrypto.NativeAssetID {
			return errors.New("cannot mint native PQP via AssetMint")
		}
		issuerPKHash := pqcrypto.PubKeyHash(m.IssuerAuth)

		var existingMinted uint64
		if ctx.GetAsset != nil {
			if st, exists := ctx.GetAsset(assetID); exists {
				if st.IssuerPKHash != issuerPKHash || st.MaxSupply != m.MaxSupply || st.Ticker != m.Ticker {
					return fmt.Errorf("asset mint %d: immutable metadata mismatch for %s", i, assetID.Short())
				}
				existingMinted = st.Minted
			}
		}

		accMint, carry := bits.Add64(mintedByAsset[assetID], m.Amount, 0)
		if carry != 0 {
			return fmt.Errorf("asset mint %d: mint sum overflow", i)
		}
		totalAfter, carry := bits.Add64(existingMinted, accMint, 0)
		if carry != 0 || totalAfter > m.MaxSupply {
			return fmt.Errorf("asset mint %d: exceeds hard cap %d for %s", i, m.MaxSupply, m.Ticker)
		}
		mintedByAsset[assetID] = accMint
	}

	// Validate every spend (standard stealth payment OR Note-Predicate smart contract).
	seenNullifiers := make(map[pqcrypto.Hash]struct{}, len(tx.Spends))
	inByAsset := make(map[pqcrypto.Hash]uint64, len(tx.Spends))

	for i := range tx.Spends {
		sp := &tx.Spends[i]
		if _, dup := seenNullifiers[sp.Nullifier]; dup {
			return fmt.Errorf("duplicate nullifier within tx at spend %d", i)
		}
		seenNullifiers[sp.Nullifier] = struct{}{}

		if sp.Phase1Witness == nil {
			return fmt.Errorf("spend %d missing witness", i)
		}
		w := sp.Phase1Witness
		if w.MerkleProof == nil {
			return fmt.Errorf("spend %d missing Merkle inclusion proof", i)
		}
		if w.MerkleProof.Root != tx.AnchorRoot {
			return fmt.Errorf("spend %d Merkle proof root mismatch with tx anchor", i)
		}

		if w.PredicateHash.IsZero() {
			// Standard single-sig post-quantum stealth spend.
			if sp.SpendAuth == nil {
				return fmt.Errorf("spend %d missing ML-DSA-87 spend authorization", i)
			}
			if sp.SpendAuth.Alg != pqcrypto.SigAlgMLDSA87 {
				return fmt.Errorf("spend %d must use ML-DSA-87", i)
			}
			if err := pqcrypto.VerifyMessage(sp.SpendAuth, pqcrypto.CtxSpendAuth, sighash[:]); err != nil {
				return fmt.Errorf("spend %d invalid ML-DSA-87 signature: %w", i, err)
			}
			spendPKHash := pqcrypto.PubKeyHash(sp.SpendAuth)
			stealthOwner := pqcrypto.ComputeStealthOwner(spendPKHash, w.SharedSecret[:])
			expectedCommitment := pqcrypto.ComputeContractNoteCommitment(
				w.Value, w.AssetID, stealthOwner, pqcrypto.Hash{}, w.AppDataHash, w.Blinding,
			)
			if w.MerkleProof.Leaf != expectedCommitment {
				return fmt.Errorf("spend %d commitment opening mismatch", i)
			}
			if !merkle.Verify(w.MerkleProof) {
				return fmt.Errorf("spend %d invalid Merkle inclusion proof", i)
			}
			expectedNF := ComputePhase1Nullifier(spendPKHash, expectedCommitment, w.MerkleProof.LeafIndex, w.SharedSecret)
			if sp.Nullifier != expectedNF {
				return fmt.Errorf("spend %d nullifier derivation mismatch", i)
			}
		} else {
			// Smart-contract Note-Predicate spend.
			if sp.Predicate == nil {
				return fmt.Errorf("spend %d missing contract predicate program", i)
			}
			if sp.Predicate.Hash() != w.PredicateHash {
				return fmt.Errorf("spend %d predicate hash mismatch", i)
			}
			expectedCommitment := pqcrypto.ComputeContractNoteCommitment(
				w.Value, w.AssetID, w.StealthOwner, w.PredicateHash, w.AppDataHash, w.Blinding,
			)
			if w.MerkleProof.Leaf != expectedCommitment {
				return fmt.Errorf("spend %d contract note commitment opening mismatch", i)
			}
			if !merkle.Verify(w.MerkleProof) {
				return fmt.Errorf("spend %d invalid Merkle inclusion proof", i)
			}
			expectedNF := ComputeContractNullifier(w.PredicateHash, expectedCommitment, w.MerkleProof.LeafIndex)
			if sp.Nullifier != expectedNF {
				return fmt.Errorf("spend %d contract nullifier mismatch", i)
			}
			res, err := contracts.Execute(sp.Predicate, sp.ContractWitness, contracts.EvalContext{
				BlockHeight: ctx.BlockHeight,
				SigHash:     sighash,
				AppDataHash: w.AppDataHash,
				Outputs:     outputSummaries,
			})
			if err != nil || !res.Passed {
				return fmt.Errorf("spend %d predicate execution rejected (gas=%d): %w", i, res.GasUsed, err)
			}
		}

		sum, carry := bits.Add64(inByAsset[w.AssetID], w.Value, 0)
		if carry != 0 {
			return fmt.Errorf("input value sum overflow for asset %s", w.AssetID.Short())
		}
		inByAsset[w.AssetID] = sum
	}

	// Enforce strict per-asset value conservation across ALL assets touched by this tx.
	allAssets := make(map[pqcrypto.Hash]struct{}, len(inByAsset)+len(outByAsset)+len(mintedByAsset)+1)
	allAssets[pqcrypto.NativeAssetID] = struct{}{}
	for a := range inByAsset {
		allAssets[a] = struct{}{}
	}
	for a := range outByAsset {
		allAssets[a] = struct{}{}
	}
	for a := range mintedByAsset {
		allAssets[a] = struct{}{}
	}

	for assetID := range allAssets {
		inVal := inByAsset[assetID]
		outVal := outByAsset[assetID]
		if assetID == pqcrypto.NativeAssetID {
			totalOut, carry := bits.Add64(outVal, tx.Fee, 0)
			if carry != 0 {
				return errors.New("native output sum + fee overflow")
			}
			if totalOut != inVal {
				return fmt.Errorf("native PQP conservation violation: inputs=%d != outputs(%d)+fee(%d)",
					inVal, outVal, tx.Fee)
			}
		} else {
			minted := mintedByAsset[assetID]
			totalIn, carry := bits.Add64(inVal, minted, 0)
			if carry != 0 {
				return fmt.Errorf("custom asset %s input+mint overflow", assetID.Short())
			}
			if totalIn != outVal {
				return fmt.Errorf("custom asset %s conservation violation: inputs(%d)+mint(%d) != outputs(%d)",
					assetID.Short(), inVal, minted, outVal)
			}
		}
	}
	return nil
}

// VerifyNoteOutput validates commitment opening and ML-KEM-1024 ciphertext envelope.
func VerifyNoteOutput(out *NoteOutput) error {
	if out == nil || out.Encrypted == nil || out.Phase1Opening == nil {
		return errors.New("missing encrypted note or commitment opening")
	}
	if out.Encrypted.KEMAlg != pqcrypto.KEMAlgMLKEM1024 {
		return fmt.Errorf("unsupported output KEM algorithm: %d", out.Encrypted.KEMAlg)
	}
	if len(out.Encrypted.KEMCiphertext) != mlkem.CiphertextSize1024 {
		return fmt.Errorf("invalid ML-KEM-1024 ciphertext length: %d", len(out.Encrypted.KEMCiphertext))
	}
	if len(out.Encrypted.Ciphertext) < 138+16 {
		return errors.New("encrypted note payload too short")
	}
	op := out.Phase1Opening
	recomputed := pqcrypto.ComputeContractNoteCommitment(
		op.Value, op.AssetID, op.StealthOwner, op.PredicateHash, op.AppDataHash, op.Blinding,
	)
	if recomputed != out.Commitment {
		return errors.New("output commitment does not match opening")
	}
	return nil
}

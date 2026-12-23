package zkpool

import (
	"testing"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
)

// TestValidateZKTxBasicBoundsCiphertextAndProof verifies P4-01.
func TestValidateZKTxBasicBoundsCiphertextAndProof(t *testing.T) {
	tx := &ZKTransaction{
		Version:        2,
		Fee:            10_000,
		Nullifiers:     []stark.Digest{{1}},
		AnchorRoots:    []stark.Digest{{2}},
		OutCommitments: []stark.Digest{{3}},
		EncryptedNotes: []*pqcrypto.EncryptedNote{
			{
				KEMAlg:     pqcrypto.KEMAlgMLKEM1024,
				Ciphertext: make([]byte, MaxEncryptedNoteCiphertextBytes+1),
			},
		},
	}
	if err := ValidateZKTxBasic(tx); err == nil {
		t.Fatal("expected oversized EncryptedNote.Ciphertext to be rejected by ValidateZKTxBasic")
	}
	tx.EncryptedNotes[0].Ciphertext = make([]byte, 64)
	tx.ProofBytes = make([]byte, MaxZKProofBytes+1)
	if err := ValidateZKTxBasic(tx); err == nil {
		t.Fatal("expected oversized ProofBytes to be rejected by ValidateZKTxBasic")
	}
}

// Package ledger implements pqpay's conflict-free parallel shielded UTXO state machine,
// rolling Merkle anchor window, nullifier double-spend registry, multi-asset supply
// enforcement, Note-Predicate contract execution, and pluggable ProofVerifier.
package ledger

import (
	"encoding/binary"
	"time"

	"pqpay/pkg/contracts"
	"pqpay/pkg/merkle"
	"pqpay/pkg/pqcrypto"
)

// NoteOutput is a newly created shielded UTXO note appended to the commitment tree.
type NoteOutput struct {
	Commitment pqcrypto.Hash           `json:"commitment"`
	Encrypted  *pqcrypto.EncryptedNote `json:"encrypted"`
	// Phase1Opening is verified by Phase1PQVerifier to guarantee strict per-asset value
	// conservation before Phase 2 Circle zk-STARKs replace transparent openings with ZK proofs.
	Phase1Opening *OutputOpening `json:"phase1_opening,omitempty"`
}

// OutputOpening reveals note opening data for Phase 1 value-conservation checks
// while keeping static recipient addresses off-chain via StealthOwner.
type OutputOpening struct {
	Value         uint64        `json:"value"`
	AssetID       pqcrypto.Hash `json:"asset_id,omitempty"`       // Zero hash = native PQP
	StealthOwner  pqcrypto.Hash `json:"stealth_owner"`
	PredicateHash pqcrypto.Hash `json:"predicate_hash,omitempty"` // Zero hash = standard stealth payment
	AppDataHash   pqcrypto.Hash `json:"app_data_hash,omitempty"`
	Blinding      [32]byte      `json:"blinding"`
}

// SpendWitness proves note ownership and commitment membership in Phase 1.
// In Phase 2 this struct is omitted and replaced by Transaction.ProofEnvelope (zk-STARK).
type SpendWitness struct {
	Value         uint64                 `json:"value"`
	AssetID       pqcrypto.Hash          `json:"asset_id,omitempty"`
	StealthOwner  pqcrypto.Hash          `json:"stealth_owner,omitempty"` // Used for contract notes
	PredicateHash pqcrypto.Hash          `json:"predicate_hash,omitempty"`
	AppDataHash   pqcrypto.Hash          `json:"app_data_hash,omitempty"`
	Blinding      [32]byte               `json:"blinding"`
	SharedSecret  [32]byte               `json:"shared_secret,omitempty"` // Used for standard stealth notes
	MerkleProof   *merkle.InclusionProof `json:"merkle_proof"`
}

// SpendInput consumes a previously created shielded note via its unique Nullifier.
// Standard notes authenticate via SpendAuth (ML-DSA-87); smart-contract notes
// authenticate by revealing Predicate (matching PredicateHash) and ContractWitness.
type SpendInput struct {
	Nullifier       pqcrypto.Hash               `json:"nullifier"`
	SpendAuth       *pqcrypto.SignatureEnvelope `json:"spend_auth,omitempty"`
	Predicate       *contracts.Program          `json:"predicate,omitempty"`
	ContractWitness *contracts.Witness          `json:"contract_witness,omitempty"`
	Phase1Witness   *SpendWitness               `json:"phase1_witness,omitempty"`
}

// AssetMint authorizes issuance of a hard-capped confidential custom token (never native PQP).
type AssetMint struct {
	Ticker     string                      `json:"ticker"`
	Salt       [16]byte                    `json:"salt"`
	MaxSupply  uint64                      `json:"max_supply"`
	Amount     uint64                      `json:"amount"`
	IssuerAuth *pqcrypto.SignatureEnvelope `json:"issuer_auth"`
}

// AssetID computes the canonical asset identifier bound to IssuerAuth + Ticker + Salt.
func (m *AssetMint) AssetID() pqcrypto.Hash {
	if m == nil || m.IssuerAuth == nil {
		return pqcrypto.Hash{}
	}
	return pqcrypto.DeriveAssetID(pqcrypto.PubKeyHash(m.IssuerAuth), m.Ticker, m.Salt)
}

// AssetState tracks on-chain supply invariants for a registered confidential asset.
type AssetState struct {
	AssetID      pqcrypto.Hash `json:"asset_id"`
	Ticker       string        `json:"ticker"`
	IssuerPKHash pqcrypto.Hash `json:"issuer_pk_hash"`
	MaxSupply    uint64        `json:"max_supply"`
	Minted       uint64        `json:"minted"`
}

// Transaction represents a shielded UTXO transfer, multi-asset swap, mint, or contract execution.
type Transaction struct {
	Version       uint8         `json:"version"`
	AnchorRoot    pqcrypto.Hash `json:"anchor_root"`
	Spends        []SpendInput  `json:"spends"`
	Outputs       []NoteOutput  `json:"outputs"`
	AssetMints    []AssetMint   `json:"asset_mints,omitempty"`
	Fee           uint64        `json:"fee"`
	ProofEnvelope []byte        `json:"proof_envelope,omitempty"` // Reserved for Phase 2 Circle zk-STARK
}

// SigHash returns the canonical SHA3-256 digest signed by every spend, contract, and asset issuer.
func (tx *Transaction) SigHash() pqcrypto.Hash {
	parts := make([][]byte, 0, 3+len(tx.Spends)+len(tx.Outputs)+len(tx.AssetMints)*4)
	parts = append(parts, []byte{tx.Version}, tx.AnchorRoot[:])
	var feeBuf [8]byte
	binary.LittleEndian.PutUint64(feeBuf[:], tx.Fee)
	parts = append(parts, feeBuf[:])
	for i := range tx.Spends {
		parts = append(parts, tx.Spends[i].Nullifier[:])
	}
	for i := range tx.Outputs {
		parts = append(parts, tx.Outputs[i].Commitment[:])
	}
	for i := range tx.AssetMints {
		m := &tx.AssetMints[i]
		var numBuf [16]byte
		binary.LittleEndian.PutUint64(numBuf[0:8], m.MaxSupply)
		binary.LittleEndian.PutUint64(numBuf[8:16], m.Amount)
		parts = append(parts, []byte(m.Ticker), m.Salt[:], numBuf[:])
	}
	return pqcrypto.HashDomain("pqpay.tx.sighash.v2", parts...)
}

// ID returns the unique transaction hash.
func (tx *Transaction) ID() pqcrypto.Hash {
	sh := tx.SigHash()
	return pqcrypto.HashDomain("pqpay.tx.id.v1", sh[:], tx.ProofEnvelope)
}

// ComputePhase1Nullifier derives a per-note deterministic nullifier for standard stealth notes
// without exposing the wallet's static master NullifierKey on-chain during Phase 1.
func ComputePhase1Nullifier(spendPKHash pqcrypto.Hash, commitment pqcrypto.Hash, leafIndex uint64, sharedSecret [32]byte) pqcrypto.Hash {
	var idxBuf [8]byte
	binary.LittleEndian.PutUint64(idxBuf[:], leafIndex)
	return pqcrypto.HashDomain("pqpay.nf.phase1.v1", spendPKHash[:], commitment[:], idxBuf[:], sharedSecret[:])
}

// ComputeContractNullifier derives the single canonical nullifier for a Note-Predicate contract note,
// guaranteeing that whichever branch unlocks the note (e.g., HTLC claim vs refund, or escrow release
// vs timeout), no other branch can ever double-spend it.
func ComputeContractNullifier(predicateHash pqcrypto.Hash, commitment pqcrypto.Hash, leafIndex uint64) pqcrypto.Hash {
	var idxBuf [8]byte
	binary.LittleEndian.PutUint64(idxBuf[:], leafIndex)
	return pqcrypto.HashDomain("pqpay.nf.contract.v1", predicateHash[:], commitment[:], idxBuf[:])
}

// Coinbase mints publicly auditable block rewards + recycled fees directly into stealth notes.
// During Epoch 0 under the Zcash-style streaming policy, 20% of newly minted block subsidy
// routes to FounderOutput while validators keep 80% subsidy + 100% of transaction fees.
type Coinbase struct {
	Value         uint64      `json:"value"`
	Output        NoteOutput  `json:"output"`
	FounderValue  uint64      `json:"founder_value,omitempty"`
	FounderOutput *NoteOutput `json:"founder_output,omitempty"`
}

// BlockHeader contains compact metadata linking finalized blocks.
type BlockHeader struct {
	Version        uint8         `json:"version"`
	Height         uint64        `json:"height"`
	TimestampUnix  int64         `json:"timestamp_unix"`
	ParentHash     pqcrypto.Hash `json:"parent_hash"`
	TxRoot         pqcrypto.Hash `json:"tx_root"`
	StateRoot      pqcrypto.Hash `json:"state_root"`
	TotalMinted    uint64        `json:"total_minted"`
	ProposerPKHash pqcrypto.Hash `json:"proposer_pk_hash"`
}

// Hash computes the canonical SHA3-256 block header hash.
func (h BlockHeader) Hash() pqcrypto.Hash {
	var numBuf [24]byte
	binary.LittleEndian.PutUint64(numBuf[0:8], h.Height)
	binary.LittleEndian.PutUint64(numBuf[8:16], uint64(h.TimestampUnix))
	binary.LittleEndian.PutUint64(numBuf[16:24], h.TotalMinted)
	return pqcrypto.HashDomain(
		"pqpay.block.header.v1",
		[]byte{h.Version},
		numBuf[:],
		h.ParentHash[:],
		h.TxRoot[:],
		h.StateRoot[:],
		h.ProposerPKHash[:],
	)
}

// Block bundles a signed header, auditable stealth coinbase, and parallel shielded transactions.
type Block struct {
	Header      BlockHeader                 `json:"header"`
	ProposerSig *pqcrypto.SignatureEnvelope `json:"proposer_sig,omitempty"`
	Coinbase    Coinbase                    `json:"coinbase"`
	Txs         []*Transaction              `json:"txs"`
}

// Hash returns the block's unique identifier.
func (b *Block) Hash() pqcrypto.Hash {
	return b.Header.Hash()
}

// ComputeTxRoot deterministically commits to coinbase (including optional founder stream) and ordered txs.
func ComputeTxRoot(cb Coinbase, txs []*Transaction) pqcrypto.Hash {
	var cbVal [16]byte
	binary.LittleEndian.PutUint64(cbVal[0:8], cb.Value)
	binary.LittleEndian.PutUint64(cbVal[8:16], cb.FounderValue)
	parts := make([][]byte, 0, 3+len(txs))
	parts = append(parts, cbVal[:], cb.Output.Commitment[:])
	if cb.FounderOutput != nil {
		parts = append(parts, cb.FounderOutput.Commitment[:])
	}
	for _, tx := range txs {
		id := tx.ID()
		parts = append(parts, id[:])
	}
	return pqcrypto.HashDomain("pqpay.block.txroot.v1", parts...)
}

// OutputRecord pairs an on-chain output with its assigned leaf index for wallet scanning.
type OutputRecord struct {
	BlockHeight uint64
	LeafIndex   uint64
	Output      NoteOutput
}

// GenesisBlock constructs the deterministic height-0 anchor block.
func GenesisBlock(emptyStateRoot pqcrypto.Hash) *Block {
	return &Block{
		Header: BlockHeader{
			Version:       1,
			Height:        0,
			TimestampUnix: time.Unix(0, 0).Unix(),
			StateRoot:     emptyStateRoot,
			TotalMinted:   0,
		},
	}
}

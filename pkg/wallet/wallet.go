// Package wallet implements a lightweight post-quantum shielded wallet with
// ViewTag-accelerated ML-KEM-1024 note scanning, multi-asset balances,
// confidential token minting, and Note-Predicate smart contract helpers.
package wallet

import (
	"errors"
	"fmt"
	"sort"
	"sync"

	"pqpay/pkg/contracts"
	"pqpay/pkg/ledger"
	"pqpay/pkg/pqcrypto"
)

// OwnedNote represents a decrypted shielded UTXO controlled by or visible to this wallet.
type OwnedNote struct {
	BlockHeight   uint64
	LeafIndex     uint64
	Commitment    pqcrypto.Hash
	Nullifier     pqcrypto.Hash
	AssetID       pqcrypto.Hash
	PredicateHash pqcrypto.Hash
	AppDataHash   pqcrypto.Hash
	Value         uint64
	Blinding      [32]byte
	StealthOwner  pqcrypto.Hash
	SharedSecret  [32]byte
	Memo          []byte
	Spent         bool
}

// IsContract reports whether this note is locked by a Note-Predicate smart contract.
func (n *OwnedNote) IsContract() bool {
	return !n.PredicateHash.IsZero()
}

// Wallet manages a post-quantum Identity and its scanned shielded UTXO set.
type Wallet struct {
	mu          sync.Mutex
	id          *pqcrypto.Identity
	notes       map[pqcrypto.Hash]*OwnedNote // keyed by Nullifier
	scannedLeaf uint64
}

// New creates a Wallet wrapping a post-quantum Identity.
func New(id *pqcrypto.Identity) *Wallet {
	return &Wallet{
		id:    id,
		notes: make(map[pqcrypto.Hash]*OwnedNote),
	}
}

// Generate creates a fresh Wallet with a random ML-DSA-87 + ML-KEM-1024 identity.
func Generate() (*Wallet, error) {
	id, err := pqcrypto.GenerateIdentity()
	if err != nil {
		return nil, err
	}
	return New(id), nil
}

// Identity returns the underlying PQ Identity.
func (w *Wallet) Identity() *pqcrypto.Identity {
	return w.id
}

// Address returns the shareable stealth PublicAddress.
func (w *Wallet) Address() *pqcrypto.PublicAddress {
	return w.id.PublicAddress()
}

// Scan fetches new outputs from ledger l, runs ViewTag-accelerated ML-KEM-1024
// trial decryption, and reconciles spent notes against the ledger's nullifier set.
func (w *Wallet) Scan(l *ledger.Ledger) (newlyFound int, err error) {
	w.mu.Lock()
	start := w.scannedLeaf
	w.mu.Unlock()

	records := l.OutputsSince(start)
	found := make([]*OwnedNote, 0)
	for _, rec := range records {
		opened, ok, err := pqcrypto.OpenNote(w.id, rec.Output.Commitment, rec.Output.Encrypted)
		if err != nil {
			return 0, fmt.Errorf("scan leaf %d: %w", rec.LeafIndex, err)
		}
		if !ok {
			continue
		}
		var nf pqcrypto.Hash
		if opened.PredicateHash.IsZero() {
			nf = ledger.ComputePhase1Nullifier(w.id.SpendPKHash, rec.Output.Commitment, rec.LeafIndex, opened.SharedSecret)
		} else {
			nf = ledger.ComputeContractNullifier(opened.PredicateHash, rec.Output.Commitment, rec.LeafIndex)
		}
		found = append(found, &OwnedNote{
			BlockHeight:   rec.BlockHeight,
			LeafIndex:     rec.LeafIndex,
			Commitment:    rec.Output.Commitment,
			Nullifier:     nf,
			AssetID:       opened.AssetID,
			PredicateHash: opened.PredicateHash,
			AppDataHash:   opened.AppDataHash,
			Value:         opened.Value,
			Blinding:      opened.Blinding,
			StealthOwner:  opened.StealthOwner,
			SharedSecret:  opened.SharedSecret,
			Memo:          opened.Memo,
		})
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	for _, note := range found {
		if _, exists := w.notes[note.Nullifier]; !exists {
			w.notes[note.Nullifier] = note
			newlyFound++
		}
	}
	if len(records) > 0 {
		w.scannedLeaf = records[len(records)-1].LeafIndex + 1
	}
	for _, note := range w.notes {
		if !note.Spent && l.HasNullifier(note.Nullifier) {
			note.Spent = true
		}
	}
	return newlyFound, nil
}

// Balance returns the sum of unspent, non-contract native PQP notes owned by this wallet.
func (w *Wallet) Balance() uint64 {
	return w.AssetBalance(pqcrypto.NativeAssetID)
}

// AssetBalance returns the sum of unspent, non-contract notes for assetID.
func (w *Wallet) AssetBalance(assetID pqcrypto.Hash) uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	var total uint64
	for _, n := range w.notes {
		if !n.Spent && !n.IsContract() && n.AssetID == assetID {
			total += n.Value
		}
	}
	return total
}

// ContractNotes returns all unspent smart-contract notes discovered by this wallet.
func (w *Wallet) ContractNotes() []*OwnedNote {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]*OwnedNote, 0)
	for _, n := range w.notes {
		if !n.Spent && n.IsContract() {
			cp := *n
			out = append(out, &cp)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].LeafIndex < out[j].LeafIndex
	})
	return out
}

// UnspentNotes returns spendable standard native PQP notes.
func (w *Wallet) UnspentNotes() []*OwnedNote {
	return w.UnspentAssetNotes(pqcrypto.NativeAssetID)
}

// UnspentAssetNotes returns spendable standard notes for assetID.
func (w *Wallet) UnspentAssetNotes(assetID pqcrypto.Hash) []*OwnedNote {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]*OwnedNote, 0, len(w.notes))
	for _, n := range w.notes {
		if !n.Spent && !n.IsContract() && n.AssetID == assetID {
			cp := *n
			out = append(out, &cp)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].LeafIndex < out[j].LeafIndex
	})
	return out
}

func (w *Wallet) reserveNotes(assetID pqcrypto.Hash, needed uint64) ([]*OwnedNote, uint64, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	unspent := make([]*OwnedNote, 0, len(w.notes))
	for _, n := range w.notes {
		if !n.Spent && !n.IsContract() && n.AssetID == assetID {
			unspent = append(unspent, n)
		}
	}
	sort.Slice(unspent, func(i, j int) bool {
		return unspent[i].LeafIndex < unspent[j].LeafIndex
	})
	selected := make([]*OwnedNote, 0, 2)
	var sumIn uint64
	for _, n := range unspent {
		cp := *n
		selected = append(selected, &cp)
		sumIn += n.Value
		if sumIn >= needed {
			break
		}
	}
	if sumIn < needed {
		return nil, 0, fmt.Errorf("insufficient shielded balance for asset %s: have %d, need %d", assetID.Short(), sumIn, needed)
	}
	// Atomically reserve selected notes under w.mu so concurrent calls cannot double-select (R8-P7-1).
	for _, n := range selected {
		if own, ok := w.notes[n.Nullifier]; ok {
			own.Spent = true
		}
	}
	return selected, sumIn, nil
}

func (w *Wallet) releaseReservedNotes(selected []*OwnedNote) {
	if len(selected) == 0 {
		return
	}
	w.mu.Lock()
	for _, n := range selected {
		if own, ok := w.notes[n.Nullifier]; ok {
			own.Spent = false
		}
	}
	w.mu.Unlock()
}

func makeOutput(recipient *pqcrypto.PublicAddress, value uint64, memo []byte, opts pqcrypto.NoteOptions) (ledger.NoteOutput, error) {
	sealed, err := pqcrypto.SealNoteWithOptions(recipient, value, memo, opts)
	if err != nil {
		return ledger.NoteOutput{}, err
	}
	return ledger.NoteOutput{
		Commitment: sealed.Commitment,
		Encrypted:  sealed.Encrypted,
		Phase1Opening: &ledger.OutputOpening{
			Value:         value,
			AssetID:       opts.AssetID,
			StealthOwner:  sealed.StealthOwner,
			PredicateHash: opts.PredicateHash,
			AppDataHash:   opts.AppDataHash,
			Blinding:      sealed.Blinding,
		},
	}, nil
}

// CreatePayment builds and ML-DSA-87 signs a private stealth native PQP payment.
func (w *Wallet) CreatePayment(
	l *ledger.Ledger,
	recipient *pqcrypto.PublicAddress,
	amount uint64,
	fee uint64,
	memo []byte,
) (*ledger.Transaction, error) {
	return w.CreateAssetNote(l, recipient, pqcrypto.NativeAssetID, amount, fee, memo, pqcrypto.Hash{}, pqcrypto.Hash{})
}

// CreateContractNote locks native PQP or any confidential asset into a Note-Predicate
// smart contract (Timelock, MultiSig, Escrow, HTLC, Covenant Vault).
// observerAddr receives the ML-KEM-1024 encrypted opening so they can discover & unlock it.
func (w *Wallet) CreateContractNote(
	l *ledger.Ledger,
	observerAddr *pqcrypto.PublicAddress,
	assetID pqcrypto.Hash,
	amount uint64,
	fee uint64,
	prog *contracts.Program,
	appDataHash pqcrypto.Hash,
	memo []byte,
) (*ledger.Transaction, error) {
	if prog == nil || prog.Hash().IsZero() {
		return nil, errors.New("valid predicate program required")
	}
	return w.CreateAssetNote(l, observerAddr, assetID, amount, fee, memo, prog.Hash(), appDataHash)
}

// CreateAssetNote sends native PQP or a custom confidential asset with optional predicate/appData tags.
func (w *Wallet) CreateAssetNote(
	l *ledger.Ledger,
	recipient *pqcrypto.PublicAddress,
	assetID pqcrypto.Hash,
	amount uint64,
	fee uint64,
	memo []byte,
	predicateHash pqcrypto.Hash,
	appDataHash pqcrypto.Hash,
) (*ledger.Transaction, error) {
	if recipient == nil {
		return nil, errors.New("nil recipient address")
	}
	if amount == 0 {
		return nil, errors.New("amount must be > 0")
	}
	if _, err := w.Scan(l); err != nil {
		return nil, err
	}

	var selected []*OwnedNote
	committed := false
	defer func() {
		if !committed {
			w.releaseReservedNotes(selected)
		}
	}()
	outputs := make([]ledger.NoteOutput, 0, 3)

	payOut, err := makeOutput(recipient, amount, memo, pqcrypto.NoteOptions{
		AssetID:       assetID,
		PredicateHash: predicateHash,
		AppDataHash:   appDataHash,
	})
	if err != nil {
		return nil, fmt.Errorf("seal output note: %w", err)
	}
	outputs = append(outputs, payOut)

	if assetID == pqcrypto.NativeAssetID {
		needed := amount + fee
		if needed < amount {
			return nil, errors.New("amount + fee overflow")
		}
		sel, sumIn, err := w.reserveNotes(pqcrypto.NativeAssetID, needed)
		if err != nil {
			return nil, err
		}
		selected = sel
		if change := sumIn - needed; change > 0 {
			chOut, err := makeOutput(w.Address(), change, []byte("change"), pqcrypto.NoteOptions{})
			if err != nil {
				return nil, fmt.Errorf("seal native change: %w", err)
			}
			outputs = append(outputs, chOut)
		}
	} else {
		// Select custom asset notes for amount + native PQP notes for fee.
		selAsset, sumAsset, err := w.reserveNotes(assetID, amount)
		if err != nil {
			return nil, err
		}
		selected = append(selected, selAsset...)
		if assetChange := sumAsset - amount; assetChange > 0 {
			chOut, err := makeOutput(w.Address(), assetChange, []byte("asset-change"), pqcrypto.NoteOptions{AssetID: assetID})
			if err != nil {
				return nil, fmt.Errorf("seal asset change: %w", err)
			}
			outputs = append(outputs, chOut)
		}
		if fee > 0 {
			selFee, sumFee, err := w.reserveNotes(pqcrypto.NativeAssetID, fee)
			if err != nil {
				return nil, err
			}
			selected = append(selected, selFee...)
			if feeChange := sumFee - fee; feeChange > 0 {
				chOut, err := makeOutput(w.Address(), feeChange, []byte("fee-change"), pqcrypto.NoteOptions{})
				if err != nil {
					return nil, fmt.Errorf("seal fee change: %w", err)
				}
				outputs = append(outputs, chOut)
			}
		}
	}

	var anchor pqcrypto.Hash
	spends := make([]ledger.SpendInput, len(selected))
	for i, n := range selected {
		proof, err := l.ProofForLeaf(n.LeafIndex)
		if err != nil {
			return nil, fmt.Errorf("merkle proof for leaf %d: %w", n.LeafIndex, err)
		}
		if i == 0 {
			anchor = proof.Root
		}
		spends[i] = ledger.SpendInput{
			Nullifier: n.Nullifier,
			Phase1Witness: &ledger.SpendWitness{
				Value:         n.Value,
				AssetID:       n.AssetID,
				StealthOwner:  n.StealthOwner,
				PredicateHash: n.PredicateHash,
				AppDataHash:   n.AppDataHash,
				Blinding:      n.Blinding,
				SharedSecret:  n.SharedSecret,
				MerkleProof:   proof,
			},
		}
	}

	tx := &ledger.Transaction{
		Version:    1,
		AnchorRoot: anchor,
		Spends:     spends,
		Outputs:    outputs,
		Fee:        fee,
	}
	sh := tx.SigHash()
	for i := range tx.Spends {
		sig, err := pqcrypto.SignMessage(w.id.SpendKey, pqcrypto.CtxSpendAuth, sh[:])
		if err != nil {
			return nil, fmt.Errorf("sign spend %d: %w", i, err)
		}
		tx.Spends[i].SpendAuth = sig
	}

	committed = true
	return tx, nil
}

// MintConfidentialAsset issues a new hard-capped private custom token (e.g. "pUSD")
// into recipient's shielded note, paying the network fee in native PQP.
func (w *Wallet) MintConfidentialAsset(
	l *ledger.Ledger,
	ticker string,
	salt [16]byte,
	maxSupply uint64,
	amount uint64,
	recipient *pqcrypto.PublicAddress,
	fee uint64,
	memo []byte,
) (*ledger.Transaction, pqcrypto.Hash, error) {
	if _, err := w.Scan(l); err != nil {
		return nil, pqcrypto.Hash{}, err
	}
	assetID := pqcrypto.DeriveAssetID(w.id.SpendPKHash, ticker, salt)

	// Spend at least one native PQP note to pay anti-spam fee.
	feeNeeded := fee
	if feeNeeded == 0 {
		feeNeeded = 1
	}
	selFee, sumFee, err := w.reserveNotes(pqcrypto.NativeAssetID, feeNeeded)
	if err != nil {
		return nil, pqcrypto.Hash{}, err
	}
	committedMint := false
	defer func() {
		if !committedMint {
			w.releaseReservedNotes(selFee)
		}
	}()

	mintOut, err := makeOutput(recipient, amount, memo, pqcrypto.NoteOptions{AssetID: assetID})
	if err != nil {
		return nil, pqcrypto.Hash{}, err
	}
	outputs := []ledger.NoteOutput{mintOut}
	if change := sumFee - fee; change > 0 {
		chOut, err := makeOutput(w.Address(), change, []byte("mint-fee-change"), pqcrypto.NoteOptions{})
		if err != nil {
			return nil, pqcrypto.Hash{}, err
		}
		outputs = append(outputs, chOut)
	}

	var anchor pqcrypto.Hash
	spends := make([]ledger.SpendInput, len(selFee))
	for i, n := range selFee {
		proof, err := l.ProofForLeaf(n.LeafIndex)
		if err != nil {
			return nil, pqcrypto.Hash{}, err
		}
		if i == 0 {
			anchor = proof.Root
		}
		spends[i] = ledger.SpendInput{
			Nullifier: n.Nullifier,
			Phase1Witness: &ledger.SpendWitness{
				Value:        n.Value,
				AssetID:      n.AssetID,
				StealthOwner: n.StealthOwner,
				Blinding:     n.Blinding,
				SharedSecret: n.SharedSecret,
				MerkleProof:  proof,
			},
		}
	}

	tx := &ledger.Transaction{
		Version:    1,
		AnchorRoot: anchor,
		Spends:     spends,
		Outputs:    outputs,
		AssetMints: []ledger.AssetMint{
			{
				Ticker:    ticker,
				Salt:      salt,
				MaxSupply: maxSupply,
				Amount:    amount,
			},
		},
		Fee: fee,
	}
	sh := tx.SigHash()
	issuerSig, err := pqcrypto.SignMessage(w.id.SpendKey, pqcrypto.CtxAssetMint, sh[:])
	if err != nil {
		return nil, pqcrypto.Hash{}, err
	}
	tx.AssetMints[0].IssuerAuth = issuerSig
	for i := range tx.Spends {
		sig, err := pqcrypto.SignMessage(w.id.SpendKey, pqcrypto.CtxSpendAuth, sh[:])
		if err != nil {
			return nil, pqcrypto.Hash{}, err
		}
		tx.Spends[i].SpendAuth = sig
	}

	committedMint = true
	return tx, assetID, nil
}

// SpendContractNote builds and signs a transaction unlocking a smart-contract note
// using the supplied predicate program, witness stack items (e.g. branch flag / HTLC preimage),
// and one or more ML-DSA-87 signers (e.g. 2-of-3 Escrow or Multisig parties).
func SpendContractNote(
	l *ledger.Ledger,
	note *OwnedNote,
	prog *contracts.Program,
	recipient *pqcrypto.PublicAddress,
	fee uint64,
	appDataTag pqcrypto.Hash,
	memo []byte,
	stackItems [][]byte,
	signers []*pqcrypto.Identity,
) (*ledger.Transaction, error) {
	if note == nil || !note.IsContract() {
		return nil, errors.New("expected a smart-contract note")
	}
	if prog == nil || prog.Hash() != note.PredicateHash {
		return nil, errors.New("predicate program hash does not match note")
	}
	if note.AssetID != pqcrypto.NativeAssetID && fee > 0 {
		return nil, errors.New("custom asset contract spend requires fee=0 or separate native fee input")
	}
	if note.Value <= fee {
		return nil, errors.New("note value must exceed fee")
	}

	proof, err := l.ProofForLeaf(note.LeafIndex)
	if err != nil {
		return nil, fmt.Errorf("merkle proof for contract leaf %d: %w", note.LeafIndex, err)
	}
	outVal := note.Value - fee
	out, err := makeOutput(recipient, outVal, memo, pqcrypto.NoteOptions{
		AssetID:     note.AssetID,
		AppDataHash: appDataTag,
	})
	if err != nil {
		return nil, err
	}

	tx := &ledger.Transaction{
		Version:    1,
		AnchorRoot: proof.Root,
		Spends: []ledger.SpendInput{
			{
				Nullifier: note.Nullifier,
				Predicate: prog,
				Phase1Witness: &ledger.SpendWitness{
					Value:         note.Value,
					AssetID:       note.AssetID,
					StealthOwner:  note.StealthOwner,
					PredicateHash: note.PredicateHash,
					AppDataHash:   note.AppDataHash,
					Blinding:      note.Blinding,
					MerkleProof:   proof,
				},
			},
		},
		Outputs: []ledger.NoteOutput{out},
		Fee:     fee,
	}

	sh := tx.SigHash()
	sigs := make([]*pqcrypto.SignatureEnvelope, len(signers))
	for i, s := range signers {
		sig, err := pqcrypto.SignMessage(s.SpendKey, pqcrypto.CtxSpendAuth, sh[:])
		if err != nil {
			return nil, fmt.Errorf("sign contract witness %d: %w", i, err)
		}
		sigs[i] = sig
	}
	tx.Spends[0].ContractWitness = &contracts.Witness{
		StackItems: stackItems,
		Signatures: sigs,
	}
	return tx, nil
}

package ledger

import (
	"errors"
	"fmt"
	"math/bits"
	"runtime"
	"sync"
	"time"

	"pqpay/pkg/merkle"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
)

const (
	// DefaultAnchorWindow retains recent commitment tree roots so parallel
	// high-TPS transactions built against slightly older tips remain valid.
	DefaultAnchorWindow = 128
)

// Ledger manages the canonical shielded UTXO state, confidential asset registry,
// atomic block application, and multi-core parallel transaction verification.
type Ledger struct {
	mu            sync.RWMutex
	policy        monetary.Policy
	verifier      ProofVerifier
	tree          *merkle.Tree
	nullifiers    map[pqcrypto.Hash]struct{}
	assets        map[pqcrypto.Hash]AssetState
	anchorQueue   []pqcrypto.Hash
	anchorSet     map[pqcrypto.Hash]struct{}
	anchorWindow  int
	blocks        []*Block
	blockByHash   map[pqcrypto.Hash]*Block
	outputs       []OutputRecord
	totalMinted   uint64
	founderMinted uint64
	founderAddr   *pqcrypto.PublicAddress
}

// GenesisAllocation pre-distributes native PQP in the Genesis block (strictly
// counted against Policy.MaxSupply), optionally locked in a vesting Note-Predicate.
type GenesisAllocation struct {
	Recipient     *pqcrypto.PublicAddress
	Amount        uint64
	PredicateHash pqcrypto.Hash // Optional (e.g., NewTimelockPredicate for founder vesting)
	AppDataHash   pqcrypto.Hash
	Memo          []byte
}

// New creates a fresh Ledger initialized at Genesis (height 0) with zero pre-allocation.
func New(policy monetary.Policy, verifier ProofVerifier) *Ledger {
	l, err := NewWithGenesis(policy, verifier, nil)
	if err != nil {
		panic(err)
	}
	return l
}

// NewWithGenesis creates a Ledger with transparent, cap-enforced Genesis allocations
// (e.g., 10% founder allocation + community treasury, counting toward Policy.MaxSupply).
func NewWithGenesis(policy monetary.Policy, verifier ProofVerifier, allocs []GenesisAllocation) (*Ledger, error) {
	if verifier == nil {
		verifier = Phase1PQVerifier{}
	}
	tree := merkle.NewTree()
	outputs := make([]OutputRecord, 0, len(allocs))
	var totalGenesis uint64

	for i, a := range allocs {
		if a.Recipient == nil || a.Amount == 0 {
			return nil, fmt.Errorf("genesis allocation %d: recipient and positive amount required", i)
		}
		nextTotal, carry := bits.Add64(totalGenesis, a.Amount, 0)
		if carry != 0 || nextTotal > policy.MaxSupply {
			return nil, fmt.Errorf("genesis allocations exceed hard cap %d", policy.MaxSupply)
		}
		sealed, err := pqcrypto.SealNoteWithOptions(a.Recipient, a.Amount, a.Memo, pqcrypto.NoteOptions{
			AssetID:       pqcrypto.NativeAssetID,
			PredicateHash: a.PredicateHash,
			AppDataHash:   a.AppDataHash,
		})
		if err != nil {
			return nil, fmt.Errorf("seal genesis allocation %d: %w", i, err)
		}
		out := NoteOutput{
			Commitment: sealed.Commitment,
			Encrypted:  sealed.Encrypted,
			Phase1Opening: &OutputOpening{
				Value:         a.Amount,
				AssetID:       pqcrypto.NativeAssetID,
				StealthOwner:  sealed.StealthOwner,
				PredicateHash: a.PredicateHash,
				AppDataHash:   a.AppDataHash,
				Blinding:      sealed.Blinding,
			},
		}
		idx, _ := tree.Append(out.Commitment)
		outputs = append(outputs, OutputRecord{
			BlockHeight: 0,
			LeafIndex:   idx,
			Output:      out,
		})
		totalGenesis = nextTotal
	}

	genesis := GenesisBlock(tree.Root())
	genesis.Header.TotalMinted = totalGenesis
	gHash := genesis.Hash()

	l := &Ledger{
		policy:       policy,
		verifier:     verifier,
		tree:         tree,
		nullifiers:   make(map[pqcrypto.Hash]struct{}),
		assets:       make(map[pqcrypto.Hash]AssetState),
		anchorQueue:  make([]pqcrypto.Hash, 0, DefaultAnchorWindow),
		anchorSet:    make(map[pqcrypto.Hash]struct{}, DefaultAnchorWindow),
		anchorWindow: DefaultAnchorWindow,
		blocks:       []*Block{genesis},
		blockByHash:  map[pqcrypto.Hash]*Block{gHash: genesis},
		outputs:      outputs,
		totalMinted:  totalGenesis,
	}
	l.recordAnchorLocked(tree.Root())
	return l, nil
}

func (l *Ledger) recordAnchorLocked(root pqcrypto.Hash) {
	if _, exists := l.anchorSet[root]; exists {
		return
	}
	if len(l.anchorQueue) >= l.anchorWindow {
		evict := l.anchorQueue[0]
		l.anchorQueue = l.anchorQueue[1:]
		delete(l.anchorSet, evict)
	}
	l.anchorQueue = append(l.anchorQueue, root)
	l.anchorSet[root] = struct{}{}
}

func (l *Ledger) verifyContextLocked(evalHeight uint64) VerifyContext {
	return VerifyContext{
		BlockHeight: evalHeight,
		HasAnchor: func(root pqcrypto.Hash) bool {
			_, ok := l.anchorSet[root]
			return ok
		},
		GetAsset: func(assetID pqcrypto.Hash) (AssetState, bool) {
			st, ok := l.assets[assetID]
			return st, ok
		},
	}
}

// Height returns the current finalized block height.
func (l *Ledger) Height() uint64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return uint64(len(l.blocks) - 1)
}

// TipHash returns the hash of the highest finalized block.
func (l *Ledger) TipHash() pqcrypto.Hash {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.blocks[len(l.blocks)-1].Hash()
}

// StateRoot returns the current Merkle commitment tree root.
func (l *Ledger) StateRoot() pqcrypto.Hash {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.tree.Root()
}

// TotalMinted returns total native PQP created so far (always <= Policy.MaxSupply).
func (l *Ledger) TotalMinted() uint64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.totalMinted
}

// FounderMinted returns cumulative native PQP streamed to the Epoch-0 founder reward.
func (l *Ledger) FounderMinted() uint64 {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.founderMinted
}

// SetFounderStreamAddress configures the stealth receiving address for Epoch-0's
// Zcash-style 20% block-subsidy stream (zero Genesis pre-mine, 0% after Epoch 0).
func (l *Ledger) SetFounderStreamAddress(addr *pqcrypto.PublicAddress) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.founderAddr = addr
}

// AssetSupply returns the registered state for a confidential custom asset.
func (l *Ledger) AssetSupply(assetID pqcrypto.Hash) (AssetState, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	st, ok := l.assets[assetID]
	return st, ok
}

// Policy returns the active hard-capped monetary policy.
func (l *Ledger) Policy() monetary.Policy {
	return l.policy
}

// HasNullifier reports whether a nullifier has already been spent.
func (l *Ledger) HasNullifier(nf pqcrypto.Hash) bool {
	l.mu.RLock()
	defer l.mu.RUnlock()
	_, ok := l.nullifiers[nf]
	return ok
}

// ProofForLeaf generates a Merkle inclusion proof against the current state root.
func (l *Ledger) ProofForLeaf(leafIndex uint64) (*merkle.InclusionProof, error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.tree.Proof(leafIndex)
}

// OutputsSince returns all shielded outputs appended at or after startLeaf.
func (l *Ledger) OutputsSince(startLeaf uint64) []OutputRecord {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if int(startLeaf) >= len(l.outputs) {
		return nil
	}
	res := make([]OutputRecord, len(l.outputs)-int(startLeaf))
	copy(res, l.outputs[startLeaf:])
	return res
}

// BlockByHeight returns the block at height if present.
func (l *Ledger) BlockByHeight(height uint64) (*Block, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if int(height) >= len(l.blocks) {
		return nil, false
	}
	return l.blocks[height], true
}

// VerifyTransaction checks a single transaction against the upcoming block height (mempool admission).
func (l *Ledger) VerifyTransaction(tx *Transaction) error {
	l.mu.RLock()
	defer l.mu.RUnlock()
	for i := range tx.Spends {
		if _, spent := l.nullifiers[tx.Spends[i].Nullifier]; spent {
			return fmt.Errorf("double-spend detected: nullifier %s already spent", tx.Spends[i].Nullifier.Short())
		}
	}
	nextHeight := uint64(len(l.blocks))
	return l.verifier.VerifyTransaction(tx, l.verifyContextLocked(nextHeight))
}

// VerifyTransactionsParallel verifies a batch of conflict-free shielded UTXO & contract
// transactions concurrently across CPU cores, detecting cross-block/intra-batch double-spends
// and cumulative intra-batch custom asset cap violations.
func (l *Ledger) VerifyTransactionsParallel(txs []*Transaction, workers int) error {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.verifyBatchLocked(txs, uint64(len(l.blocks)), workers)
}

func (l *Ledger) verifyBatchLocked(txs []*Transaction, evalHeight uint64, workers int) error {
	if len(txs) == 0 {
		return nil
	}
	// Stage 1: Atomic conflict detection across nullifiers + cumulative custom asset mints.
	batchNullifiers := make(map[pqcrypto.Hash]struct{}, len(txs)*2)
	batchAssets := make(map[pqcrypto.Hash]AssetState)

	for txIdx, tx := range txs {
		if tx == nil {
			return fmt.Errorf("nil transaction at index %d", txIdx)
		}
		for sIdx := range tx.Spends {
			nf := tx.Spends[sIdx].Nullifier
			if _, spent := l.nullifiers[nf]; spent {
				return fmt.Errorf("tx %d spend %d: double-spend of already-spent nullifier %s", txIdx, sIdx, nf.Short())
			}
			if _, dup := batchNullifiers[nf]; dup {
				return fmt.Errorf("tx %d spend %d: intra-batch double-spend on nullifier %s", txIdx, sIdx, nf.Short())
			}
			batchNullifiers[nf] = struct{}{}
		}
		for mIdx := range tx.AssetMints {
			m := &tx.AssetMints[mIdx]
			if m.IssuerAuth == nil {
				return fmt.Errorf("tx %d mint %d: missing issuer auth", txIdx, mIdx)
			}
			assetID := m.AssetID()
			issuerPK := pqcrypto.PubKeyHash(m.IssuerAuth)
			st, exists := batchAssets[assetID]
			if !exists {
				if existing, ok := l.assets[assetID]; ok {
					st = existing
				} else {
					st = AssetState{
						AssetID:      assetID,
						Ticker:       m.Ticker,
						IssuerPKHash: issuerPK,
						MaxSupply:    m.MaxSupply,
					}
				}
			}
			if st.IssuerPKHash != issuerPK || st.MaxSupply != m.MaxSupply || st.Ticker != m.Ticker {
				return fmt.Errorf("tx %d mint %d: conflicting metadata for asset %s", txIdx, mIdx, assetID.Short())
			}
			newMinted, carry := bits.Add64(st.Minted, m.Amount, 0)
			if carry != 0 || newMinted > st.MaxSupply {
				return fmt.Errorf("tx %d mint %d: cumulative batch mint exceeds hard cap %d for %s",
					txIdx, mIdx, st.MaxSupply, st.Ticker)
			}
			st.Minted = newMinted
			batchAssets[assetID] = st
		}
	}

	// Stage 2: Embarrassingly parallel ML-DSA-87 + Note-Predicate VM + Merkle verification.
	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	if workers > len(txs) {
		workers = len(txs)
	}

	vCtx := l.verifyContextLocked(evalHeight)

	if workers == 1 {
		for i, tx := range txs {
			if err := l.verifier.VerifyTransaction(tx, vCtx); err != nil {
				return fmt.Errorf("tx %d invalid: %w", i, err)
			}
		}
		return nil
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
				if err := l.verifier.VerifyTransaction(txs[idx], vCtx); err != nil {
					errOnce.Do(func() {
						firstErr = fmt.Errorf("tx %d invalid: %w", idx, err)
					})
				}
			}
		}()
	}
	wg.Wait()
	return firstErr
}

// BuildCandidateBlock assembles a valid, signed block proposal for the next height,
// filtering out any invalid or conflicting mempool transactions without mutating ledger state.
func (l *Ledger) BuildCandidateBlock(
	proposer *pqcrypto.Identity,
	coinbaseRecipient *pqcrypto.PublicAddress,
	txs []*Transaction,
) (*Block, error) {
	if proposer == nil || coinbaseRecipient == nil {
		return nil, errors.New("proposer and coinbase recipient are required")
	}

	l.mu.RLock()
	nextHeight := uint64(len(l.blocks))
	parentHash := l.blocks[len(l.blocks)-1].Hash()
	alreadyMinted := l.totalMinted

	accepted := make([]*Transaction, 0, len(txs))
	seenNF := make(map[pqcrypto.Hash]struct{}, len(txs)*2)
	simAssets := make(map[pqcrypto.Hash]AssetState)
	var totalFees uint64

	vCtx := l.verifyContextLocked(nextHeight)
	for _, tx := range txs {
		if tx == nil {
			continue
		}
		conflict := false
		for i := range tx.Spends {
			nf := tx.Spends[i].Nullifier
			if _, ok := l.nullifiers[nf]; ok {
				conflict = true
				break
			}
			if _, ok := seenNF[nf]; ok {
				conflict = true
				break
			}
		}
		if conflict {
			continue
		}
		if err := l.verifier.VerifyTransaction(tx, vCtx); err != nil {
			continue
		}
		// Check cumulative custom asset mint caps against already-accepted block txs.
		mintOK := true
		tmpAssets := make(map[pqcrypto.Hash]AssetState, len(tx.AssetMints))
		for i := range tx.AssetMints {
			m := &tx.AssetMints[i]
			assetID := m.AssetID()
			st, ok := tmpAssets[assetID]
			if !ok {
				if existing, ok2 := simAssets[assetID]; ok2 {
					st = existing
				} else if live, ok3 := l.assets[assetID]; ok3 {
					st = live
				} else {
					st = AssetState{
						AssetID:      assetID,
						Ticker:       m.Ticker,
						IssuerPKHash: pqcrypto.PubKeyHash(m.IssuerAuth),
						MaxSupply:    m.MaxSupply,
					}
				}
			}
			newMinted, carry := bits.Add64(st.Minted, m.Amount, 0)
			if carry != 0 || newMinted > st.MaxSupply || st.MaxSupply != m.MaxSupply || st.Ticker != m.Ticker {
				mintOK = false
				break
			}
			st.Minted = newMinted
			tmpAssets[assetID] = st
		}
		if !mintOK {
			continue
		}
		newFees, carry := bits.Add64(totalFees, tx.Fee, 0)
		if carry != 0 {
			continue
		}
		for i := range tx.Spends {
			seenNF[tx.Spends[i].Nullifier] = struct{}{}
		}
		for k, v := range tmpAssets {
			simAssets[k] = v
		}
		totalFees = newFees
		accepted = append(accepted, tx)
	}

	valSub, fndSub := l.policy.BlockSubsidySplit(nextHeight, alreadyMinted, l.founderMinted)
	cbValue, carry := bits.Add64(valSub, totalFees, 0)
	if carry != 0 {
		l.mu.RUnlock()
		return nil, errors.New("validator coinbase subsidy + fees overflow")
	}
	founderAddr := l.founderAddr
	if founderAddr == nil {
		fndSub = 0
	}
	newlyMintedTotal := valSub + fndSub

	simTree := l.tree.Clone()
	l.mu.RUnlock()

	sealedCB, err := pqcrypto.SealNote(coinbaseRecipient, cbValue, []byte("coinbase"))
	if err != nil {
		return nil, fmt.Errorf("seal coinbase note: %w", err)
	}
	cb := Coinbase{
		Value: cbValue,
		Output: NoteOutput{
			Commitment: sealedCB.Commitment,
			Encrypted:  sealedCB.Encrypted,
			Phase1Opening: &OutputOpening{
				Value:        cbValue,
				AssetID:      pqcrypto.NativeAssetID,
				StealthOwner: sealedCB.StealthOwner,
				Blinding:     sealedCB.Blinding,
			},
		},
	}

	simTree.Append(cb.Output.Commitment)
	if fndSub > 0 && founderAddr != nil {
		sealedFnd, err := pqcrypto.SealNote(founderAddr, fndSub, []byte("founders-stream"))
		if err != nil {
			return nil, fmt.Errorf("seal founder stream note: %w", err)
		}
		cb.FounderValue = fndSub
		cb.FounderOutput = &NoteOutput{
			Commitment: sealedFnd.Commitment,
			Encrypted:  sealedFnd.Encrypted,
			Phase1Opening: &OutputOpening{
				Value:        fndSub,
				AssetID:      pqcrypto.NativeAssetID,
				StealthOwner: sealedFnd.StealthOwner,
				Blinding:     sealedFnd.Blinding,
			},
		}
		simTree.Append(cb.FounderOutput.Commitment)
	}
	for _, tx := range accepted {
		for i := range tx.Outputs {
			simTree.Append(tx.Outputs[i].Commitment)
		}
	}

	header := BlockHeader{
		Version:        1,
		Height:         nextHeight,
		TimestampUnix:  time.Now().Unix(),
		ParentHash:     parentHash,
		TxRoot:         ComputeTxRoot(cb, accepted),
		StateRoot:      simTree.Root(),
		TotalMinted:    alreadyMinted + newlyMintedTotal,
		ProposerPKHash: pqcrypto.HashDomain("pqpay.pkhash.v1", []byte{byte(pqcrypto.SigAlgMLDSA65)}, proposer.ConsensusKey.PublicKey().Bytes()),
	}
	hHash := header.Hash()
	sig, err := pqcrypto.SignMessage(proposer.ConsensusKey, pqcrypto.CtxBlockPropose, hHash[:])
	if err != nil {
		return nil, fmt.Errorf("sign block header: %w", err)
	}

	return &Block{
		Header:      header,
		ProposerSig: sig,
		Coinbase:    cb,
		Txs:         accepted,
	}, nil
}

// ValidateBlock checks a candidate block against current ledger state without mutating state.
func (l *Ledger) ValidateBlock(b *Block) (newlyMinted uint64, expectedStateRoot pqcrypto.Hash, err error) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	newly, _, root, err := l.validateBlockLocked(b)
	return newly, root, err
}

func (l *Ledger) validateBlockLocked(b *Block) (newlyMinted, founderNewly uint64, expectedStateRoot pqcrypto.Hash, err error) {
	if b == nil {
		return 0, 0, pqcrypto.Hash{}, errors.New("nil block")
	}
	expectedHeight := uint64(len(l.blocks))
	if b.Header.Height != expectedHeight {
		return 0, 0, pqcrypto.Hash{}, fmt.Errorf("invalid block height: got %d, want %d", b.Header.Height, expectedHeight)
	}
	tipHash := l.blocks[len(l.blocks)-1].Hash()
	if b.Header.ParentHash != tipHash {
		return 0, 0, pqcrypto.Hash{}, fmt.Errorf("parent hash mismatch: got %s, want %s", b.Header.ParentHash.Short(), tipHash.Short())
	}
	if b.ProposerSig == nil {
		return 0, 0, pqcrypto.Hash{}, errors.New("missing proposer ML-DSA signature")
	}
	hHash := b.Header.Hash()
	if err := pqcrypto.VerifyMessage(b.ProposerSig, pqcrypto.CtxBlockPropose, hHash[:]); err != nil {
		return 0, 0, pqcrypto.Hash{}, fmt.Errorf("invalid proposer signature: %w", err)
	}
	if pqcrypto.PubKeyHash(b.ProposerSig) != b.Header.ProposerPKHash {
		return 0, 0, pqcrypto.Hash{}, errors.New("proposer public key hash mismatch")
	}
	if ComputeTxRoot(b.Coinbase, b.Txs) != b.Header.TxRoot {
		return 0, 0, pqcrypto.Hash{}, errors.New("block TxRoot mismatch")
	}

	// Verify coinbase stealth output, native asset ID, and value.
	if err := VerifyNoteOutput(&b.Coinbase.Output); err != nil {
		return 0, 0, pqcrypto.Hash{}, fmt.Errorf("invalid coinbase output: %w", err)
	}
	if b.Coinbase.Output.Phase1Opening.AssetID != pqcrypto.NativeAssetID || !b.Coinbase.Output.Phase1Opening.PredicateHash.IsZero() {
		return 0, 0, pqcrypto.Hash{}, errors.New("coinbase must mint native PQP without predicate lock")
	}
	if b.Coinbase.Output.Phase1Opening.Value != b.Coinbase.Value {
		return 0, 0, pqcrypto.Hash{}, errors.New("coinbase header value disagrees with commitment opening")
	}

	// Verify optional Epoch-0 streaming founder output.
	if b.Coinbase.FounderValue > 0 {
		if b.Coinbase.FounderOutput == nil {
			return 0, 0, pqcrypto.Hash{}, errors.New("missing founder coinbase output")
		}
		if err := VerifyNoteOutput(b.Coinbase.FounderOutput); err != nil {
			return 0, 0, pqcrypto.Hash{}, fmt.Errorf("invalid founder output: %w", err)
		}
		fOp := b.Coinbase.FounderOutput.Phase1Opening
		if fOp.AssetID != pqcrypto.NativeAssetID || !fOp.PredicateHash.IsZero() || fOp.Value != b.Coinbase.FounderValue {
			return 0, 0, pqcrypto.Hash{}, errors.New("founder output asset/value mismatch")
		}
	} else if b.Coinbase.FounderOutput != nil {
		return 0, 0, pqcrypto.Hash{}, errors.New("unexpected founder output with zero FounderValue")
	}

	// Parallel-verify all user transactions + contracts + custom asset mints.
	if err := l.verifyBatchLocked(b.Txs, b.Header.Height, 0); err != nil {
		return 0, 0, pqcrypto.Hash{}, fmt.Errorf("block tx batch verification failed: %w", err)
	}
	var totalFees uint64
	for _, tx := range b.Txs {
		var carry uint64
		totalFees, carry = bits.Add64(totalFees, tx.Fee, 0)
		if carry != 0 {
			return 0, 0, pqcrypto.Hash{}, errors.New("block total fees overflow")
		}
	}

	// Enforce hard-capped native supply + Epoch-0 Zcash-style streaming founder split.
	newlyMinted, founderNewly, err = l.policy.ValidateCoinbaseSplit(
		b.Header.Height, l.totalMinted, l.founderMinted,
		b.Coinbase.Value, b.Coinbase.FounderValue, totalFees,
	)
	if err != nil {
		return 0, 0, pqcrypto.Hash{}, err
	}
	if b.Header.TotalMinted != l.totalMinted+newlyMinted {
		return 0, 0, pqcrypto.Hash{}, fmt.Errorf("header TotalMinted mismatch: got %d, want %d",
			b.Header.TotalMinted, l.totalMinted+newlyMinted)
	}

	// Verify resulting Merkle StateRoot deterministically without mutating live tree.
	simTree := l.tree.Clone()
	simTree.Append(b.Coinbase.Output.Commitment)
	if b.Coinbase.FounderOutput != nil {
		simTree.Append(b.Coinbase.FounderOutput.Commitment)
	}
	for _, tx := range b.Txs {
		for i := range tx.Outputs {
			simTree.Append(tx.Outputs[i].Commitment)
		}
	}
	expectedStateRoot = simTree.Root()
	if b.Header.StateRoot != expectedStateRoot {
		return 0, 0, pqcrypto.Hash{}, fmt.Errorf("state root mismatch: got %s, want %s",
			b.Header.StateRoot.Short(), expectedStateRoot.Short())
	}
	return newlyMinted, founderNewly, expectedStateRoot, nil
}

// ApplyBlock atomically validates and commits a finalized block to the ledger.
// On any error, ledger state remains 100% unchanged.
func (l *Ledger) ApplyBlock(b *Block) ([]OutputRecord, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	newlyMinted, founderNewly, _, err := l.validateBlockLocked(b)
	if err != nil {
		return nil, err
	}

	// Commit state atomically.
	committed := make([]OutputRecord, 0, 2+len(b.Txs)*2)
	cbIdx, _ := l.tree.Append(b.Coinbase.Output.Commitment)
	cbRec := OutputRecord{BlockHeight: b.Header.Height, LeafIndex: cbIdx, Output: b.Coinbase.Output}
	l.outputs = append(l.outputs, cbRec)
	committed = append(committed, cbRec)

	if b.Coinbase.FounderOutput != nil {
		fIdx, _ := l.tree.Append(b.Coinbase.FounderOutput.Commitment)
		fRec := OutputRecord{BlockHeight: b.Header.Height, LeafIndex: fIdx, Output: *b.Coinbase.FounderOutput}
		l.outputs = append(l.outputs, fRec)
		committed = append(committed, fRec)
	}

	for _, tx := range b.Txs {
		for i := range tx.Spends {
			l.nullifiers[tx.Spends[i].Nullifier] = struct{}{}
		}
		for i := range tx.AssetMints {
			m := &tx.AssetMints[i]
			assetID := m.AssetID()
			st, exists := l.assets[assetID]
			if !exists {
				st = AssetState{
					AssetID:      assetID,
					Ticker:       m.Ticker,
					IssuerPKHash: pqcrypto.PubKeyHash(m.IssuerAuth),
					MaxSupply:    m.MaxSupply,
				}
			}
			st.Minted += m.Amount
			l.assets[assetID] = st
		}
		for i := range tx.Outputs {
			idx, _ := l.tree.Append(tx.Outputs[i].Commitment)
			rec := OutputRecord{BlockHeight: b.Header.Height, LeafIndex: idx, Output: tx.Outputs[i]}
			l.outputs = append(l.outputs, rec)
			committed = append(committed, rec)
		}
	}

	l.totalMinted += newlyMinted
	l.founderMinted += founderNewly
	l.recordAnchorLocked(l.tree.Root())
	l.blocks = append(l.blocks, b)
	l.blockByHash[b.Hash()] = b
	return committed, nil
}

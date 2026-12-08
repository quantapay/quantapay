package zkpool

import (
	"errors"
	"fmt"
	"sort"

	"pqpay/pkg/monetary"
)

const (
	// DefaultMaxInputsPerTx keeps a single Depth-32 zk-STARK transaction inside the
	// 8,192-row trace bucket (6 * 1184 + 2 * 96 = 7,296 <= 8,192) for fast proving and
	// compact proofs well below P2P MaxZKTxPayloadBytes.
	DefaultMaxInputsPerTx = 6

	// NativeMaxInputsPerTx fills the 16,384-row trace bucket (13 * 1184 + 192 = 15,584 <= 16,384)
	// for multi-core native CLI auto-splitting and note consolidation.
	NativeMaxInputsPerTx = 13
)

// PlannedTxChunk describes one disjoint zk-STARK transaction inside an auto-split payment
// or note consolidation batch. Because every chunk spends strictly disjoint confirmed notes,
// all chunks can be broadcast concurrently into the same mempool / block without waiting for
// change outputs to confirm.
type PlannedTxChunk struct {
	Notes        []*ZKNote
	InputSum     uint64
	SendAmount   uint64
	ChangeAmount uint64
	Fee          uint64
}

// SplitPlan summarizes a multi-transaction auto-split payment or consolidation schedule.
type SplitPlan struct {
	Chunks          []PlannedTxChunk
	TotalSend       uint64
	TotalFee        uint64
	TotalInputNotes int
}

// PlanSplitPayment deterministically partitions unspent notes (largest-first) into 1 or more
// disjoint transactions of at most maxInputsPerTx notes each, delivering exact total amountAtomic
// to the recipient across all chunks while charging feePerTx per transaction.
func PlanSplitPayment(unspent []*ZKNote, amountAtomic, feePerTx uint64, maxInputsPerTx int) (*SplitPlan, error) {
	if amountAtomic == 0 {
		return nil, errors.New("amount must be > 0")
	}
	if maxInputsPerTx <= 0 {
		maxInputsPerTx = DefaultMaxInputsPerTx
	}

	sorted := make([]*ZKNote, 0, len(unspent))
	for _, n := range unspent {
		if n != nil && !n.Spent && n.Value > 0 {
			sorted = append(sorted, n)
		}
	}
	if len(sorted) == 0 {
		return nil, errors.New("no unspent shielded notes available")
	}
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Value != sorted[j].Value {
			return sorted[i].Value > sorted[j].Value
		}
		return sorted[i].LeafIndex < sorted[j].LeafIndex
	})

	var (
		chunks     []PlannedTxChunk
		remaining  = amountAtomic
		totalFee   uint64
		totalNotes int
		cursor     = 0
	)

	for remaining > 0 {
		if cursor >= len(sorted) {
			return nil, fmt.Errorf("insufficient shielded balance for split send (short by %s plus fees)",
				monetary.FormatQTP(remaining+feePerTx))
		}
		batch := make([]*ZKNote, 0, maxInputsPerTx)
		var batchSum uint64
		for cursor < len(sorted) && len(batch) < maxInputsPerTx {
			n := sorted[cursor]
			cursor++
			batch = append(batch, n)
			batchSum += n.Value
			if batchSum >= remaining+feePerTx {
				break
			}
		}

		if batchSum <= feePerTx {
			return nil, fmt.Errorf("remaining notes sum (%s) does not cover transaction fee (%s)",
				monetary.FormatQTP(batchSum), monetary.FormatQTP(feePerTx))
		}

		var sendAmt, changeAmt uint64
		if batchSum >= remaining+feePerTx {
			sendAmt = remaining
			changeAmt = batchSum - remaining - feePerTx
			remaining = 0
		} else {
			sendAmt = batchSum - feePerTx
			changeAmt = 0
			remaining -= sendAmt
		}

		chunks = append(chunks, PlannedTxChunk{
			Notes:        batch,
			InputSum:     batchSum,
			SendAmount:   sendAmt,
			ChangeAmount: changeAmt,
			Fee:          feePerTx,
		})
		totalFee += feePerTx
		totalNotes += len(batch)
	}

	return &SplitPlan{
		Chunks:          chunks,
		TotalSend:       amountAtomic,
		TotalFee:        totalFee,
		TotalInputNotes: totalNotes,
	}, nil
}

// PlanConsolidation groups fragmented unspent notes into up to maxTxs self-transfer chunks
// (each merging between 2 and maxInputsPerTx notes into ONE larger note).
func PlanConsolidation(unspent []*ZKNote, feePerTx uint64, maxInputsPerTx, maxTxs int) (*SplitPlan, error) {
	if maxInputsPerTx < 2 {
		maxInputsPerTx = DefaultMaxInputsPerTx
	}
	if maxTxs <= 0 {
		maxTxs = 20
	}

	// Prefer smallest-or-medium non-dust notes first? Actually consolidating largest-first
	// immediately builds giant spendable notes (so the very next big payment takes 1 note!),
	// while still merging any fragmented reward notes cleanly.
	sorted := make([]*ZKNote, 0, len(unspent))
	for _, n := range unspent {
		if n != nil && !n.Spent && n.Value > 0 {
			sorted = append(sorted, n)
		}
	}
	if len(sorted) < 2 {
		return nil, errors.New("at least 2 unspent shielded notes are required to consolidate")
	}
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Value != sorted[j].Value {
			return sorted[i].Value > sorted[j].Value
		}
		return sorted[i].LeafIndex < sorted[j].LeafIndex
	})

	var (
		chunks     []PlannedTxChunk
		totalSend  uint64
		totalFee   uint64
		totalNotes int
		cursor     = 0
	)

	for len(chunks) < maxTxs && cursor+1 < len(sorted) {
		end := cursor + maxInputsPerTx
		if end > len(sorted) {
			end = len(sorted)
		}
		batch := sorted[cursor:end]
		cursor = end
		if len(batch) < 2 {
			break
		}
		var batchSum uint64
		for _, n := range batch {
			batchSum += n.Value
		}
		if batchSum <= feePerTx {
			continue
		}
		sendAmt := batchSum - feePerTx
		chunks = append(chunks, PlannedTxChunk{
			Notes:        batch,
			InputSum:     batchSum,
			SendAmount:   sendAmt,
			ChangeAmount: 0,
			Fee:          feePerTx,
		})
		totalSend += sendAmt
		totalFee += feePerTx
		totalNotes += len(batch)
	}

	if len(chunks) == 0 {
		return nil, errors.New("no consolidatable note groups exceeding transaction fee")
	}
	return &SplitPlan{
		Chunks:          chunks,
		TotalSend:       totalSend,
		TotalFee:        totalFee,
		TotalInputNotes: totalNotes,
	}, nil
}

// CreateAutoSplitZKPayments plans and proves 1 or more disjoint 128-bit zk-STARK transactions
// to deliver exact amountAtomic to recipient, returning all transactions and selective
// PaymentProof receipts.
func (w *ZKWallet) CreateAutoSplitZKPayments(
	pool *ZKPool,
	recipient *ZKAddress,
	amountAtomic, feePerTx uint64,
	memo []byte,
	maxInputsPerTx int,
) ([]*ZKTransaction, []*PaymentProof, *SplitPlan, error) {
	if pool == nil {
		return nil, nil, nil, errors.New("nil pool")
	}
	if recipient == nil {
		return nil, nil, nil, errors.New("nil recipient")
	}
	unspent := w.UnspentNotes()
	plan, err := PlanSplitPayment(unspent, amountAtomic, feePerTx, maxInputsPerTx)
	if err != nil {
		return nil, nil, nil, err
	}

	root := pool.Root()
	txs := make([]*ZKTransaction, 0, len(plan.Chunks))
	receipts := make([]*PaymentProof, 0, len(plan.Chunks))

	for idx, ch := range plan.Chunks {
		inputs := make([]LightSpendInput, len(ch.Notes))
		for i, n := range ch.Notes {
			path, err := pool.PathForLeaf(n.LeafIndex)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("chunk %d/%d merkle path for leaf %d: %w", idx+1, len(plan.Chunks), n.LeafIndex, err)
			}
			inputs[i] = LightSpendInput{Note: n, Path: path}
		}
		tx, rcpt, err := w.CreateLightZKPayment(inputs, root, recipient, ch.SendAmount, ch.Fee, memo)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("chunk %d/%d prove: %w", idx+1, len(plan.Chunks), err)
		}
		txs = append(txs, tx)
		receipts = append(receipts, rcpt)
	}
	return txs, receipts, plan, nil
}

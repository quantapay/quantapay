package zkpool

import (
	"testing"

	"pqpay/pkg/monetary"
	"pqpay/pkg/stark"
)

func TestPlanSplitPaymentAndConsolidationMath(t *testing.T) {
	// Simulate Founder wallet with 97 separate 10.5 QTP reward notes (1,018.5 QTP total).
	const noteVal = 10_5000_0000 // 10.5 QTP
	const fee = 10_000           // 0.0001 QTP
	notes := make([]*ZKNote, 97)
	for i := range notes {
		notes[i] = &ZKNote{
			LeafIndex: uint64(i),
			Value:     noteVal,
		}
	}

	// 1. Auto-split 1,000 QTP across 97 notes using 6 notes/tx!
	const target = 1000 * monetary.AtomicUnitsPerCoin
	plan, err := PlanSplitPayment(notes, target, fee, DefaultMaxInputsPerTx)
	if err != nil {
		t.Fatalf("PlanSplitPayment(1000 QTP): %v", err)
	}
	if plan.TotalSend != target {
		t.Fatalf("TotalSend mismatch: got %d want %d", plan.TotalSend, target)
	}
	// Verify every chunk has <= 6 inputs, strictly disjoint leaf indices, and exact accounting.
	seen := make(map[uint64]bool)
	var sumSent, sumFees uint64
	for ci, ch := range plan.Chunks {
		if len(ch.Notes) == 0 || len(ch.Notes) > DefaultMaxInputsPerTx {
			t.Fatalf("chunk %d invalid input count %d", ci, len(ch.Notes))
		}
		if ch.InputSum != ch.SendAmount+ch.ChangeAmount+ch.Fee {
			t.Fatalf("chunk %d balance conservation broken: in=%d out=%d change=%d fee=%d",
				ci, ch.InputSum, ch.SendAmount, ch.ChangeAmount, ch.Fee)
		}
		for _, n := range ch.Notes {
			if seen[n.LeafIndex] {
				t.Fatalf("duplicate leaf %d across split chunks!", n.LeafIndex)
			}
			seen[n.LeafIndex] = true
		}
		sumSent += ch.SendAmount
		sumFees += ch.Fee
	}
	if sumSent != target {
		t.Fatalf("sumSent %d != target %d", sumSent, target)
	}
	if sumFees != uint64(len(plan.Chunks))*fee {
		t.Fatalf("sumFees %d != %d", sumFees, uint64(len(plan.Chunks))*fee)
	}
	t.Logf("1,000 QTP across 97 notes planned into %d disjoint chunks (total inputs=%d, total fee=%s)",
		len(plan.Chunks), plan.TotalInputNotes, monetary.FormatQTP(plan.TotalFee))

	// 2. Consolidation plan: merge 97 notes into up to 10 consolidated notes (6 notes/tx = 60 notes -> 10 notes).
	cPlan, err := PlanConsolidation(notes, fee, DefaultMaxInputsPerTx, 10)
	if err != nil {
		t.Fatalf("PlanConsolidation: %v", err)
	}
	if len(cPlan.Chunks) != 10 || cPlan.TotalInputNotes != 60 {
		t.Fatalf("unexpected consolidation plan: chunks=%d inputs=%d", len(cPlan.Chunks), cPlan.TotalInputNotes)
	}
	for _, ch := range cPlan.Chunks {
		if ch.ChangeAmount != 0 || ch.SendAmount != ch.InputSum-fee {
			t.Fatalf("expected 0 change consolidation chunk, got send=%d change=%d", ch.SendAmount, ch.ChangeAmount)
		}
	}

	// 3. Insufficient balance cleanly rejected before any STARK proving.
	if _, err := PlanSplitPayment(notes, 1050*monetary.AtomicUnitsPerCoin, fee, DefaultMaxInputsPerTx); err == nil {
		t.Fatalf("expected insufficient balance error")
	}

	// 4. Zero-extra-fee Piggyback Dust-Sweeping:
	//    - Sending 5 QTP from [10, 10, 1, 1] needs 1 note -> stays strictly 1 note (0 piggyback, fast 2,048-row bucket).
	//    - Sending 15 QTP from [10, 10, 1, 1] needs 2 notes (4,096-row bucket, capacity 3) -> sweeps 1 small tail note
	//      into the SAME tx for 0 extra fee and 0 extra STARK rows!
	mixed := []*ZKNote{
		{LeafIndex: 1, Value: 10 * monetary.AtomicUnitsPerCoin},
		{LeafIndex: 2, Value: 10 * monetary.AtomicUnitsPerCoin},
		{LeafIndex: 3, Value: 1 * monetary.AtomicUnitsPerCoin},
		{LeafIndex: 4, Value: 1 * monetary.AtomicUnitsPerCoin},
	}
	p1, err := PlanSplitPayment(mixed, 5*monetary.AtomicUnitsPerCoin, fee, DefaultMaxInputsPerTx)
	if err != nil {
		t.Fatalf("PlanSplitPayment(5 QTP): %v", err)
	}
	if len(p1.Chunks) != 1 || len(p1.Chunks[0].Notes) != 1 || p1.PiggybackedNotes != 0 {
		t.Fatalf("expected 1-note fast path without piggyback, got inputs=%d piggy=%d", len(p1.Chunks[0].Notes), p1.PiggybackedNotes)
	}
	p2, err := PlanSplitPayment(mixed, 15*monetary.AtomicUnitsPerCoin, fee, DefaultMaxInputsPerTx)
	if err != nil {
		t.Fatalf("PlanSplitPayment(15 QTP): %v", err)
	}
	if len(p2.Chunks) != 1 || len(p2.Chunks[0].Notes) != 3 || p2.PiggybackedNotes != 1 {
		t.Fatalf("expected 2-note send to piggyback 1 small tail note into 3-note 4096-row bucket, got inputs=%d piggy=%d",
			len(p2.Chunks[0].Notes), p2.PiggybackedNotes)
	}
	if p2.TotalFee != fee || p2.Chunks[0].ChangeAmount != 6*monetary.AtomicUnitsPerCoin-fee {
		t.Fatalf("unexpected piggyback accounting: fee=%d change=%d", p2.TotalFee, p2.Chunks[0].ChangeAmount)
	}
}

func TestAutoSplitZKPaymentsEndToEndInSingleBlock(t *testing.T) {
	alice, err := GenerateZKWallet()
	if err != nil {
		t.Fatalf("alice: %v", err)
	}
	bob, err := GenerateZKWallet()
	if err != nil {
		t.Fatalf("bob: %v", err)
	}
	pol := monetary.DevnetFullEconomicsPolicy()
	pool := NewZKPool(pol, nil)

	// Mint 4 separate block reward notes to Alice (4 * 45 QTP = 180 QTP across 4 notes).
	for i := 0; i < 4; i++ {
		if _, _, err := pool.ApplyZKBlock(alice.Address(), nil); err != nil {
			t.Fatalf("mine %d: %v", i, err)
		}
	}
	if _, err := alice.Scan(pool); err != nil {
		t.Fatalf("alice scan: %v", err)
	}
	if len(alice.UnspentNotes()) != 4 {
		t.Fatalf("expected 4 unspent notes, got %d", len(alice.UnspentNotes()))
	}

	// Send 120 QTP using maxInputsPerTx = 2 -> splits automatically into 2 disjoint 128-bit zk-STARK txs!
	const sendAmt = 120 * monetary.AtomicUnitsPerCoin
	const fee = 10_000
	txs, receipts, plan, err := alice.CreateAutoSplitZKPayments(pool, bob.Address(), sendAmt, fee, []byte("Auto-Split 120 QTP"), 2)
	if err != nil {
		t.Fatalf("CreateAutoSplitZKPayments: %v", err)
	}
	if len(txs) != 2 || len(receipts) != 2 || len(plan.Chunks) != 2 {
		t.Fatalf("expected 2 split txs, got txs=%d receipts=%d", len(txs), len(receipts))
	}

	// BOTH disjoint split txs apply atomically inside ONE single block!
	if _, _, err := pool.ApplyZKBlock(alice.Address(), txs); err != nil {
		t.Fatalf("ApplyZKBlock with 2 auto-split txs failed: %v", err)
	}

	// Bob scans and receives EXACTLY 120.00000000 QTP!
	if _, err := bob.Scan(pool); err != nil {
		t.Fatalf("bob scan: %v", err)
	}
	if bob.Balance() != sendAmt {
		t.Fatalf("bob balance mismatch: got %s, want %s", monetary.FormatQTP(bob.Balance()), monetary.FormatQTP(sendAmt))
	}

	// Verify BOTH selective payment proofs on-chain!
	var provenSum uint64
	for i, rcpt := range receipts {
		onChain, ok := pool.FindOutputByCommitment(rcpt.Commitment)
		if !ok {
			t.Fatalf("receipt %d commitment not found on-chain", i)
		}
		if err := VerifyPaymentProof(rcpt, onChain, bob.Address()); err != nil {
			t.Fatalf("VerifyPaymentProof(%d): %v", i, err)
		}
		provenSum += rcpt.Value
	}
	if provenSum != sendAmt {
		t.Fatalf("proven receipt sum %d != %d", provenSum, sendAmt)
	}
	if stark.SoundnessBits() < 128 {
		t.Fatalf("expected 128-bit soundness")
	}
}

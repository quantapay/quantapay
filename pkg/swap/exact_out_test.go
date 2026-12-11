package swap

import (
	"testing"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

func TestEURCAndExactOutMerchantIntentSettlement(t *testing.T) {
	maker1, _ := pqcrypto.GenerateIdentity()
	maker2, _ := pqcrypto.GenerateIdentity()
	payer, _ := pqcrypto.GenerateIdentity()
	maker1Addr := zkpool.NewZKWallet(maker1).Address().Encode()
	maker2Addr := zkpool.NewZKWallet(maker2).Address().Encode()
	payerAddr := zkpool.NewZKWallet(payer).Address().Encode()
	merchantBaseAddr := "0x8888999900001111222233334444555566667777"

	reg := NewRegistry()

	// Verify EURC is supported in Create() and defaults to Base / EPHEMERAL_CREATE2.
	_, hlDirect, _ := GenerateSecret()
	createReq, err := SignCreateSwap(payer, &CreateSwapRequest{
		RecipientPKHash:  maker1.SpendPKHash,
		RecipientAddress: maker1Addr,
		QTPAmountAtomic:  5 * monetary.AtomicUnitsPerCoin,
		HashLock:         hlDirect,
		RefundBlocks:     10,
		EVMToken:         "EURC",
		EVMAmount:        "50.00",
		Nonce:            1,
	})
	if err != nil {
		t.Fatalf("SignCreateSwap EURC failed: %v", err)
	}
	directSwap, err := reg.Create(createReq, 1)
	if err != nil {
		t.Fatalf("Create EURC swap failed: %v", err)
	}
	if directSwap.EVMToken != "EURC" || directSwap.EVMChain != "Base" || directSwap.EVMMode != "EPHEMERAL_CREATE2" {
		t.Fatalf("unexpected EURC swap defaults: %+v", directSwap)
	}

	// Verify legacy TakeOfferDigest without Exact-Out fields remains bit-for-bit stable.
	legacyReq := &TakeOfferRequest{
		OfferID:         hlDirect,
		TakerAddress:    payerAddr,
		QTPAmountAtomic: 10 * monetary.AtomicUnitsPerCoin,
		HashLock:        hlDirect,
		Nonce:           7,
	}
	wantLegacyDigest := pqcrypto.HashDomain(CtxOfferTake,
		legacyReq.OfferID[:],
		[]byte(payerAddr),
		[]byte(""),
		legacyReq.HashLock[:],
		legacyReq.XMRRefundPub[:],
		[]byte{0x00, 0xca, 0x9a, 0x3b, 0x00, 0x00, 0x00, 0x00, 7, 0, 0, 0, 0, 0, 0, 0},
	)
	if got := TakeOfferDigest(legacyReq); got != wantLegacyDigest {
		t.Fatalf("legacy TakeOfferDigest changed! got=%s want=%s", got.Hex(), wantLegacyDigest.Hex())
	}

	// Maker1 offers 460.00 EURC/QTP, but only 0.05 QTP max (too small for a 50.00 EURC invoice!).
	offerSmallPost, err := SignPostOffer(maker1, &PostOfferRequest{
		Side:               OfferSideBuyQTP,
		MakerAddress:       maker1Addr,
		MakerLabel:         "EURC-Micro",
		CounterAsset:       "EURC",
		CounterChain:       "Base",
		PricePerQTP:        "460.00",
		MinQTPAtomic:       1_000_000,
		MaxQTPAtomic:       5_000_000, // 0.05 QTP (~23 EURC max)
		AvailableQTPAtomic: 5_000_000,
		TTLBlocks:          500,
		Nonce:              1,
	})
	if err != nil {
		t.Fatalf("SignPostOffer maker1: %v", err)
	}
	if _, err := reg.PostOffer(offerSmallPost, 10); err != nil {
		t.Fatalf("PostOffer maker1: %v", err)
	}

	// Maker2 offers 450.00 EURC/QTP (>2.17% spread below Maker1 460) with ample capacity for 50.00 EURC.
	offerDeepPost, err := SignPostOffer(maker2, &PostOfferRequest{
		Side:               OfferSideBuyQTP,
		MakerAddress:       maker2Addr,
		MakerLabel:         "EURC-Deep",
		CounterAsset:       "EURC",
		CounterChain:       "Base",
		PricePerQTP:        "450.00",
		MinQTPAtomic:       1_000_000,
		MaxQTPAtomic:       10 * monetary.AtomicUnitsPerCoin,
		AvailableQTPAtomic: 10 * monetary.AtomicUnitsPerCoin,
		TTLBlocks:          500,
		Nonce:              1,
	})
	if err != nil {
		t.Fatalf("SignPostOffer maker2: %v", err)
	}
	deepOffer, err := reg.PostOffer(offerDeepPost, 10)
	if err != nil {
		t.Fatalf("PostOffer maker2: %v", err)
	}

	// QuoteExactOut for 50.00 EURC must skip undersized maker1, pick maker2 (ExactFit=true),
	// ceiling-round QTP so QTP * 450 >= 50.00, set 60s expiry, fixed EURC refund, and warn >1.5% spread!
	q := reg.QuoteExactOut(10, "EURC", 50.00, 0)
	if !q.ExactFit || q.BestOffer == nil || q.BestOffer.ID != deepOffer.ID {
		t.Fatalf("expected QuoteExactOut to select deep exact-fit offer: %+v", q)
	}
	outCheck := (float64(q.NeededQTPAtomic) / float64(monetary.AtomicUnitsPerCoin)) * 450.00
	if outCheck < 50.00 {
		t.Fatalf("ceiling rounding failed: %.8f < 50.00", outCheck)
	}
	if !q.SpreadWarning || q.SpreadBps <= MaxSafeSpreadBps {
		t.Fatalf("expected >1.5%% spread warning (bps=%d warn=%v)", q.SpreadBps, q.SpreadWarning)
	}
	if q.QuoteExpiresHeight != 10+DefaultIntentQuoteTTLBlocks || q.RefundAsset != "EURC" || q.RefundPolicy != "REFUND_IN_INVOICE_ASSET" {
		t.Fatalf("unexpected quote expiry/refund policy: %+v", q)
	}

	// Expired exact-out take MUST be rejected.
	_, hlTake, _ := GenerateSecret()
	expiredTake, _ := SignTakeOffer(payer, &TakeOfferRequest{
		OfferID:              deepOffer.ID,
		TakerAddress:         payerAddr,
		QTPAmountAtomic:      q.NeededQTPAtomic,
		HashLock:             hlTake,
		Nonce:                1,
		ExactOutAmount:       "50.00",
		InvoiceID:            "POS-EUR-1001",
		RecipientCounterAddr: merchantBaseAddr,
		ExpiresHeight:        15,
		RefundAsset:          "EURC",
	})
	if _, _, err := reg.TakeOffer(expiredTake, 16); err == nil {
		t.Fatalf("expected expired exact-out quote to be rejected")
	}

	// Underpaying exact-out (50.00 EURC with 1 atomic unit too little QTP) MUST be rejected.
	underTake, _ := SignTakeOffer(payer, &TakeOfferRequest{
		OfferID:              deepOffer.ID,
		TakerAddress:         payerAddr,
		QTPAmountAtomic:      q.NeededQTPAtomic - 1_000_000,
		HashLock:             hlTake,
		Nonce:                2,
		ExactOutAmount:       "50.00",
		InvoiceID:            "POS-EUR-1002",
		RecipientCounterAddr: merchantBaseAddr,
		ExpiresHeight:        30,
	})
	if _, _, err := reg.TakeOffer(underTake, 12); err == nil {
		t.Fatalf("expected exact-out underpayment to be rejected")
	}

	// Exact ceiling-rounded take succeeds & locks ExactOut=true, CounterAmount="50.00", RefundAsset="EURC".
	okTake, _ := SignTakeOffer(payer, &TakeOfferRequest{
		OfferID:              deepOffer.ID,
		TakerAddress:         payerAddr,
		QTPAmountAtomic:      q.NeededQTPAtomic,
		HashLock:             hlTake,
		Nonce:                3,
		ExactOutAmount:       "50.00",
		InvoiceID:            "POS-EUR-1001",
		RecipientCounterAddr: merchantBaseAddr,
		ExpiresHeight:        30,
		RefundAsset:          "EURC",
	})
	fill, _, err := reg.TakeOffer(okTake, 12)
	if err != nil {
		t.Fatalf("exact-out TakeOffer failed: %v", err)
	}
	if !fill.ExactOut || fill.CounterAmount != "50.00" || fill.RefundAsset != "EURC" || fill.InvoiceID != "POS-EUR-1001" {
		t.Fatalf("unexpected exact-out fill: %+v", fill)
	}

	// Replaying the same InvoiceID on a different nonce MUST be rejected!
	_, hlReplay, _ := GenerateSecret()
	replayTake, _ := SignTakeOffer(payer, &TakeOfferRequest{
		OfferID:              deepOffer.ID,
		TakerAddress:         payerAddr,
		QTPAmountAtomic:      q.NeededQTPAtomic,
		HashLock:             hlReplay,
		Nonce:                4,
		ExactOutAmount:       "50.00",
		InvoiceID:            "pos-eur-1001", // case-insensitive duplicate
		RecipientCounterAddr: merchantBaseAddr,
		ExpiresHeight:        30,
	})
	if _, _, err := reg.TakeOffer(replayTake, 13); err == nil {
		t.Fatalf("expected duplicate invoice_id replay to be rejected")
	}
}

package swap

import (
	"testing"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

func TestP2PSwapOrderbookPostTakeLinkCancelAndPersistence(t *testing.T) {
	maker, _ := pqcrypto.GenerateIdentity()
	taker, _ := pqcrypto.GenerateIdentity()
	stranger, _ := pqcrypto.GenerateIdentity()
	makerAddr := zkpool.NewZKWallet(maker).Address().Encode()
	takerAddr := zkpool.NewZKWallet(taker).Address().Encode()

	reg := NewRegistry()

	// 1. Maker posts a SELL_QTP offer supplying 500 QTP for XMR at 0.0025 XMR/QTP.
	postReq, err := SignPostOffer(maker, &PostOfferRequest{
		Side:                  OfferSideSellQTP,
		MakerAddress:          makerAddr,
		MakerCounterpartyAddr: "48edfHu7V9Z84YzzMa6fUueoELZ9ZRXq9VetWzYGzKt52XU5xvqgzYnDK9URnRoJMk1j8nLwEVsaSWJ4fhdUyZijBGUicoD",
		MakerLabel:            "Genesis-Maker-XMR",
		CounterAsset:          "XMR",
		CounterChain:          "Monero",
		PricePerQTP:           "0.0025",
		MinQTPAtomic:          10 * monetary.AtomicUnitsPerCoin,
		MaxQTPAtomic:          250 * monetary.AtomicUnitsPerCoin,
		AvailableQTPAtomic:    500 * monetary.AtomicUnitsPerCoin,
		TTLBlocks:             100,
		Nonce:                 1,
	})
	if err != nil {
		t.Fatalf("SignPostOffer: %v", err)
	}
	offer, err := reg.PostOffer(postReq, 10)
	if err != nil {
		t.Fatalf("PostOffer: %v", err)
	}
	if offer.Status != OfferStatusOpen || offer.AvailableQTPAtomic != 500*monetary.AtomicUnitsPerCoin {
		t.Fatalf("unexpected offer: %+v", offer)
	}

	// 2. Taker buys 100 QTP (paying 0.25 XMR) -> liquidity atomically drops to 400 QTP!
	_, hashLock, err := GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret: %v", err)
	}
	takeReq, err := SignTakeOffer(taker, &TakeOfferRequest{
		OfferID:         offer.ID,
		TakerAddress:    takerAddr,
		QTPAmountAtomic: 100 * monetary.AtomicUnitsPerCoin,
		HashLock:        hashLock,
		Nonce:           1,
	})
	if err != nil {
		t.Fatalf("SignTakeOffer: %v", err)
	}
	fill, updatedOffer, err := reg.TakeOffer(takeReq, 12)
	if err != nil {
		t.Fatalf("TakeOffer: %v", err)
	}
	if fill.CounterAmount != "0.25" || fill.Status != FillStatusRequested {
		t.Fatalf("unexpected fill: %+v", fill)
	}
	if updatedOffer.AvailableQTPAtomic != 400*monetary.AtomicUnitsPerCoin || updatedOffer.FillCount != 1 {
		t.Fatalf("unexpected updated offer: %+v", updatedOffer)
	}

	// 3. Maker locks the matching QTP HTLC swap and links it to the fill!
	createSwapReq, err := SignCreateSwap(maker, &CreateSwapRequest{
		Direction:        "QTP_TO_ZEC",
		RecipientPKHash:  taker.SpendPKHash,
		RecipientAddress: takerAddr,
		QTPAmountAtomic:  fill.QTPAmountAtomic,
		HashLock:         fill.HashLock,
		EVMChain:         "Monero",
		EVMToken:         "XMR",
		EVMAmount:        fill.CounterAmount,
		EVMMode:          "STANDARD_HTLC",
		RefundBlocks:     40,
		Nonce:            7,
	})
	if err != nil {
		t.Fatalf("SignCreateSwap: %v", err)
	}
	sw, err := reg.Create(createSwapReq, 13)
	if err != nil {
		t.Fatalf("reg.Create: %v", err)
	}
	linkReq, err := SignLinkFill(maker, fill.ID, sw.ID)
	if err != nil {
		t.Fatalf("SignLinkFill: %v", err)
	}
	linked, err := reg.LinkFillSwap(linkReq)
	if err != nil {
		t.Fatalf("LinkFillSwap: %v", err)
	}
	if linked.Status != FillStatusLocked || linked.SwapID != sw.ID {
		t.Fatalf("unexpected linked fill: %+v", linked)
	}

	// 4. Stranger MUST NOT be allowed to cancel Maker's offer!
	badCancel, _ := SignCancelOffer(stranger, offer.ID)
	if _, err := reg.CancelOffer(badCancel); err == nil {
		t.Fatalf("SECURITY FAILURE: stranger canceled Maker's offer!")
	}

	// 5. Snapshot & Restore round-trip preserves offers + fills!
	restored := Restore(reg.Snapshot())
	if got := restored.ListOffers(15, "XMR", OfferSideSellQTP); len(got) != 1 || got[0].AvailableQTPAtomic != 400*monetary.AtomicUnitsPerCoin {
		t.Fatalf("restored offers mismatch: %+v", got)
	}
	if got := restored.ListFills(offer.ID, taker.SpendPKHash); len(got) != 1 || got[0].SwapID != sw.ID {
		t.Fatalf("restored fills mismatch: %+v", got)
	}

	// 6. Maker cancels remaining liquidity cleanly.
	cancelReq, _ := SignCancelOffer(maker, offer.ID)
	canceled, err := restored.CancelOffer(cancelReq)
	if err != nil || canceled.Status != OfferStatusCanceled {
		t.Fatalf("CancelOffer failed: err=%v offer=%+v", err, canceled)
	}
}

package swap

import (
	"math"
	"strings"
	"testing"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

// TestOrderbookMarksEscrowClaimedFillCompleted verifies R8-P5-1.
func TestOrderbookMarksEscrowClaimedFillCompleted(t *testing.T) {
	maker, _ := pqcrypto.GenerateIdentity()
	taker, _ := pqcrypto.GenerateIdentity()
	reg := NewRegistry()

	offerReq, err := SignPostOffer(maker, &PostOfferRequest{
		Side:               OfferSideSellQTP,
		MakerAddress:       zkpool.NewZKWallet(maker).Address().Encode(),
		CounterAsset:       "USDC",
		CounterChain:       "base",
		PricePerQTP:        "10.00",
		AvailableQTPAtomic: 1_000_000_000,
		MinQTPAtomic:       100_000_000,
		MaxQTPAtomic:       1_000_000_000,
		TTLBlocks:          100,
		Nonce:              1,
	})
	if err != nil {
		t.Fatalf("SignPostOffer: %v", err)
	}
	offer, err := reg.PostOffer(offerReq, 1)
	if err != nil {
		t.Fatalf("PostOffer: %v", err)
	}
	_, hl, err := GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret: %v", err)
	}
	takerAddr := zkpool.NewZKWallet(taker).Address().Encode()
	takeReq, err := SignTakeOffer(taker, &TakeOfferRequest{
		OfferID:         offer.ID,
		TakerAddress:    takerAddr,
		QTPAmountAtomic: 200_000_000,
		HashLock:        hl,
		Nonce:           1,
	})
	if err != nil {
		t.Fatalf("SignTakeOffer: %v", err)
	}
	fill, _, err := reg.TakeOffer(takeReq, 2)
	if err != nil {
		t.Fatalf("TakeOffer: %v", err)
	}
	swapID := pqcrypto.HashDomain("r8.escrow.swap")
	reg.mu.Lock()
	reg.swaps[swapID] = &Swap{
		ID:              swapID,
		QTPAmountAtomic: fill.QTPAmountAtomic,
		HashLock:        fill.HashLock,
		Status:          StatusEscrowClaimed,
	}
	reg.mu.Unlock()

	linkReq, err := SignLinkFill(maker, fill.ID, swapID)
	if err != nil {
		t.Fatalf("SignLinkFill: %v", err)
	}
	linked, err := reg.LinkFillSwap(linkReq)
	if err != nil {
		t.Fatalf("LinkFillSwap: %v", err)
	}
	if linked.Status != FillStatusCompleted {
		t.Fatalf("HIGH (R8-P5-1): expected LinkFillSwap status COMPLETED for StatusEscrowClaimed, got %s", linked.Status)
	}
	fills := reg.ListFills(offer.ID, pqcrypto.Hash{})
	if len(fills) != 1 || fills[0].Status != FillStatusCompleted {
		t.Fatalf("HIGH (R8-P5-1): expected ListFills status COMPLETED, got %+v", fills)
	}
}

// TestCeilQTPAtomicDoesNotOverflowOrHang verifies R8-P5-2.
func TestCeilQTPAtomicDoesNotOverflowOrHang(t *testing.T) {
	if got := ceilQTPAtomic(math.MaxFloat64, 1e-10); got != 0 {
		t.Fatalf("MEDIUM (R8-P5-2): expected 0 on huge exactOut overflow, got %d", got)
	}
	if got := ceilQTPAtomic(1e15, 1e-12); got != 0 {
		t.Fatalf("MEDIUM (R8-P5-2): expected 0 when raw >= 2^56, got %d", got)
	}
	if got := ceilQTPAtomic(math.Inf(1), 1.0); got != 0 {
		t.Fatalf("MEDIUM (R8-P5-2): expected 0 on Inf input, got %d", got)
	}
}

// TestBuildZECHTLCScriptMinimalLocktimePush verifies R8-P5-3.
func TestBuildZECHTLCScriptMinimalLocktimePush(t *testing.T) {
	_, hl, err := GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret: %v", err)
	}
	pubA := "02" + strings.Repeat("11", 32)
	pubB := "03" + strings.Repeat("22", 32)
	res, err := BuildZECHTLCScript(hl, pubA, pubB, 5)
	if err != nil {
		t.Fatalf("BuildZECHTLCScript: %v", err)
	}
	// OP_ELSE (67) followed by minimal OP_5 (55) and OP_CHECKLOCKTIMEVERIFY (b1).
	if !strings.Contains(res.RedeemScriptHex, "6755b175") {
		t.Fatalf("LOW (R8-P5-3): expected minimal OP_5 push (6755b175) in ZEC redeem script, got %s", res.RedeemScriptHex)
	}
}

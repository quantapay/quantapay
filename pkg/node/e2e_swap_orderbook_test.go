package node

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/swap"
	"pqpay/pkg/zkpool"
)

// TestE2EOrderbookHTLCFullLifecycleCompletion verifies the complete cross-component flow:
// Maker PostOffer -> Taker GenerateSecret (NIST SHA-256, R8-P8-1) & TakeOffer ->
// Maker L1 Escrow FundingTx + LinkFillSwap -> Taker ClaimSwap -> FillStatusCompleted (R8-P5-1)
// with zero inflation on strict MainnetChainID.
func TestE2EOrderbookHTLCFullLifecycleCompletion(t *testing.T) {
	pol := monetary.MainnetPolicy()
	pol.InitialReward = 50 * monetary.AtomicUnitsPerCoin
	pol.RewardBatchEpochBlocks = 0
	pol.RewardBatchActivationHeight = 0

	d, err := Start(Config{
		DataDir:                 t.TempDir(),
		ChainID:                 zkpool.MainnetChainID,
		P2PListen:               "127.0.0.1:0",
		RPCListen:               "127.0.0.1:0",
		BlockInterval:           time.Hour,
		Policy:                  pol,
		EnableExperimentalSwaps: false,
	})
	if err != nil {
		t.Fatalf("start mainnet daemon: %v", err)
	}
	defer d.Stop()
	base := "http://" + d.RPCAddr()

	makerID, _ := pqcrypto.GenerateIdentity()
	maker := zkpool.NewZKWallet(makerID)
	takerID, _ := pqcrypto.GenerateIdentity()
	taker := zkpool.NewZKWallet(takerID)

	swapAmt := 20 * monetary.AtomicUnitsPerCoin
	fundTestWalletOnDaemon(t, d, maker, 25*monetary.AtomicUnitsPerCoin)

	// 1. Maker posts SELL_QTP offer for Base USDC.
	postOfferReq, err := swap.SignPostOffer(makerID, &swap.PostOfferRequest{
		Side:               swap.OfferSideSellQTP,
		MakerAddress:       maker.Address().Encode(),
		MakerLabel:         "E2E-HTLC-Maker",
		CounterAsset:       "USDC",
		CounterChain:       "Base",
		PricePerQTP:        "2.00",
		MinQTPAtomic:       5 * monetary.AtomicUnitsPerCoin,
		MaxQTPAtomic:       50 * monetary.AtomicUnitsPerCoin,
		AvailableQTPAtomic: 50 * monetary.AtomicUnitsPerCoin,
		TTLBlocks:          500,
		Nonce:              1,
	})
	if err != nil {
		t.Fatalf("SignPostOffer: %v", err)
	}
	var offerRes struct {
		Offer *swap.SwapOffer `json:"offer"`
	}
	postJSONDecode(t, base+"/api/swaps/offers/post", postOfferReq, &offerRes)
	if offerRes.Offer == nil || offerRes.Offer.Status != swap.OfferStatusOpen {
		t.Fatalf("unexpected posted offer: %+v", offerRes)
	}

	// 2. Taker generates NIST SHA-256 secret (R8-P8-1) & takes offer.
	preimage, hashLock, err := swap.GenerateSecret()
	if err != nil {
		t.Fatalf("GenerateSecret: %v", err)
	}
	takeReq, err := swap.SignTakeOffer(takerID, &swap.TakeOfferRequest{
		OfferID:         offerRes.Offer.ID,
		TakerAddress:    taker.Address().Encode(),
		QTPAmountAtomic: swapAmt,
		HashLock:        hashLock,
		Nonce:           1,
	})
	if err != nil {
		t.Fatalf("SignTakeOffer: %v", err)
	}
	var takeRes struct {
		Fill *swap.SwapOrderFill `json:"fill"`
	}
	postJSONDecode(t, base+"/api/swaps/offers/take", takeReq, &takeRes)
	if takeRes.Fill == nil || takeRes.Fill.Status != swap.FillStatusRequested {
		t.Fatalf("unexpected take fill: %+v", takeRes)
	}

	// 3. Maker builds real L1 escrow FundingTx, submits /api/swaps/create, mines, and links fill.
	reqUnsigned := &swap.CreateSwapRequest{
		Direction:              "QTP_TO_EVM",
		RecipientPKHash:        takerID.SpendPKHash,
		RecipientAddress:       taker.Address().Encode(),
		RefundAddress:          maker.Address().Encode(),
		QTPAmountAtomic:        swapAmt,
		HashLock:               hashLock,
		EVMChain:               "Base",
		EVMToken:               "USDC",
		EVMAmount:              takeRes.Fill.CounterAmount,
		RefundBlocks:           swap.MinStrictRefundBlocks,
		CounterpartyTimeoutSec: 129_600,
		SwapRole:               swap.RoleResponderSecond,
		Nonce:                  7101,
	}
	signedReq, err := swap.SignCreateSwap(makerID, reqUnsigned)
	if err != nil {
		t.Fatalf("SignCreateSwap: %v", err)
	}
	swapID, _, escrowMemo, err := swap.ComputeEscrowBinding(makerID.SpendPKHash, signedReq)
	if err != nil {
		t.Fatalf("ComputeEscrowBinding: %v", err)
	}
	fundingTx, err := zkpool.CreateSwapFundingTx(maker, d.pool, escrowMemo, swapAmt, d.EffectiveMinFee())
	if err != nil {
		t.Fatalf("CreateSwapFundingTx: %v", err)
	}
	signedReq.FundingTx = fundingTx
	postExpectOK(t, base+"/api/swaps/create", signedReq)

	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("ProduceBlockNow lock: %v", err)
	}
	linkReq, err := swap.SignLinkFill(makerID, takeRes.Fill.ID, swapID)
	if err != nil {
		t.Fatalf("SignLinkFill: %v", err)
	}
	postExpectOK(t, base+"/api/swaps/offers/link", linkReq)

	fills := d.swaps.ListFills(offerRes.Offer.ID, pqcrypto.Hash{})
	if len(fills) != 1 || fills[0].Status != swap.FillStatusLocked || fills[0].SwapID != swapID {
		t.Fatalf("expected linked fill in SWAP_INTENT_LINKED, got %+v", fills)
	}

	// 4. Taker claims with preimage -> block commits EscrowRelease -> Fill transitions to COMPLETED (R8-P5-1).
	mintedBefore := d.pool.TotalMinted()
	claimReq, err := swap.SignClaimSwap(takerID, swapID, preimage[:])
	if err != nil {
		t.Fatalf("SignClaimSwap: %v", err)
	}
	postExpectOK(t, base+"/api/swaps/claim", claimReq)

	claimBlk, err := d.ProduceBlockNow()
	if err != nil {
		t.Fatalf("ProduceBlockNow claim: %v", err)
	}
	if len(claimBlk.EscrowReleases) != 1 {
		t.Fatalf("expected 1 EscrowRelease, got %d", len(claimBlk.EscrowReleases))
	}
	if d.pool.TotalMinted()-mintedBefore != pol.InitialReward {
		t.Fatalf("inflation check failed: minted delta=%d want %d", d.pool.TotalMinted()-mintedBefore, pol.InitialReward)
	}

	// Verify Taker received exact swapAmt.
	if _, err := taker.Scan(d.pool); err != nil {
		t.Fatalf("taker.Scan: %v", err)
	}
	if taker.Balance() != swapAmt {
		t.Fatalf("taker balance=%d, want %d", taker.Balance(), swapAmt)
	}

	// Verify orderbook fill transitioned automatically to FillStatusCompleted (R8-P5-1).
	fillsAfter := d.swaps.ListFills(offerRes.Offer.ID, pqcrypto.Hash{})
	if len(fillsAfter) != 1 || fillsAfter[0].Status != swap.FillStatusCompleted {
		t.Fatalf("R8-P5-1 regression: expected fill status COMPLETED after claim, got %+v", fillsAfter)
	}
}

// TestE2EOrderbookXMRSplitKeyFullLifecycle verifies both Claim and Refund paths of
// XMR_ED25519 split-key atomic swaps across Orderbook + L1 Escrow (R8-P9-1):
// Taker sends empty XMRRefundPub in TakeOffer; Maker independently generates own (s_B, P_B)
// via swap.GenerateXMRKeyShare(); both parties recover the exact combined Monero spend key.
func TestE2EOrderbookXMRSplitKeyFullLifecycle(t *testing.T) {
	pol := monetary.DevnetStreamingPolicy()
	pol.InitialReward = 50 * monetary.AtomicUnitsPerCoin

	d, err := Start(Config{
		DataDir:       t.TempDir(),
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		BlockInterval: time.Hour,
		Policy:        pol,
	})
	if err != nil {
		t.Fatalf("start daemon: %v", err)
	}
	defer d.Stop()
	base := "http://" + d.RPCAddr()

	makerID, _ := pqcrypto.GenerateIdentity()
	maker := zkpool.NewZKWallet(makerID)
	takerID, _ := pqcrypto.GenerateIdentity()
	taker := zkpool.NewZKWallet(takerID)

	fundTestWalletOnDaemon(t, d, maker, 40*monetary.AtomicUnitsPerCoin)

	postOfferReq, err := swap.SignPostOffer(makerID, &swap.PostOfferRequest{
		Side:               swap.OfferSideSellQTP,
		MakerAddress:       maker.Address().Encode(),
		MakerLabel:         "E2E-XMR-Maker",
		CounterAsset:       "XMR",
		CounterChain:       "Monero",
		PricePerQTP:        "0.002",
		MinQTPAtomic:       5 * monetary.AtomicUnitsPerCoin,
		MaxQTPAtomic:       50 * monetary.AtomicUnitsPerCoin,
		AvailableQTPAtomic: 100 * monetary.AtomicUnitsPerCoin,
		TTLBlocks:          500,
		Nonce:              1,
	})
	if err != nil {
		t.Fatalf("SignPostOffer: %v", err)
	}
	var offerRes struct {
		Offer *swap.SwapOffer `json:"offer"`
	}
	postJSONDecode(t, base+"/api/swaps/offers/post", postOfferReq, &offerRes)

	decodePub := func(hexStr string) pqcrypto.Hash {
		b, err := hex.DecodeString(strings.TrimPrefix(hexStr, "0x"))
		if err != nil || len(b) != 32 {
			t.Fatalf("bad hex32 %q: %v", hexStr, err)
		}
		var h pqcrypto.Hash
		copy(h[:], b)
		return h
	}

	// --- Subtest A: Claim path (Taker reveals s_A; Maker reconstructs shared XMR wallet) ---
	takerXMR1, err := swap.GenerateXMRKeyShare()
	if err != nil {
		t.Fatalf("GenerateXMRKeyShare taker1: %v", err)
	}
	takeReq1, err := swap.SignTakeOffer(takerID, &swap.TakeOfferRequest{
		OfferID:         offerRes.Offer.ID,
		TakerAddress:    taker.Address().Encode(),
		QTPAmountAtomic: 10 * monetary.AtomicUnitsPerCoin,
		HashLock:        decodePub(takerXMR1.PublicSpendHex),
		// XMRRefundPub intentionally EMPTY (R8-P9-1): Maker MUST generate own independent key share!
		Nonce: 1,
	})
	if err != nil {
		t.Fatalf("SignTakeOffer1: %v", err)
	}
	var takeRes1 struct {
		Fill *swap.SwapOrderFill `json:"fill"`
	}
	postJSONDecode(t, base+"/api/swaps/offers/take", takeReq1, &takeRes1)
	if !takeRes1.Fill.XMRRefundPub.IsZero() {
		t.Fatal("expected empty XMRRefundPub from taker TakeOffer (R8-P9-1)")
	}

	// Maker generates independent key share (s_B, P_B, v_B) and builds shared Monero address.
	makerXMR1, err := swap.GenerateXMRKeyShare()
	if err != nil {
		t.Fatalf("GenerateXMRKeyShare maker1: %v", err)
	}
	shared1, err := swap.BuildSharedXMRAddress(takerXMR1.PublicSpendHex, makerXMR1.PublicSpendHex, takerXMR1.PrivateViewHex, makerXMR1.PrivateViewHex)
	if err != nil {
		t.Fatalf("BuildSharedXMRAddress1: %v", err)
	}

	xmrAmt1 := 10 * monetary.AtomicUnitsPerCoin
	req1, _ := swap.SignCreateSwap(makerID, &swap.CreateSwapRequest{
		Direction:        "QTP_TO_XMR",
		RecipientPKHash:  takerID.SpendPKHash,
		RecipientAddress: taker.Address().Encode(),
		RefundAddress:    maker.Address().Encode(),
		QTPAmountAtomic:  xmrAmt1,
		HashLock:         decodePub(takerXMR1.PublicSpendHex),
		XMRRefundPub:     decodePub(makerXMR1.PublicSpendHex),
		EVMToken:         "XMR",
		EVMMode:          "XMR_ED25519",
		RefundBlocks:     4,
		PunishBlocks:     4,
		Nonce:            8201,
	})
	swapID1, _, memo1, err := swap.ComputeEscrowBinding(makerID.SpendPKHash, req1)
	if err != nil {
		t.Fatalf("ComputeEscrowBinding1: %v", err)
	}
	fund1, err := zkpool.CreateSwapFundingTx(maker, d.pool, memo1, xmrAmt1, d.EffectiveMinFee())
	if err != nil {
		t.Fatalf("CreateSwapFundingTx1: %v", err)
	}
	req1.FundingTx = fund1
	postExpectOK(t, base+"/api/swaps/create", req1)
	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("ProduceBlockNow lock1: %v", err)
	}
	link1, _ := swap.SignLinkFill(makerID, takeRes1.Fill.ID, swapID1)
	postExpectOK(t, base+"/api/swaps/offers/link", link1)

	// Taker reveals s_A on QuantaPay to claim QTP.
	sABytes, _ := hex.DecodeString(takerXMR1.PrivateSpendHex)
	claim1, _ := swap.SignClaimSwap(takerID, swapID1, sABytes)
	postExpectOK(t, base+"/api/swaps/claim", claim1)
	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("ProduceBlockNow claim1: %v", err)
	}
	if _, err := taker.Scan(d.pool); err != nil {
		t.Fatalf("taker.Scan1: %v", err)
	}
	if taker.Balance() != xmrAmt1 {
		t.Fatalf("taker balance after XMR claim=%d want %d", taker.Balance(), xmrAmt1)
	}

	// Maker extracts revealed s_A from on-chain swap record & reconstructs full Monero spend key!
	sw1, ok := d.swaps.Get(swapID1)
	if !ok || sw1.Status != swap.StatusEscrowClaimed || sw1.RevealedPreimage == "" {
		t.Fatalf("expected CLAIMED XMR swap with revealed s_A, got ok=%v sw=%+v", ok, sw1)
	}
	rec1, err := swap.CombineXMRSwapKeys(sw1.RevealedPreimage, makerXMR1.PrivateSpendHex, takerXMR1.PrivateViewHex, makerXMR1.PrivateViewHex)
	if err != nil {
		t.Fatalf("CombineXMRSwapKeys1: %v", err)
	}
	if rec1.MainnetAddress != shared1.MainnetAddress || rec1.CombinedPublicSpendHex != shared1.CombinedPublicSpendHex {
		t.Fatalf("Maker XMR recovery mismatch: rec=%s shared=%s", rec1.MainnetAddress, shared1.MainnetAddress)
	}
	fillsAfter1 := d.swaps.ListFills(offerRes.Offer.ID, pqcrypto.Hash{})
	if len(fillsAfter1) != 1 || fillsAfter1[0].Status != swap.FillStatusCompleted {
		t.Fatalf("expected XMR claim fill status COMPLETED, got %+v", fillsAfter1)
	}

	// --- Subtest B: Refund path (Maker reveals s_B after RefundHeight; Taker reconstructs shared XMR wallet) ---
	if _, err := maker.Scan(d.pool); err != nil {
		t.Fatalf("maker.Scan before refund swap: %v", err)
	}
	makerBefore := maker.Balance()
	takerXMR2, _ := swap.GenerateXMRKeyShare()
	makerXMR2, _ := swap.GenerateXMRKeyShare()
	shared2, err := swap.BuildSharedXMRAddress(takerXMR2.PublicSpendHex, makerXMR2.PublicSpendHex, takerXMR2.PrivateViewHex, makerXMR2.PrivateViewHex)
	if err != nil {
		t.Fatalf("BuildSharedXMRAddress2: %v", err)
	}
	xmrAmt2 := 8 * monetary.AtomicUnitsPerCoin
	fee2 := d.EffectiveMinFee()
	req2, _ := swap.SignCreateSwap(makerID, &swap.CreateSwapRequest{
		Direction:        "QTP_TO_XMR",
		RecipientPKHash:  takerID.SpendPKHash,
		RecipientAddress: taker.Address().Encode(),
		RefundAddress:    maker.Address().Encode(),
		QTPAmountAtomic:  xmrAmt2,
		HashLock:         decodePub(takerXMR2.PublicSpendHex),
		XMRRefundPub:     decodePub(makerXMR2.PublicSpendHex),
		EVMToken:         "XMR",
		EVMMode:          "XMR_ED25519",
		RefundBlocks:     4,
		PunishBlocks:     4,
		Nonce:            8202,
	})
	swapID2, _, memo2, _ := swap.ComputeEscrowBinding(makerID.SpendPKHash, req2)
	fund2, err := zkpool.CreateSwapFundingTx(maker, d.pool, memo2, xmrAmt2, fee2)
	if err != nil {
		t.Fatalf("CreateSwapFundingTx2: %v", err)
	}
	req2.FundingTx = fund2
	postExpectOK(t, base+"/api/swaps/create", req2)
	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("ProduceBlockNow lock2: %v", err)
	}
	sw2Locked, _ := d.swaps.Get(swapID2)
	for d.pool.Height()+1 < sw2Locked.RefundHeight {
		if _, err := d.ProduceBlockNow(); err != nil {
			t.Fatalf("ProduceBlockNow advance refund: %v", err)
		}
	}

	sBBytes, _ := hex.DecodeString(makerXMR2.PrivateSpendHex)
	refReq, err := swap.SignRefundSwapWithSecret(makerID, swapID2, sw2Locked.RefundHeight, sBBytes)
	if err != nil {
		t.Fatalf("SignRefundSwapWithSecret: %v", err)
	}
	rawRef, _ := json.Marshal(refReq)
	rResp, err := http.Post(base+"/api/swaps/refund", "application/json", bytes.NewReader(rawRef))
	if err != nil {
		t.Fatalf("POST /api/swaps/refund: %v", err)
	}
	rResp.Body.Close()
	if rResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/swaps/refund status=%d", rResp.StatusCode)
	}
	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("ProduceBlockNow refund2: %v", err)
	}
	if _, err := maker.Scan(d.pool); err != nil {
		t.Fatalf("maker.Scan post-refund: %v", err)
	}
	if maker.Balance() != makerBefore-fee2 {
		t.Fatalf("maker balance after XMR refund=%d want %d (before=%d fee=%d)", maker.Balance(), makerBefore-fee2, makerBefore, fee2)
	}

	sw2, ok := d.swaps.Get(swapID2)
	if !ok || sw2.Status != swap.StatusEscrowRefunded || sw2.RevealedRefundSecret == "" {
		t.Fatalf("expected REFUNDED XMR swap with revealed s_B, got ok=%v sw=%+v", ok, sw2)
	}
	rec2, err := swap.CombineXMRSwapKeys(takerXMR2.PrivateSpendHex, sw2.RevealedRefundSecret, takerXMR2.PrivateViewHex, makerXMR2.PrivateViewHex)
	if err != nil {
		t.Fatalf("CombineXMRSwapKeys2: %v", err)
	}
	if rec2.MainnetAddress != shared2.MainnetAddress || rec2.CombinedPublicSpendHex != shared2.CombinedPublicSpendHex {
		t.Fatalf("Taker XMR recovery mismatch: rec=%s shared=%s", rec2.MainnetAddress, shared2.MainnetAddress)
	}
}

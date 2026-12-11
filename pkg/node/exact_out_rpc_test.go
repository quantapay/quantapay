package node

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/oracle"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/swap"
	"pqpay/pkg/zkpool"
)

func TestExactOutStableQuoteEURCAndSpreadWarningRPC(t *testing.T) {
	d, err := Start(Config{
		DataDir:           t.TempDir(),
		P2PListen:         "127.0.0.1:0",
		RPCListen:         "127.0.0.1:0",
		Validator:         false,
		BlockInterval:     time.Hour,
		OracleEpochBlocks: 4,
	})
	if err != nil {
		t.Fatalf("Start daemon: %v", err)
	}
	defer d.Stop()

	// Seed BFT oracle TWAP to $500.00/QTP so we can verify >1.5% spread warnings cleanly.
	weights := map[pqcrypto.Hash]uint64{d.ValidatorID(): 1_000_000}
	vote, err := oracle.SignPriceVote(d.identity, d.oracle.EpochForHeight(d.Pool().Height()), 500*oracle.MicroUSDPerUSD)
	if err != nil {
		t.Fatalf("SignPriceVote: %v", err)
	}
	if err := d.oracle.ApplyVote(vote, 1, weights); err != nil {
		t.Fatalf("ApplyVote: %v", err)
	}
	d.oracle.OnBlockFinalized(4, weights)

	maker, _ := pqcrypto.GenerateIdentity()
	makerAddr := zkpool.NewZKWallet(maker).Address().Encode()

	// 1. Post an EU MiCA EURC BUY_QTP solver quote @ 460.00 EURC/QTP on Base.
	eurOffer, err := swap.SignPostOffer(maker, &swap.PostOfferRequest{
		Side:               swap.OfferSideBuyQTP,
		MakerAddress:       makerAddr,
		MakerLabel:         "EU-Solver-EURC",
		CounterAsset:       "EURC",
		CounterChain:       "Base",
		PricePerQTP:        "460.00",
		MinQTPAtomic:       1_000_000,
		MaxQTPAtomic:       100 * monetary.AtomicUnitsPerCoin,
		AvailableQTPAtomic: 100 * monetary.AtomicUnitsPerCoin,
		TTLBlocks:          500,
		Nonce:              1,
	})
	if err != nil {
		t.Fatalf("SignPostOffer EURC: %v", err)
	}
	body, _ := json.Marshal(eurOffer)
	resp, err := http.Post("http://"+d.RPCAddr()+"/api/swaps/offers/post", "application/json", bytes.NewReader(body))
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("POST EURC offer failed: err=%v resp=%v", err, resp)
	}
	_ = resp.Body.Close()

	// Query exact_out=50.00 EURC -> ceiling QTP guaranteed >= 50.00 EURC, eu_mica_compliant=true, refund_asset=EURC.
	qEurResp, err := http.Get("http://" + d.RPCAddr() + "/api/commerce/stable-quote?asset=EURC&exact_out=50.00")
	if err != nil {
		t.Fatalf("GET EURC quote: %v", err)
	}
	defer qEurResp.Body.Close()
	if qEurResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for EURC quote, got %d", qEurResp.StatusCode)
	}
	var qEur struct {
		Asset              string `json:"asset"`
		QTPAmountAtomic    uint64 `json:"qtp_amount_atomic"`
		ExactOut           bool   `json:"exact_out"`
		ExactFit           bool   `json:"exact_fit"`
		SpreadBps          uint64 `json:"spread_bps"`
		SpreadWarning      bool   `json:"spread_warning"`
		QuoteExpiresHeight uint64 `json:"quote_expires_height"`
		QuoteTTLSeconds    uint64 `json:"quote_ttl_seconds"`
		RefundAsset        string `json:"refund_asset"`
		RefundPolicy       string `json:"refund_policy"`
		EUMiCACompliant    bool   `json:"eu_mica_compliant"`
	}
	if err := json.NewDecoder(qEurResp.Body).Decode(&qEur); err != nil {
		t.Fatalf("decode EURC quote: %v", err)
	}
	if qEur.Asset != "EURC" || !qEur.ExactOut || !qEur.ExactFit || !qEur.EUMiCACompliant ||
		qEur.RefundAsset != "EURC" || qEur.RefundPolicy != "REFUND_IN_INVOICE_ASSET" ||
		qEur.QuoteTTLSeconds != 60 || qEur.QuoteExpiresHeight == 0 {
		t.Fatalf("unexpected EURC quote payload: %+v", qEur)
	}
	if gotEur := (float64(qEur.QTPAmountAtomic) / float64(monetary.AtomicUnitsPerCoin)) * 460.00; gotEur < 50.00 {
		t.Fatalf("EURC exact_out underpaid: %.8f < 50.00", gotEur)
	}

	// 2. Post a wide-spread USDC offer @ $485/QTP vs $500 TWAP (3.00% = 300 bps > 150 bps) -> spread_warning=true!
	usdOffer, err := swap.SignPostOffer(maker, &swap.PostOfferRequest{
		Side:               swap.OfferSideBuyQTP,
		MakerAddress:       makerAddr,
		MakerLabel:         "Wide-USDC",
		CounterAsset:       "USDC",
		CounterChain:       "Base",
		PricePerQTP:        "485.00",
		MinQTPAtomic:       1_000_000,
		MaxQTPAtomic:       100 * monetary.AtomicUnitsPerCoin,
		AvailableQTPAtomic: 100 * monetary.AtomicUnitsPerCoin,
		TTLBlocks:          500,
		Nonce:              2,
	})
	if err != nil {
		t.Fatalf("SignPostOffer USDC: %v", err)
	}
	body2, _ := json.Marshal(usdOffer)
	resp2, err := http.Post("http://"+d.RPCAddr()+"/api/swaps/offers/post", "application/json", bytes.NewReader(body2))
	if err != nil || resp2.StatusCode != http.StatusOK {
		t.Fatalf("POST USDC offer failed: err=%v resp=%v", err, resp2)
	}
	_ = resp2.Body.Close()

	qUsdResp, err := http.Get("http://" + d.RPCAddr() + "/api/commerce/stable-quote?asset=USDC&amount_usd=50.00")
	if err != nil {
		t.Fatalf("GET USDC quote: %v", err)
	}
	defer qUsdResp.Body.Close()
	var qUsd struct {
		Asset           string `json:"asset"`
		QTPAmountAtomic uint64 `json:"qtp_amount_atomic"`
		SpreadBps       uint64 `json:"spread_bps"`
		SpreadWarning   bool   `json:"spread_warning"`
		EUMiCACompliant bool   `json:"eu_mica_compliant"`
	}
	if err := json.NewDecoder(qUsdResp.Body).Decode(&qUsd); err != nil {
		t.Fatalf("decode USDC quote: %v", err)
	}
	if !qUsd.SpreadWarning || qUsd.SpreadBps != 300 || !qUsd.EUMiCACompliant {
		t.Fatalf("expected 300 bps spread warning for USDC vs $500 TWAP: %+v", qUsd)
	}
}

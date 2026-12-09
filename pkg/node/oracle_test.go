package node

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/oracle"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/swap"
	"pqpay/pkg/zkpool"
)

func TestOracleBFTTWAPAutoMinTxFeePersistenceAndStableQuote(t *testing.T) {
	dirs := []string{t.TempDir(), t.TempDir(), t.TempDir()}
	roster := make([]string, 3)
	for i := 0; i < 3; i++ {
		d, err := Start(Config{
			DataDir:           dirs[i],
			P2PListen:         "127.0.0.1:0",
			RPCListen:         "127.0.0.1:0",
			Validator:         false,
			BlockInterval:     400 * time.Millisecond,
			OracleEpochBlocks: 4,
		})
		if err != nil {
			t.Fatalf("init id %d: %v", i, err)
		}
		roster[i] = d.ValidatorID().Hex()
		d.Stop()
	}

	// Start 3 BFT validators where ALL 3 auto-report $500/QTP (500_000_000 microUSD) every 4-block oracle epoch!
	nodes := make([]*Daemon, 3)
	var err error
	price500 := 500 * oracle.MicroUSDPerUSD
	nodes[0], err = Start(Config{
		DataDir:             dirs[0],
		P2PListen:           "127.0.0.1:0",
		RPCListen:           "127.0.0.1:0",
		Validators:          roster,
		BlockInterval:       400 * time.Millisecond,
		OracleEpochBlocks:   4,
		OraclePriceMicroUSD: price500,
	})
	if err != nil {
		t.Fatalf("start node 0: %v", err)
	}
	defer nodes[0].Stop()

	nodes[1], err = Start(Config{
		DataDir:             dirs[1],
		P2PListen:           "127.0.0.1:0",
		RPCListen:           "127.0.0.1:0",
		Peers:               []string{nodes[0].P2PAddr()},
		Validators:          roster,
		BlockInterval:       400 * time.Millisecond,
		OracleEpochBlocks:   4,
		OraclePriceMicroUSD: price500,
	})
	if err != nil {
		t.Fatalf("start node 1: %v", err)
	}
	defer nodes[1].Stop()

	nodes[2], err = Start(Config{
		DataDir:             dirs[2],
		P2PListen:           "127.0.0.1:0",
		RPCListen:           "127.0.0.1:0",
		Peers:               []string{nodes[0].P2PAddr(), nodes[1].P2PAddr()},
		Validators:          roster,
		BlockInterval:       400 * time.Millisecond,
		OracleEpochBlocks:   4,
		OraclePriceMicroUSD: price500,
	})
	if err != nil {
		t.Fatalf("start node 2: %v", err)
	}
	defer func() {
		if nodes[2] != nil {
			nodes[2].Stop()
		}
	}()

	// Wait until ALL 3 validators finalize at least 1 oracle epoch (Height >= 4 or 8) and drop MinTxFee 10,000 -> 1,000!
	deadline := time.Now().Add(15 * time.Second)
	converged := false
	for time.Now().Before(deadline) {
		okAll := true
		for _, n := range nodes {
			if n.oracle.TWAPPriceMicroUSD() != price500 || n.EffectiveMinFee() != 1_000 {
				okAll = false
				break
			}
		}
		if okAll {
			converged = true
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !converged {
		t.Fatalf("3-validator oracle TWAP did not converge to $500 / 1000 atomic: n0=(twap=%d,fee=%d,h=%d) n1=(twap=%d,fee=%d,h=%d) n2=(twap=%d,fee=%d,h=%d)",
			nodes[0].oracle.TWAPPriceMicroUSD(), nodes[0].EffectiveMinFee(), nodes[0].Pool().Height(),
			nodes[1].oracle.TWAPPriceMicroUSD(), nodes[1].EffectiveMinFee(), nodes[1].Pool().Height(),
			nodes[2].oracle.TWAPPriceMicroUSD(), nodes[2].EffectiveMinFee(), nodes[2].Pool().Height())
	}

	// Adversarial: outsider non-validator trying to submit a spoofed $0.01 oracle vote MUST be rejected with 400!
	outsider, _ := pqcrypto.GenerateIdentity()
	badVote, err := oracle.SignPriceVote(outsider, nodes[0].oracle.EpochForHeight(nodes[0].Pool().Height()), 10_000)
	if err != nil {
		t.Fatalf("sign outsider vote: %v", err)
	}
	bBody, _ := json.Marshal(badVote)
	bResp, err := http.Post("http://"+nodes[0].RPCAddr()+"/api/oracle/vote", "application/json", bytes.NewReader(bBody))
	if err != nil {
		t.Fatalf("POST /api/oracle/vote: %v", err)
	}
	_ = bResp.Body.Close()
	if bResp.StatusCode == http.StatusOK {
		t.Fatal("SECURITY FAILURE: non-validator oracle vote was accepted via HTTP RPC")
	}

	// Stage-1 Stablecoin Auto-Settle Quote: post a real BUY_QTP USDC maker offer on node 0, then query /api/commerce/stable-quote!
	makerID, _ := pqcrypto.GenerateIdentity()
	makerAddr := zkpool.NewZKWallet(makerID).Address().Encode()
	signedOffer, err := swap.SignPostOffer(makerID, &swap.PostOfferRequest{
		Side:                  swap.OfferSideBuyQTP,
		MakerAddress:          makerAddr,
		MakerCounterpartyAddr: "0x111122223333444455556666777788889999aaaa",
		MakerLabel:            "TestUSDC-LP",
		CounterAsset:          "USDC",
		CounterChain:          "Ethereum",
		PricePerQTP:           "498.50",
		MinQTPAtomic:          10_000_000,
		MaxQTPAtomic:          500 * monetary.AtomicUnitsPerCoin,
		AvailableQTPAtomic:    500 * monetary.AtomicUnitsPerCoin,
		TTLBlocks:             1000,
		Nonce:                 1,
	})
	if err != nil {
		t.Fatalf("sign USDC offer: %v", err)
	}
	oBody, _ := json.Marshal(signedOffer)
	oResp, err := http.Post("http://"+nodes[0].RPCAddr()+"/api/swaps/offers/post", "application/json", bytes.NewReader(oBody))
	if err != nil {
		t.Fatalf("POST offer: %v", err)
	}
	oRaw, _ := io.ReadAll(oResp.Body)
	_ = oResp.Body.Close()
	if oResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 posting USDC offer, got %d: %s", oResp.StatusCode, string(oRaw))
	}

	qResp, err := http.Get("http://" + nodes[0].RPCAddr() + "/api/commerce/stable-quote?asset=USDC&amount_usd=5.00")
	if err != nil {
		t.Fatalf("GET /api/commerce/stable-quote: %v", err)
	}
	defer qResp.Body.Close()
	var quote struct {
		Asset           string `json:"asset"`
		Custody         string `json:"custody"`
		L2Required      bool   `json:"l2_required"`
		RateSource      string `json:"rate_source"`
		OracleTWAPUSD   string `json:"oracle_twap_usd"`
		QTPAmountAtomic uint64 `json:"qtp_amount_atomic"`
		OpenOffersCount int    `json:"open_p2p_offers_count"`
	}
	if err := json.NewDecoder(qResp.Body).Decode(&quote); err != nil {
		t.Fatalf("decode stable-quote: %v", err)
	}
	if quote.Asset != "USDC" || quote.Custody != "ZERO_CUSTODY_L1_HTLC" || quote.L2Required || quote.RateSource != "LIVE_P2P_HTLC_ORDERBOOK" || quote.OpenOffersCount != 1 || quote.QTPAmountAtomic == 0 {
		t.Fatalf("unexpected Stage-1 stable-quote payload: %+v", quote)
	}

	// Verify crash/restart persistence of oracle TWAP & auto-adjusted 1,000 atomic fee on node 2!
	nodes[2].Stop()
	nodes[2] = nil
	restarted, err := Start(Config{
		DataDir:           dirs[2],
		P2PListen:         "127.0.0.1:0",
		RPCListen:         "127.0.0.1:0",
		Peers:             []string{nodes[0].P2PAddr(), nodes[1].P2PAddr()},
		Validators:        roster,
		BlockInterval:     400 * time.Millisecond,
		OracleEpochBlocks: 4,
	})
	if err != nil {
		t.Fatalf("restart node 2: %v", err)
	}
	nodes[2] = restarted
	if nodes[2].oracle.TWAPPriceMicroUSD() != price500 || nodes[2].EffectiveMinFee() != 1_000 {
		t.Fatalf("oracle state not restored on restart: twap=%d fee=%d", nodes[2].oracle.TWAPPriceMicroUSD(), nodes[2].EffectiveMinFee())
	}
	t.Logf("Phase 10.5B BFT Oracle + Stablecoin Quote verified: TWAP=%s AutoBaseFee=%s (10x drop from 0.0001 QTP) USDC quote for $5.00=%s (rate_source=%s)",
		quote.OracleTWAPUSD, monetary.FormatQTP(nodes[2].EffectiveMinFee()), monetary.FormatQTP(quote.QTPAmountAtomic), quote.RateSource)
}

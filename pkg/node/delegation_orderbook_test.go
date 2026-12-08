package node

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/staking"
	"pqpay/pkg/swap"
	"pqpay/pkg/zkpool"
)

func TestDelegatedStakingAndP2PSwapOrderbookRPCPersistence(t *testing.T) {
	dir := t.TempDir()
	d, err := Start(Config{
		DataDir:       dir,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validator:     false,
		BlockInterval: time.Hour,
		Policy:        monetary.DevnetStreamingPolicy(),
	})
	if err != nil {
		t.Fatalf("Start daemon: %v", err)
	}
	baseURL := "http://" + d.RPCAddr()

	// Seed the daemon's own validator into ACTIVE set via a produced block + genesis registration.
	valID := d.ValidatorID()
	d.staking.SeedGenesis([]pqcrypto.Hash{valID})
	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("ProduceBlockNow 1: %v", err)
	}

	// 1. Everyday user delegates 500 QTP under the active validator via HTTP RPC.
	alice, _ := pqcrypto.GenerateIdentity()
	aliceAddr := zkpool.NewZKWallet(alice).Address().Encode()
	delReq, err := staking.SignDelegate(alice, valID, aliceAddr, 500*monetary.AtomicUnitsPerCoin, 1)
	if err != nil {
		t.Fatalf("SignDelegate: %v", err)
	}
	postExpectOK(t, baseURL+"/api/staking/delegate", delReq)

	// Produce 2 blocks -> O(1) per-block reward accrual runs automatically on every block!
	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("ProduceBlockNow 2: %v", err)
	}
	if _, err := d.ProduceBlockNow(); err != nil {
		t.Fatalf("ProduceBlockNow 3: %v", err)
	}

	// Verify Alice has live non-zero pending rewards via GET /api/staking/delegations!
	var delResp struct {
		Count       int                         `json:"count"`
		Delegations []*staking.DelegationRecord `json:"delegations"`
	}
	getJSON(t, fmt.Sprintf("%s/api/staking/delegations?delegator=%s", baseURL, alice.SpendPKHash.Hex()), &delResp)
	if delResp.Count != 1 || delResp.Delegations[0].PendingRewardsAtomic == 0 {
		t.Fatalf("expected non-zero accrued staking rewards for Alice, got: %+v", delResp)
	}

	// Claim rewards via POST /api/staking/claim.
	claimReq, _ := staking.SignClaimRewards(alice, valID, 1)
	postExpectOK(t, baseURL+"/api/staking/claim", claimReq)

	// 2. Market Maker posts a SELL_QTP offer for XMR, Taker fills it, Maker links SwapID!
	maker, _ := pqcrypto.GenerateIdentity()
	makerAddr := zkpool.NewZKWallet(maker).Address().Encode()
	postOfferReq, err := swap.SignPostOffer(maker, &swap.PostOfferRequest{
		Side:               swap.OfferSideSellQTP,
		MakerAddress:       makerAddr,
		MakerLabel:         "Test-XMR-Maker",
		CounterAsset:       "XMR",
		CounterChain:       "Monero",
		PricePerQTP:        "0.002",
		MinQTPAtomic:       10 * monetary.AtomicUnitsPerCoin,
		MaxQTPAtomic:       200 * monetary.AtomicUnitsPerCoin,
		AvailableQTPAtomic: 1000 * monetary.AtomicUnitsPerCoin,
		TTLBlocks:          500,
		Nonce:              1,
	})
	if err != nil {
		t.Fatalf("SignPostOffer: %v", err)
	}
	var offerRes struct {
		Offer *swap.SwapOffer `json:"offer"`
	}
	postJSONDecode(t, baseURL+"/api/swaps/offers/post", postOfferReq, &offerRes)
	if offerRes.Offer == nil || offerRes.Offer.Status != swap.OfferStatusOpen {
		t.Fatalf("unexpected posted offer: %+v", offerRes)
	}

	_, hl, _ := swap.GenerateSecret()
	takeReq, _ := swap.SignTakeOffer(alice, &swap.TakeOfferRequest{
		OfferID:         offerRes.Offer.ID,
		TakerAddress:    aliceAddr,
		QTPAmountAtomic: 50 * monetary.AtomicUnitsPerCoin,
		HashLock:        hl,
		Nonce:           1,
	})
	var takeRes struct {
		Fill  *swap.SwapOrderFill `json:"fill"`
		Offer *swap.SwapOffer     `json:"offer"`
	}
	postJSONDecode(t, baseURL+"/api/swaps/offers/take", takeReq, &takeRes)
	if takeRes.Fill == nil || takeRes.Fill.CounterAmount != "0.1" {
		t.Fatalf("unexpected fill: %+v", takeRes)
	}

	// Reboot daemon from same DataDir and verify BOTH delegations and orderbook offers/fills persisted!
	d.Stop()
	d2, err := Start(Config{
		DataDir:       dir,
		P2PListen:     "127.0.0.1:0",
		RPCListen:     "127.0.0.1:0",
		Validator:     false,
		BlockInterval: time.Hour,
		Policy:        monetary.DevnetStreamingPolicy(),
	})
	if err != nil {
		t.Fatalf("Restart daemon: %v", err)
	}
	defer d2.Stop()
	baseURL2 := "http://" + d2.RPCAddr()

	var delAfter struct {
		Count       int                         `json:"count"`
		Delegations []*staking.DelegationRecord `json:"delegations"`
	}
	getJSON(t, fmt.Sprintf("%s/api/staking/delegations?delegator=%s", baseURL2, alice.SpendPKHash.Hex()), &delAfter)
	if delAfter.Count != 1 || delAfter.Delegations[0].TotalClaimedAtomic == 0 {
		t.Fatalf("delegation state did not persist across reboot: %+v", delAfter)
	}

	var bookAfter struct {
		OfferCount int                   `json:"offer_count"`
		FillCount  int                   `json:"fill_count"`
		Offers     []*swap.SwapOffer     `json:"offers"`
		Fills      []*swap.SwapOrderFill `json:"fills"`
	}
	getJSON(t, baseURL2+"/api/swaps/offers?asset=XMR", &bookAfter)
	if bookAfter.OfferCount != 1 || bookAfter.FillCount != 1 || bookAfter.Offers[0].AvailableQTPAtomic != 950*monetary.AtomicUnitsPerCoin {
		t.Fatalf("orderbook state did not persist across reboot: %+v", bookAfter)
	}
}

func postExpectOK(t *testing.T, url string, payload any) {
	t.Helper()
	var sink map[string]any
	postJSONDecode(t, url, payload, &sink)
}

func postJSONDecode(t *testing.T, url string, payload any, out any) {
	t.Helper()
	raw, _ := json.Marshal(payload)
	resp, err := http.Post(url, "application/json", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var body map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&body)
		t.Fatalf("POST %s returned %d: %+v", url, resp.StatusCode, body)
	}
	if out != nil {
		if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
			t.Fatalf("decode response from %s: %v", url, err)
		}
	}
}

func getJSON(t *testing.T, url string, out any) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s returned %d", url, resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		t.Fatalf("decode GET %s: %v", url, err)
	}
}

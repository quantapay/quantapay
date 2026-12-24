package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/oracle"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/swap"
	"pqpay/pkg/zkpool"
)

func runOracleCmd(args []string) {
	if len(args) < 1 {
		fmt.Println("Usage: pqpay oracle <status|vote> [flags]")
		os.Exit(2)
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "status":
		fs := flag.NewFlagSet("oracle status", flag.ExitOnError)
		rpcURL := fs.String("rpc", "http://127.0.0.1:8080", "QuantaPay node RPC base URL")
		_ = fs.Parse(rest)
		resp, err := http.Get(strings.TrimRight(*rpcURL, "/") + "/api/oracle/status")
		if err != nil {
			fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode >= 300 {
			fatal(fmt.Errorf("RPC error %d: %s", resp.StatusCode, strings.TrimSpace(string(raw))))
		}
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		pretty, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(pretty))

	case "vote":
		fs := flag.NewFlagSet("oracle vote", flag.ExitOnError)
		keyPath := fs.String("key", "", "validator node.key path (required)")
		priceUSD := fs.Float64("price-usd", 0, "QTP/USD reference price (e.g. 50.00, required)")
		epoch := fs.Uint64("epoch", 0, "target oracle epoch (0 = auto-query current epoch from RPC)")
		rpcURL := fs.String("rpc", "http://127.0.0.1:8080", "QuantaPay node RPC base URL")
		_ = fs.Parse(rest)
		if *keyPath == "" || !(*priceUSD > 0) {
			fatal(fmt.Errorf("--key and positive --price-usd are required"))
		}
		id := loadIdentityFlexible(*keyPath)
		ep := *epoch
		if ep == 0 {
			resp, err := http.Get(strings.TrimRight(*rpcURL, "/") + "/api/oracle/status")
			if err != nil {
				fatal(err)
			}
			var st struct {
				Oracle oracle.Status `json:"oracle"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&st)
			_ = resp.Body.Close()
			ep = st.Oracle.CurrentEpoch
			if ep == 0 {
				ep = 1
			}
		}
		priceMicro := uint64(math.Round(*priceUSD * float64(oracle.MicroUSDPerUSD)))
		vote, err := oracle.SignPriceVote(id, ep, priceMicro)
		if err != nil {
			fatal(err)
		}
		body, _ := json.Marshal(vote)
		resp, err := http.Post(strings.TrimRight(*rpcURL, "/")+"/api/oracle/vote", "application/json", bytes.NewReader(body))
		if err != nil {
			fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode >= 300 {
			fatal(fmt.Errorf("RPC error %d: %s", resp.StatusCode, strings.TrimSpace(string(raw))))
		}
		fmt.Printf("Submitted ML-DSA-65 oracle vote: Epoch=%d Price=%s -> %s\n",
			ep, oracle.FormatMicroUSD(priceMicro), strings.TrimSpace(string(raw)))

	default:
		fatal(fmt.Errorf("unknown oracle subcommand %q (expected status, vote)", sub))
	}
}

func runMerchantCmd(args []string) {
	if len(args) < 1 {
		fmt.Println("Usage: pqpay merchant <quote|auto-settle> [flags]")
		os.Exit(2)
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "quote":
		fs := flag.NewFlagSet("merchant quote", flag.ExitOnError)
		asset := fs.String("asset", "USDC", "target stablecoin (USDC, USDT, LUSD, DAI)")
		amountQTP := fs.Float64("amount-qtp", 0, "QTP amount to convert")
		amountUSD := fs.Float64("amount-usd", 0, "USD amount to price in QTP")
		rpcURL := fs.String("rpc", "http://127.0.0.1:8080", "QuantaPay node RPC base URL")
		_ = fs.Parse(rest)
		q := url.Values{}
		q.Set("asset", strings.ToUpper(strings.TrimSpace(*asset)))
		if *amountQTP > 0 {
			q.Set("amount_qtp", fmt.Sprintf("%.8f", *amountQTP))
		}
		if *amountUSD > 0 {
			q.Set("amount_usd", fmt.Sprintf("%.4f", *amountUSD))
		}
		resp, err := http.Get(strings.TrimRight(*rpcURL, "/") + "/api/commerce/stable-quote?" + q.Encode())
		if err != nil {
			fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode >= 300 {
			fatal(fmt.Errorf("RPC error %d: %s", resp.StatusCode, strings.TrimSpace(string(raw))))
		}
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		pretty, _ := json.MarshalIndent(out, "", "  ")
		fmt.Println(string(pretty))

	case "auto-settle":
		// Stage-1 L1-only zero-custody merchant auto-settle helper:
		// Checks live P2P HTLC BUY_QTP stablecoin offers and submits a signed TakeOffer reservation
		// whenever specified QTP amount meets the merchant's threshold — zero bridge vaults, zero custody!
		fs := flag.NewFlagSet("merchant auto-settle", flag.ExitOnError)
		keyPath := fs.String("key", "", "merchant wallet key file (required)")
		asset := fs.String("asset", "USDC", "target L1 stablecoin (USDC, USDT, LUSD, DAI)")
		destAddr := fs.String("dest-addr", "", "merchant external stablecoin receiving address (e.g. 0x..., required)")
		amountQTP := fs.Float64("amount-qtp", 0, "QTP batch amount to settle via non-custodial HTLC (required)")
		rpcURL := fs.String("rpc", "http://127.0.0.1:8080", "QuantaPay node RPC base URL")
		_ = fs.Parse(rest)
		if *keyPath == "" || strings.TrimSpace(*destAddr) == "" || !(*amountQTP > 0) {
			fatal(fmt.Errorf("--key, --dest-addr, and positive --amount-qtp are required"))
		}
		id := loadIdentityFlexible(*keyPath)
		base := strings.TrimRight(*rpcURL, "/")
		qURL := fmt.Sprintf("%s/api/commerce/stable-quote?asset=%s&amount_qtp=%.8f",
			base, url.QueryEscape(strings.ToUpper(*asset)), *amountQTP)
		resp, err := http.Get(qURL)
		if err != nil {
			fatal(err)
		}
		var quote struct {
			Asset                 string `json:"asset"`
			RateSource            string `json:"rate_source"`
			EffectiveRateUSD      string `json:"effective_rate_usd"`
			EstimatedStableAmount string `json:"estimated_stable_amount"`
			BestP2POffer          *struct {
				OfferID            string `json:"offer_id"`
				MakerLabel         string `json:"maker_label"`
				PricePerQTP        string `json:"price_per_qtp"`
				AvailableQTPAtomic uint64 `json:"available_qtp_atomic"`
			} `json:"best_p2p_offer"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&quote)
		_ = resp.Body.Close()
		if quote.BestP2POffer == nil || quote.BestP2POffer.OfferID == "" {
			fatal(fmt.Errorf("no open P2P BUY_QTP %s liquidity maker offers currently available on %s", *asset, base))
		}
		offerID, err := pqcrypto.ParseHash(quote.BestP2POffer.OfferID)
		if err != nil {
			fatal(err)
		}
		// Generate NIST SHA-256 secret/hashLock matching OpSHA256 & EVM HTLC contracts (R8-P8-1).
		secret, hashLock, err := swap.GenerateSecret()
		if err != nil {
			fatal(fmt.Errorf("generate HTLC secret: %w", err))
		}
		atoms := uint64(math.Round(*amountQTP * float64(monetary.AtomicUnitsPerCoin)))
		signed, err := swap.SignTakeOffer(id, &swap.TakeOfferRequest{
			OfferID:               offerID,
			TakerAddress:          zkpool.NewZKWallet(id).Address().Encode(),
			TakerCounterpartyAddr: strings.TrimSpace(*destAddr),
			QTPAmountAtomic:       atoms,
			HashLock:              hashLock,
			Nonce:                 uint64(time.Now().UnixNano()),
		})
		if err != nil {
			fatal(err)
		}
		body, _ := json.Marshal(signed)
		tResp, err := http.Post(base+"/api/swaps/offers/take", "application/json", bytes.NewReader(body))
		if err != nil {
			fatal(err)
		}
		defer tResp.Body.Close()
		raw, _ := io.ReadAll(tResp.Body)
		if tResp.StatusCode >= 300 {
			fatal(fmt.Errorf("TakeOffer RPC error %d: %s", tResp.StatusCode, strings.TrimSpace(string(raw))))
		}
		fmt.Printf("Reserved non-custodial L1 HTLC settlement: %.4f QTP -> ~%s %s (Maker=%s @ %s/QTP)\n",
			*amountQTP, quote.EstimatedStableAmount, quote.Asset, quote.BestP2POffer.MakerLabel, quote.BestP2POffer.PricePerQTP)
		fmt.Printf("HTLC Secret Preimage (KEEP SAFE TO CLAIM): %s\n", hex.EncodeToString(secret[:]))
		fmt.Printf("HTLC HashLock                            : %s\n", hashLock.Hex())
		fmt.Printf("Order Fill Response                      : %s\n", strings.TrimSpace(string(raw)))

	default:
		fatal(fmt.Errorf("unknown merchant subcommand %q (expected quote, auto-settle)", sub))
	}
}

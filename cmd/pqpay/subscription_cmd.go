package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"pqpay/pkg/directory"
	"pqpay/pkg/monetary"
	"pqpay/pkg/oracle"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/subscription"
)

func runSubscriptionCmd(args []string) {
	if len(args) < 1 {
		fmt.Println("Usage: pqpay sub <list|create|pull|topup|cancel> [flags]")
		os.Exit(2)
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "list":
		fs := flag.NewFlagSet("sub list", flag.ExitOnError)
		rpcURL := fs.String("rpc", "http://127.0.0.1:8080", "QuantaPay node RPC base URL")
		subPK := fs.String("subscriber", "", "optional subscriber SpendPKHash filter")
		merchPK := fs.String("merchant", "", "optional merchant SpendPKHash filter")
		subID := fs.String("id", "", "optional single subscription ID")
		_ = fs.Parse(rest)

		q := url.Values{}
		if *subID != "" {
			q.Set("id", strings.TrimSpace(*subID))
		}
		if *subPK != "" {
			q.Set("subscriber_pk_hash", strings.TrimSpace(*subPK))
		}
		if *merchPK != "" {
			q.Set("merchant_pk_hash", strings.TrimSpace(*merchPK))
		}
		endpoint := strings.TrimRight(*rpcURL, "/") + "/api/subscriptions"
		if enc := q.Encode(); enc != "" {
			endpoint += "?" + enc
		}
		resp, err := http.Get(endpoint)
		if err != nil {
			fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode >= 300 {
			fatal(fmt.Errorf("RPC error %d: %s", resp.StatusCode, strings.TrimSpace(string(raw))))
		}
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, raw, "", "  "); err == nil {
			fmt.Println(pretty.String())
		} else {
			fmt.Println(string(raw))
		}

	case "create":
		fs := flag.NewFlagSet("sub create", flag.ExitOnError)
		keyPath := fs.String("key", "", "subscriber wallet key file path (required)")
		merchantTo := fs.String("merchant-to", "", "merchant @handle, qtp1s... pointer, or qtpzk1... address (required)")
		merchantPKHex := fs.String("merchant-pk-hash", "", "merchant ML-DSA-87 SpendPKHash (auto-resolved if --merchant-to is @handle or qtp1s...)")
		plan := fs.String("plan", "", "subscription plan name (required, <= 64 chars)")
		denom := fs.String("denom", "USD", "pricing denomination: USD | QUSD | QTP")
		usdAmt := fs.Float64("usd", 10.0, "amount per cycle in USD (for USD/QUSD denoms)")
		maxQTP := fs.Float64("max-qtp", 1.0, "hard safety cap in QTP per cycle (crash guard for USD or fixed amount for QTP)")
		period := fs.Uint64("period", 720, "billing interval in blocks")
		grace := fs.Uint64("grace", subscription.DefaultGracePeriodBlocks, "zero-debt grace period blocks before PAUSED when balance runs low")
		funding := fs.String("funding", "YIELD_FIRST_FALLBACK", "funding mode: YIELD_FIRST_FALLBACK | YIELD_ONLY | DEPOSIT | COLLATERAL_300")
		settle := fs.String("settle", "USDC", "merchant preferred settlement asset: USDC | USDT | LUSD | QUSD | QTP")
		deposit := fs.Float64("deposit", 0, "initial escrowed deposit (QTP for USD/QTP denom, qUSD for QUSD denom)")
		nonce := fs.Uint64("nonce", 0, "optional unique nonce (defaults to unix nanos)")
		rpcURL := fs.String("rpc", "http://127.0.0.1:8080", "QuantaPay node RPC base URL")
		_ = fs.Parse(rest)

		if *keyPath == "" || strings.TrimSpace(*merchantTo) == "" || strings.TrimSpace(*plan) == "" {
			fatal(fmt.Errorf("--key, --merchant-to, and --plan are required"))
		}
		id := loadIdentityFlexible(*keyPath)
		target := strings.TrimSpace(*merchantTo)
		mAddr := target
		mPKHex := strings.TrimSpace(*merchantPKHex)
		mLabel := ""

		// Auto-resolve @handle or qtp1s... via zero-trust SHA3-256 verified Directory lookup.
		if strings.HasPrefix(target, "@") || directory.IsShortPointer(target) {
			endpoint := strings.TrimRight(*rpcURL, "/") + "/api/directory/resolve?q=" + url.QueryEscape(target)
			resp, err := http.Get(endpoint)
			if err != nil {
				fatal(err)
			}
			raw, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode >= 300 {
				fatal(fmt.Errorf("directory resolve %s failed (%d): %s", target, resp.StatusCode, strings.TrimSpace(string(raw))))
			}
			var rec directory.Record
			if err := json.Unmarshal(raw, &rec); err != nil {
				fatal(err)
			}
			if directory.IsShortPointer(target) {
				if err := directory.VerifyPointer(target, rec.Address); err != nil {
					fatal(fmt.Errorf("ZERO-TRUST POINTER VERIFICATION FAILED: %w", err))
				}
			} else if err := directory.VerifyPointer(rec.Pointer, rec.Address); err != nil {
				fatal(fmt.Errorf("ZERO-TRUST POINTER CHECK FAILED: %w", err))
			}
			mAddr = rec.Address
			if mPKHex == "" {
				mPKHex = rec.SpendPKHash.Hex()
			}
			if rec.Handle != "" {
				mLabel = "@" + rec.Handle
			} else {
				mLabel = rec.Label
			}
		}
		if mPKHex == "" {
			fatal(fmt.Errorf("--merchant-pk-hash required when --merchant-to is a raw qtpzk1... address (or pass an @handle / qtp1s... pointer)"))
		}
		mPK, err := pqcrypto.ParseHash(strings.TrimPrefix(mPKHex, "0x"))
		if err != nil {
			fatal(fmt.Errorf("invalid --merchant-pk-hash: %w", err))
		}
		nVal := *nonce
		if nVal == 0 {
			nVal = uint64(time.Now().UnixNano())
		}
		denomUp := strings.ToUpper(strings.TrimSpace(*denom))
		var amtMicro uint64
		if denomUp == subscription.DenomUSD || denomUp == subscription.DenomQUSD {
			amtMicro = uint64(*usdAmt*float64(oracle.MicroUSDPerUSD) + 0.5)
		}
		var maxQTPAtomic uint64
		if denomUp == subscription.DenomUSD || denomUp == subscription.DenomQTP {
			maxQTPAtomic = uint64(*maxQTP*float64(monetary.AtomicUnitsPerCoin) + 0.5)
		}
		var depAtomic uint64
		if *deposit > 0 {
			if denomUp == subscription.DenomQUSD {
				depAtomic = uint64(*deposit*float64(oracle.MicroUSDPerUSD) + 0.5)
			} else {
				depAtomic = uint64(*deposit*float64(monetary.AtomicUnitsPerCoin) + 0.5)
			}
		}

		req, err := subscription.SignCreate(id, &subscription.CreateRequest{
			MerchantPKHash:      mPK,
			MerchantAddress:     mAddr,
			MerchantLabel:       mLabel,
			PlanName:            *plan,
			Denom:               denomUp,
			AmountMicroUSD:      amtMicro,
			MaxQTPPerPullAtomic: maxQTPAtomic,
			PeriodBlocks:        *period,
			GracePeriodBlocks:   *grace,
			FundingMode:         strings.ToUpper(strings.TrimSpace(*funding)),
			SettlementAsset:     strings.ToUpper(strings.TrimSpace(*settle)),
			InitialDeposit:      depAtomic,
			Nonce:               nVal,
		})
		if err != nil {
			fatal(err)
		}
		postSubRPC(*rpcURL, "/api/subscriptions/create", req)

	case "pull":
		fs := flag.NewFlagSet("sub pull", flag.ExitOnError)
		keyPath := fs.String("key", "", "merchant wallet key file path (required)")
		subIDHex := fs.String("id", "", "64-hex subscription ID (required)")
		cycle := fs.Uint64("cycle", 0, "cycle number (0 = auto-detect pull_count+1 from RPC)")
		rpcURL := fs.String("rpc", "http://127.0.0.1:8080", "QuantaPay node RPC base URL")
		_ = fs.Parse(rest)
		if *keyPath == "" || strings.TrimSpace(*subIDHex) == "" {
			fatal(fmt.Errorf("--key and --id are required"))
		}
		id := loadIdentityFlexible(*keyPath)
		subID, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(*subIDHex), "0x"))
		if err != nil {
			fatal(fmt.Errorf("invalid --id: %w", err))
		}
		cyc := *cycle
		if cyc == 0 {
			resp, err := http.Get(strings.TrimRight(*rpcURL, "/") + "/api/subscriptions?id=" + subID.Hex())
			if err != nil {
				fatal(err)
			}
			var dto struct {
				Subscription struct {
					PullCount uint64 `json:"pull_count"`
				} `json:"subscription"`
			}
			raw, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode >= 300 {
				fatal(fmt.Errorf("fetch subscription %s failed (%d): %s", subID.Hex(), resp.StatusCode, strings.TrimSpace(string(raw))))
			}
			if err := json.Unmarshal(raw, &dto); err != nil {
				fatal(err)
			}
			cyc = dto.Subscription.PullCount + 1
		}
		req, err := subscription.SignPull(id, subID, cyc)
		if err != nil {
			fatal(err)
		}
		postSubRPC(*rpcURL, "/api/subscriptions/pull", req)

	case "topup":
		fs := flag.NewFlagSet("sub topup", flag.ExitOnError)
		keyPath := fs.String("key", "", "subscriber wallet key file path (required)")
		subIDHex := fs.String("id", "", "64-hex subscription ID (required)")
		amount := fs.Float64("amount", 0, "amount to add (QTP for USD/QTP subscriptions, qUSD for QUSD subscriptions)")
		fromYield := fs.Bool("yield", false, "mark top-up as routed from real delegated staking yield")
		isQUSD := fs.Bool("qusd", false, "interpret --amount as qUSD (1e6 micro-qUSD) instead of QTP (1e8 atomic)")
		nonce := fs.Uint64("nonce", 0, "optional nonce")
		rpcURL := fs.String("rpc", "http://127.0.0.1:8080", "QuantaPay node RPC base URL")
		_ = fs.Parse(rest)
		if *keyPath == "" || strings.TrimSpace(*subIDHex) == "" || *amount <= 0 {
			fatal(fmt.Errorf("--key, --id, and positive --amount are required"))
		}
		id := loadIdentityFlexible(*keyPath)
		subID, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(*subIDHex), "0x"))
		if err != nil {
			fatal(fmt.Errorf("invalid --id: %w", err))
		}
		var addAtomic uint64
		if *isQUSD {
			addAtomic = uint64(*amount*float64(oracle.MicroUSDPerUSD) + 0.5)
		} else {
			addAtomic = uint64(*amount*float64(monetary.AtomicUnitsPerCoin) + 0.5)
		}
		nVal := *nonce
		if nVal == 0 {
			nVal = uint64(time.Now().UnixNano())
		}
		req, err := subscription.SignTopUp(id, subID, addAtomic, *fromYield, nVal)
		if err != nil {
			fatal(err)
		}
		postSubRPC(*rpcURL, "/api/subscriptions/topup", req)

	case "cancel":
		fs := flag.NewFlagSet("sub cancel", flag.ExitOnError)
		keyPath := fs.String("key", "", "subscriber wallet key file path (required)")
		subIDHex := fs.String("id", "", "64-hex subscription ID (required)")
		rpcURL := fs.String("rpc", "http://127.0.0.1:8080", "QuantaPay node RPC base URL")
		_ = fs.Parse(rest)
		if *keyPath == "" || strings.TrimSpace(*subIDHex) == "" {
			fatal(fmt.Errorf("--key and --id are required"))
		}
		id := loadIdentityFlexible(*keyPath)
		subID, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(*subIDHex), "0x"))
		if err != nil {
			fatal(fmt.Errorf("invalid --id: %w", err))
		}
		req, err := subscription.SignCancel(id, subID)
		if err != nil {
			fatal(err)
		}
		postSubRPC(*rpcURL, "/api/subscriptions/cancel", req)

	default:
		fatal(fmt.Errorf("unknown sub subcommand %q (expected list, create, pull, topup, cancel)", sub))
	}
}

func postSubRPC(rpcURL, path string, payload any) {
	body, err := json.Marshal(payload)
	if err != nil {
		fatal(err)
	}
	resp, err := http.Post(strings.TrimRight(rpcURL, "/")+path, "application/json", bytes.NewReader(body))
	if err != nil {
		fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 300 {
		fatal(fmt.Errorf("RPC error %d: %s", resp.StatusCode, strings.TrimSpace(string(raw))))
	}
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, raw, "", "  "); err == nil {
		fmt.Println(pretty.String())
	} else {
		fmt.Println(string(raw))
	}
}

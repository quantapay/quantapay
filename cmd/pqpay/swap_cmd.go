package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/swap"
)

func runSwapCmd(args []string) {
	if len(args) < 1 {
		fmt.Println("Usage (Unstoppable Cross-Chain QTP <-> ETH/LUSD/DAI/USDC/USDT/BTC/ZEC/XMR Atomic Swaps):")
		fmt.Println("  pqpay swap secret                                              Generate 32-byte preimage + NIST SHA-256 HashLock")
		fmt.Println("  pqpay swap btc-script  --hashlock=0x... --recipient-pub=<33B> --refund-pub=<33B> --locktime=<h>")
		fmt.Println("  pqpay swap zec-script  --hashlock=0x... --recipient-pub=<33B> --refund-pub=<33B> --locktime=<h>")
		fmt.Println("  pqpay swap xmr-keygen                                          Generate Monero (XMR) Ed25519 split-key share")
		fmt.Println("  pqpay swap xmr-address --pub-spend-a=<32B> --pub-spend-b=<32B> --priv-view-a=<32B> --priv-view-b=<32B>")
		fmt.Println("  pqpay swap xmr-combine --priv-spend-a=<32B> --priv-spend-b=<32B> --priv-view-a=<32B> --priv-view-b=<32B>")
		fmt.Println("  pqpay swap list        [--rpc=https://explorer.quantapay.org]")
		fmt.Println("  pqpay swap offers      [--asset=XMR|ZEC|ETH|LUSD|USDC|BTC] [--side=SELL_QTP|BUY_QTP] [--rpc=...]")
		fmt.Println("  pqpay swap post        --file=maker.json --side=SELL_QTP --asset=XMR --price=0.0025 --min=10 --max=500 --available=5000 [--counter-addr=...] [--label=...]")
		fmt.Println("  pqpay swap take        --file=taker.json --offer=<id> --qtp=50 [--hashlock=0x...] [--counter-addr=...] [--rpc=...]")
		fmt.Println("  pqpay swap cancel      --file=maker.json --offer=<id> [--rpc=...]")
		fmt.Println("  pqpay swap maker       --file=maker.json --side=SELL_QTP|BUY_QTP|BOTH --asset=XMR --price=0.0025|oracle [--spread-bps=50] [--renew-margin=60] --min=10 --max=500 --available=5000 [--poll=5s] [--once] [--rpc=...]")
		fmt.Println("  pqpay swap create      --file=wallet.json --recipient-pk=<hex> --qtp=25 --hashlock=0x... --token=LUSD|ZEC|XMR [--xmr-refund-pub=0x...] [--punish-blocks=240]")
		fmt.Println("  pqpay swap claim       --file=wallet.json --swap=<id> --preimage=0x... [--rpc=...]")
		fmt.Println("  pqpay swap refund      --file=wallet.json --swap=<id> --refund-height=<h> [--refund-secret=0x...] [--rpc=...]")
		fmt.Println("  pqpay swap punish      --file=wallet.json --swap=<id> --punish-height=<h> [--rpc=...]")
		os.Exit(2)
	}
	switch args[0] {
	case "secret":
		pre, hl, err := swap.GenerateSecret()
		if err != nil {
			fatal(err)
		}
		fmt.Println("=== QuantaPay Cross-Chain HTLC Secret (NIST SHA-256 / Solidity / BTC / ZEC compatible) ===")
		fmt.Printf("Preimage (KEEP SECRET until counterparty lock verified): 0x%s\n", hex.EncodeToString(pre[:]))
		fmt.Printf("HashLock (share with counterparty / EVM / BTC / ZEC)   : 0x%s\n", hl.Hex())
	case "btc-script":
		fs := flag.NewFlagSet("swap btc-script", flag.ExitOnError)
		hlHex := fs.String("hashlock", "", "64-hex SHA-256 HashLock (optional 0x prefix)")
		rcptPub := fs.String("recipient-pub", "", "33-byte compressed secp256k1 recipient pubkey hex")
		refPub := fs.String("refund-pub", "", "33-byte compressed secp256k1 refund pubkey hex")
		locktime := fs.Uint64("locktime", 0, "Bitcoin CLTV locktime (block height or unix timestamp)")
		_ = fs.Parse(args[1:])
		hl, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(*hlHex), "0x"))
		if err != nil {
			fatal(fmt.Errorf("invalid --hashlock: %w", err))
		}
		res, err := swap.BuildBTCHTLCScript(hl, *rcptPub, *refPub, uint32(*locktime))
		if err != nil {
			fatal(err)
		}
		out, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(out))
	case "zec-script":
		fs := flag.NewFlagSet("swap zec-script", flag.ExitOnError)
		hlHex := fs.String("hashlock", "", "64-hex SHA-256 HashLock (optional 0x prefix)")
		rcptPub := fs.String("recipient-pub", "", "33-byte compressed secp256k1 recipient pubkey hex")
		refPub := fs.String("refund-pub", "", "33-byte compressed secp256k1 refund pubkey hex")
		locktime := fs.Uint64("locktime", 0, "Zcash CLTV locktime (block height or unix timestamp)")
		_ = fs.Parse(args[1:])
		hl, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(*hlHex), "0x"))
		if err != nil {
			fatal(fmt.Errorf("invalid --hashlock: %w", err))
		}
		res, err := swap.BuildZECHTLCScript(hl, *rcptPub, *refPub, uint32(*locktime))
		if err != nil {
			fatal(err)
		}
		out, _ := json.MarshalIndent(res, "", "  ")
		fmt.Println(string(out))
	case "xmr-keygen":
		share, err := swap.GenerateXMRKeyShare()
		if err != nil {
			fatal(err)
		}
		out, _ := json.MarshalIndent(share, "", "  ")
		fmt.Println(string(out))
	case "xmr-address":
		fs := flag.NewFlagSet("swap xmr-address", flag.ExitOnError)
		pA := fs.String("pub-spend-a", "", "Party A 32-byte Ed25519 public spend key hex")
		pB := fs.String("pub-spend-b", "", "Party B 32-byte Ed25519 public spend key hex")
		vA := fs.String("priv-view-a", "", "Party A 32-byte private view key share hex")
		vB := fs.String("priv-view-b", "", "Party B 32-byte private view key share hex")
		_ = fs.Parse(args[1:])
		addr, err := swap.BuildSharedXMRAddress(*pA, *pB, *vA, *vB)
		if err != nil {
			fatal(err)
		}
		out, _ := json.MarshalIndent(addr, "", "  ")
		fmt.Println(string(out))
	case "xmr-combine":
		fs := flag.NewFlagSet("swap xmr-combine", flag.ExitOnError)
		sA := fs.String("priv-spend-a", "", "Party A 32-byte private spend scalar hex (revealed on QTP Claim)")
		sB := fs.String("priv-spend-b", "", "Party B 32-byte private spend scalar hex (revealed on QTP Refund)")
		vA := fs.String("priv-view-a", "", "Party A 32-byte private view key share hex")
		vB := fs.String("priv-view-b", "", "Party B 32-byte private view key share hex")
		_ = fs.Parse(args[1:])
		w, err := swap.CombineXMRSwapKeys(*sA, *sB, *vA, *vB)
		if err != nil {
			fatal(err)
		}
		out, _ := json.MarshalIndent(w, "", "  ")
		fmt.Println(string(out))
	case "list":
		fs := flag.NewFlagSet("swap list", flag.ExitOnError)
		rpc := fs.String("rpc", defaultWalletRPC, "RPC base URL")
		_ = fs.Parse(args[1:])
		resp, err := http.Get(strings.TrimRight(*rpc, "/") + "/api/swaps")
		if err != nil {
			fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		fmt.Println(string(raw))
	case "create":
		fs := flag.NewFlagSet("swap create", flag.ExitOnError)
		file := fs.String("file", "quantapay-wallet.json", "initiator cold wallet JSON file")
		dir := fs.String("direction", "QTP_TO_EVM", "swap direction (QTP_TO_EVM or EVM_TO_QTP)")
		rcptPKHex := fs.String("recipient-pk", "", "counterparty 64-hex ML-DSA-87 Spend PK Hash")
		rcptAddr := fs.String("recipient-addr", "", "optional counterparty qtpzk1... stealth address")
		qtpAmt := fs.Float64("qtp", 10, "QTP amount to lock")
		hlHex := fs.String("hashlock", "", "64-hex SHA-256 HashLock (or XMR claim pubkey P_A for XMR_ED25519)")
		xmrRefPubHex := fs.String("xmr-refund-pub", "", "initiator 32-byte Ed25519 public spend share P_B (required for XMR_ED25519)")
		chain := fs.String("chain", "Base", "target chain (Base, Arbitrum, Polygon, Ethereum, Bitcoin, Zcash, Monero)")
		token := fs.String("token", "LUSD", "target asset (LUSD, DAI, ETH, POL, USDC, USDT, BTC, ZEC, or XMR)")
		evmAmt := fs.String("evm-amount", "10.00", "target asset amount (e.g. 50.00 or 0.05)")
		evmTokenAddr := fs.String("evm-token-contract", "", "optional EVM ERC-20 token contract address")
		evmHTLCAddr := fs.String("evm-htlc-contract", "", "optional deployed QuantaPayEscrowFactory, QuantaPayHTLC, or shared XMR 4... address")
		evmMode := fs.String("mode", "", "settlement mode (EPHEMERAL_CREATE2, STANDARD_HTLC, BTC_HTLC, ZEC_P2SH, or XMR_ED25519; auto-detected if empty)")
		evmSwapID := fs.String("evm-swap-id", "", "optional EVM swapId or counterparty escrow/tx reference")
		refundBlocks := fs.Uint64("refund-blocks", 240, "timelock refund window in blocks (min 4)")
		punishBlocks := fs.Uint64("punish-blocks", 0, "extra blocks past refund_height for XMR_ED25519 punish window")
		nonce := fs.Uint64("nonce", uint64(time.Now().Unix()), "unique swap nonce")
		rpc := fs.String("rpc", defaultWalletRPC, "RPC base URL")
		_ = fs.Parse(args[1:])

		if *qtpAmt <= 0 {
			fatal(errors.New("--qtp must be > 0"))
		}
		id, _ := loadColdWallet(*file)
		rcptPK, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(*rcptPKHex), "0x"))
		if err != nil {
			fatal(fmt.Errorf("invalid --recipient-pk: %w", err))
		}
		hl, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(*hlHex), "0x"))
		if err != nil {
			fatal(fmt.Errorf("invalid --hashlock: %w", err))
		}
		var xmrRefPub pqcrypto.Hash
		if s := strings.TrimPrefix(strings.TrimSpace(*xmrRefPubHex), "0x"); s != "" {
			xmrRefPub, err = pqcrypto.ParseHash(s)
			if err != nil {
				fatal(fmt.Errorf("invalid --xmr-refund-pub: %w", err))
			}
		}
		req, err := swap.SignCreateSwap(id, &swap.CreateSwapRequest{
			Direction:        *dir,
			RecipientPKHash:  rcptPK,
			RecipientAddress: *rcptAddr,
			QTPAmountAtomic:  uint64(math.Round(*qtpAmt * float64(monetary.AtomicUnitsPerCoin))),
			HashLock:         hl,
			XMRRefundPub:     xmrRefPub,
			EVMChain:         *chain,
			EVMToken:         *token,
			EVMAmount:        *evmAmt,
			EVMTokenContract: *evmTokenAddr,
			EVMHTLCContract:  *evmHTLCAddr,
			EVMMode:          *evmMode,
			EVMSwapID:        *evmSwapID,
			RefundBlocks:     *refundBlocks,
			PunishBlocks:     *punishBlocks,
			Nonce:            *nonce,
		})
		if err != nil {
			fatal(err)
		}
		b, _ := json.Marshal(req)
		out, err := postJSON(strings.TrimRight(*rpc, "/")+"/api/swaps/create", b)
		if err != nil {
			fatal(err)
		}
		fmt.Println(string(out))
	case "claim":
		fs := flag.NewFlagSet("swap claim", flag.ExitOnError)
		file := fs.String("file", "quantapay-wallet.json", "recipient cold wallet JSON file")
		swapHex := fs.String("swap", "", "64-hex QuantaPay swap ID")
		preHex := fs.String("preimage", "", "64-hex 32-byte secret preimage (optional 0x prefix)")
		rpc := fs.String("rpc", defaultWalletRPC, "RPC base URL")
		_ = fs.Parse(args[1:])

		id, _ := loadColdWallet(*file)
		sid, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(*swapHex), "0x"))
		if err != nil {
			fatal(fmt.Errorf("invalid --swap: %w", err))
		}
		cleanPre := strings.TrimPrefix(strings.TrimSpace(strings.ToLower(*preHex)), "0x")
		preBytes, err := hex.DecodeString(cleanPre)
		if err != nil || len(preBytes) != 32 {
			fatal(errors.New("--preimage must be 64 hex chars (32 bytes)"))
		}
		req, err := swap.SignClaimSwap(id, sid, preBytes)
		if err != nil {
			fatal(err)
		}
		b, _ := json.Marshal(req)
		out, err := postJSON(strings.TrimRight(*rpc, "/")+"/api/swaps/claim", b)
		if err != nil {
			fatal(err)
		}
		fmt.Println(string(out))
	case "refund":
		fs := flag.NewFlagSet("swap refund", flag.ExitOnError)
		file := fs.String("file", "quantapay-wallet.json", "initiator cold wallet JSON file")
		swapHex := fs.String("swap", "", "64-hex QuantaPay swap ID")
		refundH := fs.Uint64("refund-height", 0, "swap refund_height")
		refundSec := fs.String("refund-secret", "", "initiator 32-byte Monero secret share s_B hex (required for XMR_ED25519)")
		rpc := fs.String("rpc", defaultWalletRPC, "RPC base URL")
		_ = fs.Parse(args[1:])

		id, _ := loadColdWallet(*file)
		sid, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(*swapHex), "0x"))
		if err != nil {
			fatal(fmt.Errorf("invalid --swap: %w", err))
		}
		var secBytes []byte
		if s := strings.TrimPrefix(strings.TrimSpace(strings.ToLower(*refundSec)), "0x"); s != "" {
			secBytes, err = hex.DecodeString(s)
			if err != nil || len(secBytes) != 32 {
				fatal(errors.New("--refund-secret must be 64 hex chars (32 bytes)"))
			}
		}
		req, err := swap.SignRefundSwapWithSecret(id, sid, *refundH, secBytes)
		if err != nil {
			fatal(err)
		}
		b, _ := json.Marshal(req)
		out, err := postJSON(strings.TrimRight(*rpc, "/")+"/api/swaps/refund", b)
		if err != nil {
			fatal(err)
		}
		fmt.Println(string(out))
	case "punish":
		fs := flag.NewFlagSet("swap punish", flag.ExitOnError)
		file := fs.String("file", "quantapay-wallet.json", "XMR recipient cold wallet JSON file")
		swapHex := fs.String("swap", "", "64-hex QuantaPay swap ID")
		punishH := fs.Uint64("punish-height", 0, "swap punish_height")
		rpc := fs.String("rpc", defaultWalletRPC, "RPC base URL")
		_ = fs.Parse(args[1:])

		id, _ := loadColdWallet(*file)
		sid, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(*swapHex), "0x"))
		if err != nil {
			fatal(fmt.Errorf("invalid --swap: %w", err))
		}
		req, err := swap.SignPunishSwap(id, sid, *punishH)
		if err != nil {
			fatal(err)
		}
		b, _ := json.Marshal(req)
		out, err := postJSON(strings.TrimRight(*rpc, "/")+"/api/swaps/punish", b)
		if err != nil {
			fatal(err)
		}
		fmt.Println(string(out))
	case "offers":
		fs := flag.NewFlagSet("swap offers", flag.ExitOnError)
		asset := fs.String("asset", "", "optional asset filter (XMR, ZEC, ETH, LUSD, DAI, USDC, USDT, BTC)")
		side := fs.String("side", "", "optional side filter (SELL_QTP or BUY_QTP)")
		rpc := fs.String("rpc", defaultWalletRPC, "RPC base URL")
		_ = fs.Parse(args[1:])
		url := strings.TrimRight(*rpc, "/") + "/api/swaps/offers"
		var qp []string
		if strings.TrimSpace(*asset) != "" {
			qp = append(qp, "asset="+strings.TrimSpace(*asset))
		}
		if strings.TrimSpace(*side) != "" {
			qp = append(qp, "side="+strings.TrimSpace(*side))
		}
		if len(qp) > 0 {
			url += "?" + strings.Join(qp, "&")
		}
		resp, err := http.Get(url)
		if err != nil {
			fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		fmt.Println(string(raw))
	case "post":
		fs := flag.NewFlagSet("swap post", flag.ExitOnError)
		file := fs.String("file", "quantapay-wallet.json", "maker cold wallet JSON file")
		side := fs.String("side", swap.OfferSideSellQTP, "SELL_QTP (supply QTP) or BUY_QTP")
		asset := fs.String("asset", "XMR", "counter asset (XMR, ZEC, ETH, LUSD, DAI, USDC, USDT, BTC)")
		chain := fs.String("chain", "", "counter chain (auto-defaulted from asset if blank)")
		price := fs.String("price", "0.0025", "price per 1 QTP in counter asset units")
		minQTP := fs.Float64("min", 10, "minimum QTP per fill")
		maxQTP := fs.Float64("max", 500, "maximum QTP per fill")
		availQTP := fs.Float64("available", 5000, "total available QTP liquidity")
		ttl := fs.Uint64("ttl", swap.DefaultOfferTTLBlks, "offer lifetime in blocks")
		counterAddr := fs.String("counter-addr", "", "maker counterparty address/pubkey on target chain")
		label := fs.String("label", "QuantaPay-Maker", "optional maker display label")
		nonce := fs.Uint64("nonce", uint64(time.Now().Unix()), "unique offer nonce")
		rpc := fs.String("rpc", defaultWalletRPC, "RPC base URL")
		_ = fs.Parse(args[1:])

		id, zw := loadColdWallet(*file)
		req, err := swap.SignPostOffer(id, &swap.PostOfferRequest{
			Side:                  *side,
			MakerAddress:          zw.Address().Encode(),
			MakerCounterpartyAddr: *counterAddr,
			MakerLabel:            *label,
			CounterAsset:          *asset,
			CounterChain:          *chain,
			PricePerQTP:           *price,
			MinQTPAtomic:          uint64(math.Round(*minQTP * float64(monetary.AtomicUnitsPerCoin))),
			MaxQTPAtomic:          uint64(math.Round(*maxQTP * float64(monetary.AtomicUnitsPerCoin))),
			AvailableQTPAtomic:    uint64(math.Round(*availQTP * float64(monetary.AtomicUnitsPerCoin))),
			TTLBlocks:             *ttl,
			Nonce:                 *nonce,
		})
		if err != nil {
			fatal(err)
		}
		b, _ := json.Marshal(req)
		out, err := postJSON(strings.TrimRight(*rpc, "/")+"/api/swaps/offers/post", b)
		if err != nil {
			fatal(err)
		}
		fmt.Println(string(out))
	case "take":
		fs := flag.NewFlagSet("swap take", flag.ExitOnError)
		file := fs.String("file", "quantapay-wallet.json", "taker cold wallet JSON file")
		offerHex := fs.String("offer", "", "64-hex offer_id to fill")
		qtpAmt := fs.Float64("qtp", 10, "QTP amount to buy/sell")
		hlHex := fs.String("hashlock", "", "optional 64-hex SHA-256 hashlock or XMR claim pub (auto-generated if blank)")
		xmrRefHex := fs.String("xmr-refund-pub", "", "optional XMR refund pubkey P_B")
		counterAddr := fs.String("counter-addr", "", "optional taker address on counterparty chain")
		nonce := fs.Uint64("nonce", uint64(time.Now().Unix()), "unique fill nonce")
		rpc := fs.String("rpc", defaultWalletRPC, "RPC base URL")
		_ = fs.Parse(args[1:])

		id, zw := loadColdWallet(*file)
		offerID, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(*offerHex), "0x"))
		if err != nil {
			fatal(fmt.Errorf("invalid --offer: %w", err))
		}
		var hashLock pqcrypto.Hash
		if s := strings.TrimPrefix(strings.TrimSpace(*hlHex), "0x"); s != "" {
			hashLock, err = pqcrypto.ParseHash(s)
			if err != nil {
				fatal(fmt.Errorf("invalid --hashlock: %w", err))
			}
		} else {
			pre, hl, gerr := swap.GenerateSecret()
			if gerr != nil {
				fatal(gerr)
			}
			hashLock = hl
			fmt.Printf("Generated HTLC Preimage (KEEP SECRET!): 0x%s\n", hex.EncodeToString(pre[:]))
			fmt.Printf("Generated HTLC HashLock               : 0x%s\n", hl.Hex())
		}
		var xmrRef pqcrypto.Hash
		if s := strings.TrimPrefix(strings.TrimSpace(*xmrRefHex), "0x"); s != "" {
			xmrRef, err = pqcrypto.ParseHash(s)
			if err != nil {
				fatal(fmt.Errorf("invalid --xmr-refund-pub: %w", err))
			}
		}
		req, err := swap.SignTakeOffer(id, &swap.TakeOfferRequest{
			OfferID:               offerID,
			TakerAddress:          zw.Address().Encode(),
			TakerCounterpartyAddr: *counterAddr,
			QTPAmountAtomic:       uint64(math.Round(*qtpAmt * float64(monetary.AtomicUnitsPerCoin))),
			HashLock:              hashLock,
			XMRRefundPub:          xmrRef,
			Nonce:                 *nonce,
		})
		if err != nil {
			fatal(err)
		}
		b, _ := json.Marshal(req)
		out, err := postJSON(strings.TrimRight(*rpc, "/")+"/api/swaps/offers/take", b)
		if err != nil {
			fatal(err)
		}
		fmt.Println(string(out))
	case "cancel":
		fs := flag.NewFlagSet("swap cancel", flag.ExitOnError)
		file := fs.String("file", "quantapay-wallet.json", "maker cold wallet JSON file")
		offerHex := fs.String("offer", "", "64-hex offer_id to cancel")
		rpc := fs.String("rpc", defaultWalletRPC, "RPC base URL")
		_ = fs.Parse(args[1:])
		id, _ := loadColdWallet(*file)
		offerID, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(*offerHex), "0x"))
		if err != nil {
			fatal(fmt.Errorf("invalid --offer: %w", err))
		}
		req, err := swap.SignCancelOffer(id, offerID)
		if err != nil {
			fatal(err)
		}
		b, _ := json.Marshal(req)
		out, err := postJSON(strings.TrimRight(*rpc, "/")+"/api/swaps/offers/cancel", b)
		if err != nil {
			fatal(err)
		}
		fmt.Println(string(out))
	case "maker":
		runSwapMakerBot(args[1:])
	default:
		fatal(fmt.Errorf("unknown swap subcommand %q", args[0]))
	}
}

var makerHTTPClient = &http.Client{Timeout: 15 * time.Second}

func resolveMakerBasePrice(baseURL, priceFlag string) (float64, error) {
	trimmed := strings.TrimSpace(priceFlag)
	if strings.EqualFold(trimmed, "oracle") {
		resp, err := makerHTTPClient.Get(baseURL + "/api/status")
		if err != nil {
			return 0, fmt.Errorf("fetch /api/status for oracle price: %w", err)
		}
		defer resp.Body.Close()
		var st struct {
			Oracle struct {
				TWAPPriceMicroUSD uint64 `json:"twap_price_micro_usd"`
			} `json:"oracle"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
			return 0, fmt.Errorf("decode /api/status oracle price: %w", err)
		}
		if st.Oracle.TWAPPriceMicroUSD == 0 {
			return 0, errors.New("on-chain oracle TWAP is unseeded (0); pass an explicit numeric --price instead of --price=oracle")
		}
		return float64(st.Oracle.TWAPPriceMicroUSD) / 1e6, nil
	}
	v, err := strconv.ParseFloat(trimmed, 64)
	if err != nil || !(v > 0) || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, fmt.Errorf("invalid --price %q (must be positive number or 'oracle')", priceFlag)
	}
	return v, nil
}

// runSwapMakerBot runs an automated 24/7 peer-to-peer QuantaPay Liquidity Provider bot:
// posts signed ML-DSA-87 SELL_QTP / BUY_QTP / BOTH offers (with optional spread-bps, oracle TWAP,
// and automatic TTL renewal), polls for incoming Taker fills, auto-locks QTP HTLC / XMR swaps
// for SELL_QTP fills, alerts on incoming BUY_QTP POS hedges, and cancels open offers on SIGINT/SIGTERM.
func runSwapMakerBot(args []string) {
	fs := flag.NewFlagSet("swap maker", flag.ExitOnError)
	file := fs.String("file", "quantapay-wallet.json", "maker cold wallet JSON file")
	sideFlag := fs.String("side", swap.OfferSideSellQTP, "quote side: SELL_QTP, BUY_QTP, or BOTH")
	asset := fs.String("asset", "XMR", "counter asset to quote (XMR, ZEC, ETH, LUSD, DAI, USDC, EURC, USDT, BTC)")
	chain := fs.String("chain", "", "counter chain (auto-defaulted from asset)")
	price := fs.String("price", "0.0025", "mid price per 1 QTP in counter asset units (or 'oracle' for BFT USD TWAP)")
	spreadBps := fs.Uint64("spread-bps", 0, "spread in basis points around mid price (+bps for SELL_QTP, -bps for BUY_QTP)")
	minQTP := fs.Float64("min", 10, "minimum QTP per fill")
	maxQTP := fs.Float64("max", 500, "maximum QTP per fill")
	availQTP := fs.Float64("available", 5000, "total QTP liquidity to offer per side")
	ttl := fs.Uint64("ttl", swap.DefaultOfferTTLBlks, "offer TTL in blocks")
	renewMargin := fs.Uint64("renew-margin", 60, "automatically renew offers when within this many blocks of expiry")
	refundBlks := fs.Uint64("refund-blocks", 120, "HTLC refund window in blocks")
	counterAddr := fs.String("counter-addr", "", "maker receiving/sending address on counterparty chain")
	label := fs.String("label", "AutoMaker-QTP", "maker display label")
	pollInt := fs.Duration("poll", 5*time.Second, "poll interval for incoming fills")
	once := fs.Bool("once", false, "run one post + fill-matching cycle and exit")
	rpc := fs.String("rpc", defaultWalletRPC, "RPC base URL")
	_ = fs.Parse(args)

	sides, err := swap.ParseMakerSides(*sideFlag)
	if err != nil {
		fatal(err)
	}

	baseURL := strings.TrimRight(*rpc, "/")
	id, zw := loadColdWallet(*file)

	postOfferForSide := func(s string) (*swap.SwapOffer, error) {
		mid, err := resolveMakerBasePrice(baseURL, *price)
		if err != nil {
			return nil, err
		}
		quotePrice, err := swap.ComputeMakerQuotePrice(mid, s, *spreadBps, *asset)
		if err != nil {
			return nil, err
		}
		postReq, err := swap.SignPostOffer(id, &swap.PostOfferRequest{
			Side:                  s,
			MakerAddress:          zw.Address().Encode(),
			MakerCounterpartyAddr: *counterAddr,
			MakerLabel:            *label,
			CounterAsset:          *asset,
			CounterChain:          *chain,
			PricePerQTP:           quotePrice,
			MinQTPAtomic:          uint64(math.Round(*minQTP * float64(monetary.AtomicUnitsPerCoin))),
			MaxQTPAtomic:          uint64(math.Round(*maxQTP * float64(monetary.AtomicUnitsPerCoin))),
			AvailableQTPAtomic:    uint64(math.Round(*availQTP * float64(monetary.AtomicUnitsPerCoin))),
			TTLBlocks:             *ttl,
			Nonce:                 uint64(time.Now().UnixNano()),
		})
		if err != nil {
			return nil, err
		}
		pb, _ := json.Marshal(postReq)
		respRaw, err := postJSON(baseURL+"/api/swaps/offers/post", pb)
		if err != nil {
			return nil, fmt.Errorf("post maker %s offer: %w", s, err)
		}
		var posted struct {
			Offer *swap.SwapOffer `json:"offer"`
		}
		if err := json.Unmarshal(respRaw, &posted); err != nil || posted.Offer == nil {
			return nil, fmt.Errorf("decode posted %s offer: %s", s, string(respRaw))
		}
		o := posted.Offer
		fmt.Printf("[maker-bot] LIVE Offer %s | %s %s @ %s %s/QTP | avail=%s | expires=#%d\n",
			o.ID.Short(), o.Side, o.CounterAsset, o.PricePerQTP, o.CounterAsset, o.AvailableQTP, o.ExpiresHeight)
		return o, nil
	}

	activeOffers := make(map[string]*swap.SwapOffer, len(sides))
	for _, s := range sides {
		o, err := postOfferForSide(s)
		if err != nil {
			fatal(err)
		}
		activeOffers[s] = o
	}

	lockedFills := swap.NewBoundedHashSet(10000)
	alertedBuyFills := swap.NewBoundedHashSet(10000)
	var swapNonce uint64 = uint64(time.Now().Unix())

	processOnce := func() {
		for _, s := range sides {
			offer := activeOffers[s]
			if offer == nil {
				continue
			}
			resp, err := makerHTTPClient.Get(fmt.Sprintf("%s/api/swaps/offers?offer_id=%s", baseURL, offer.ID.Hex()))
			if err != nil {
				fmt.Printf("[maker-bot] WARN poll failed (%s): %v\n", s, err)
				continue
			}
			var book struct {
				Height uint64                `json:"height"`
				Fills  []*swap.SwapOrderFill `json:"fills"`
			}
			decErr := json.NewDecoder(resp.Body).Decode(&book)
			resp.Body.Close()
			if decErr != nil {
				continue
			}
			for _, f := range book.Fills {
				if f == nil || f.Status != swap.FillStatusRequested {
					continue
				}
				if s == swap.OfferSideBuyQTP {
					if !alertedBuyFills.Has(f.ID) {
						alertedBuyFills.Add(f.ID)
						fmt.Printf("[maker-bot] INCOMING BUY_QTP POS/Taker Fill %s | Taker locks %s <-> Maker sends %s %s to %s | HashLock=0x%s\n",
							f.ID.Short(), f.QTPAmount, f.CounterAmount, f.CounterAsset, f.TakerCounterpartyAddr, f.HashLock.Hex())
					}
					continue
				}
				if lockedFills.Has(f.ID) {
					continue
				}
				swapNonce++
				mode := "STANDARD_HTLC"
				dir := "QTP_TO_" + f.CounterAsset
				xmrRefPub := pqcrypto.Hash{}
				if f.CounterAsset == "XMR" {
					mode = "XMR_ED25519"
					// Maker MUST generate and retain its own refund key share s_B -> P_B (R8-P9-1).
					mkShare, err := swap.GenerateXMRKeyShare()
					if err != nil {
						fmt.Printf("[maker-bot] WARN generate XMR refund share for fill %s: %v\n", f.ID.Short(), err)
						continue
					}
					xmrRefPub, err = pqcrypto.ParseHash(mkShare.PublicSpendHex)
					if err != nil {
						fmt.Printf("[maker-bot] WARN parse XMR refund pub for fill %s: %v\n", f.ID.Short(), err)
						continue
					}
					fmt.Printf("[maker-bot] XMR REFUND SHARE for fill %s (KEEP SECRET): s_B=%s P_B=%s v_B=%s\n",
						f.ID.Short(), mkShare.PrivateSpendHex, mkShare.PublicSpendHex, mkShare.PrivateViewHex)
				} else if f.CounterAsset == "ZEC" {
					mode = "ZEC_P2SH"
				} else if f.CounterAsset == "BTC" {
					mode = "BTC_HTLC"
				}
				cReq, err := swap.SignCreateSwap(id, &swap.CreateSwapRequest{
					Direction:        dir,
					RecipientPKHash:  f.TakerPKHash,
					RecipientAddress: f.TakerAddress,
					QTPAmountAtomic:  f.QTPAmountAtomic,
					HashLock:         f.HashLock,
					XMRRefundPub:     xmrRefPub,
					EVMChain:         f.CounterChain,
					EVMToken:         f.CounterAsset,
					EVMAmount:        f.CounterAmount,
					EVMMode:          mode,
					RefundBlocks:     *refundBlks,
					Nonce:            swapNonce,
				})
				if err != nil {
					fmt.Printf("[maker-bot] WARN sign swap for fill %s: %v\n", f.ID.Short(), err)
					continue
				}
				cb, _ := json.Marshal(cReq)
				cRaw, err := postJSON(baseURL+"/api/swaps/create", cb)
				if err != nil {
					fmt.Printf("[maker-bot] WARN create swap for fill %s: %v\n", f.ID.Short(), err)
					continue
				}
				var created struct {
					Swap *swap.Swap `json:"swap"`
				}
				if err := json.Unmarshal(cRaw, &created); err != nil || created.Swap == nil {
					continue
				}
				lReq, err := swap.SignLinkFill(id, f.ID, created.Swap.ID)
				if err != nil {
					continue
				}
				lb, _ := json.Marshal(lReq)
				if _, err := postJSON(baseURL+"/api/swaps/offers/link", lb); err != nil {
					fmt.Printf("[maker-bot] WARN link fill %s -> swap %s: %v\n", f.ID.Short(), created.Swap.ID.Short(), err)
					continue
				}
				lockedFills.Add(f.ID)
				fmt.Printf("[maker-bot] AUTO-LOCKED Swap %s for Fill %s | %s <-> %s %s | Taker=%s\n",
					created.Swap.ID.Short(), f.ID.Short(), f.QTPAmount, f.CounterAmount, f.CounterAsset, f.TakerPKHash.Short())
			}

			if !*once && book.Height > 0 && swap.ShouldRefreshOffer(book.Height, offer.ExpiresHeight, *renewMargin) {
				fmt.Printf("[maker-bot] Renewing %s offer %s (height=#%d, expires=#%d)...\n",
					s, offer.ID.Short(), book.Height, offer.ExpiresHeight)
				if nextOffer, rerr := postOfferForSide(s); rerr != nil {
					fmt.Printf("[maker-bot] WARN renew %s offer: %v\n", s, rerr)
				} else {
					activeOffers[s] = nextOffer
				}
			}
		}
	}

	processOnce()
	if *once {
		return
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	ticker := time.NewTicker(*pollInt)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			processOnce()
		case sig := <-sigCh:
			fmt.Printf("\n[maker-bot] Caught %v — canceling open offers before exit...\n", sig)
			for s, offer := range activeOffers {
				if offer == nil {
					continue
				}
				cReq, err := swap.SignCancelOffer(id, offer.ID)
				if err != nil {
					continue
				}
				cb, _ := json.Marshal(cReq)
				if _, err := postJSON(baseURL+"/api/swaps/offers/cancel", cb); err != nil {
					fmt.Printf("[maker-bot] WARN cancel %s %s: %v\n", s, offer.ID.Short(), err)
				} else {
					fmt.Printf("[maker-bot] Canceled %s offer %s cleanly.\n", s, offer.ID.Short())
				}
			}
			return
		}
	}
}

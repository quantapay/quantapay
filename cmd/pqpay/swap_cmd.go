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
	"strings"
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
	default:
		fatal(fmt.Errorf("unknown swap subcommand %q", args[0]))
	}
}

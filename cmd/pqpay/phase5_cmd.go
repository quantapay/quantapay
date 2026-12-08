package main

import (
	"bytes"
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
	"pqpay/pkg/staking"
	"pqpay/pkg/vault"
	"pqpay/pkg/zkpool"
)

func runFaucetCmd(args []string) {
	fs := flag.NewFlagSet("faucet", flag.ExitOnError)
	addr := fs.String("address", "", "recipient qtpzk1... stealth address (or pass --file)")
	file := fs.String("file", "", "optional cold wallet JSON file to claim into")
	rpc := fs.String("rpc", defaultWalletRPC, "node RPC / Explorer base URL")
	_ = fs.Parse(args)

	target := strings.TrimSpace(*addr)
	if target == "" && strings.TrimSpace(*file) != "" {
		_, zw := loadColdWallet(*file)
		target = zw.Address().Encode()
	}
	if target == "" {
		fatal(errors.New("pass --address=qtpzk1... or --file=quantapay-wallet.json"))
	}
	body, _ := json.Marshal(map[string]string{"address": target})
	respBody, err := postJSON(strings.TrimRight(*rpc, "/")+"/api/faucet", body)
	if err != nil {
		fatal(err)
	}
	fmt.Println(string(respBody))
}

func runValidatorCmd(args []string) {
	if len(args) < 1 {
		fmt.Println("Usage:")
		fmt.Println("  pqpay validator list        [--rpc=https://explorer.quantapay.org]")
		fmt.Println("  pqpay validator register    --key=/var/lib/pqpay/node.key --moniker=my-node --stake=100 [--p2p=host:9000] [--reward=qtpzk1...] [--rpc=...]")
		fmt.Println("  pqpay validator unbond      --key=/var/lib/pqpay/node.key [--rpc=...]")
		fmt.Println("  pqpay validator delegations [--delegator=<pk_hash>] [--rpc=...]")
		fmt.Println("  pqpay validator delegate    --file=wallet.json --validator=<val_id_hex> --amount=50 [--rpc=...]")
		fmt.Println("  pqpay validator undelegate  --file=wallet.json --validator=<val_id_hex> [--rpc=...]")
		fmt.Println("  pqpay validator claim       --file=wallet.json --validator=<val_id_hex> [--rpc=...]")
		os.Exit(2)
	}
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("validator list", flag.ExitOnError)
		rpc := fs.String("rpc", defaultWalletRPC, "RPC base URL")
		_ = fs.Parse(args[1:])
		resp, err := http.Get(strings.TrimRight(*rpc, "/") + "/api/validators")
		if err != nil {
			fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		fmt.Println(string(raw))
	case "register":
		fs := flag.NewFlagSet("validator register", flag.ExitOnError)
		keyPath := fs.String("key", "", "path to node.key (64-hex seed) or cold wallet JSON")
		moniker := fs.String("moniker", "community-validator", "validator moniker")
		p2pAddr := fs.String("p2p", "", "optional public P2P host:port")
		reward := fs.String("reward", "", "optional cold qtpzk1... payout address")
		stakeQTP := fs.Float64("stake", 100, "bonded stake in QTP (min 100)")
		rpc := fs.String("rpc", defaultWalletRPC, "RPC base URL")
		_ = fs.Parse(args[1:])
		id := loadIdentityFlexible(*keyPath)
		stakeAtomic := uint64(math.Round(*stakeQTP * float64(monetary.AtomicUnitsPerCoin)))
		req, err := staking.SignRegister(id, *moniker, *p2pAddr, *reward, stakeAtomic)
		if err != nil {
			fatal(err)
		}
		b, _ := json.Marshal(req)
		out, err := postJSON(strings.TrimRight(*rpc, "/")+"/api/validators/register", b)
		if err != nil {
			fatal(err)
		}
		fmt.Println(string(out))
	case "unbond":
		fs := flag.NewFlagSet("validator unbond", flag.ExitOnError)
		keyPath := fs.String("key", "", "path to node.key or cold wallet JSON")
		height := fs.Uint64("height", 0, "optional current height")
		rpc := fs.String("rpc", defaultWalletRPC, "RPC base URL")
		_ = fs.Parse(args[1:])
		id := loadIdentityFlexible(*keyPath)
		req, err := staking.SignUnbond(id, *height)
		if err != nil {
			fatal(err)
		}
		b, _ := json.Marshal(req)
		out, err := postJSON(strings.TrimRight(*rpc, "/")+"/api/validators/unbond", b)
		if err != nil {
			fatal(err)
		}
		fmt.Println(string(out))
	case "delegations":
		fs := flag.NewFlagSet("validator delegations", flag.ExitOnError)
		delHex := fs.String("delegator", "", "optional 64-hex delegator SpendPKHash filter")
		rpc := fs.String("rpc", defaultWalletRPC, "RPC base URL")
		_ = fs.Parse(args[1:])
		url := strings.TrimRight(*rpc, "/") + "/api/staking/delegations"
		if strings.TrimSpace(*delHex) != "" {
			url += "?delegator=" + strings.TrimSpace(*delHex)
		}
		resp, err := http.Get(url)
		if err != nil {
			fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		fmt.Println(string(raw))
	case "delegate":
		fs := flag.NewFlagSet("validator delegate", flag.ExitOnError)
		file := fs.String("file", "quantapay-wallet.json", "delegator cold wallet JSON file")
		valHex := fs.String("validator", "", "target ACTIVE validator_id (64-hex)")
		amtQTP := fs.Float64("amount", 10, "QTP amount to delegate (min 10 QTP)")
		nonce := fs.Uint64("nonce", uint64(time.Now().Unix()), "unique delegation nonce")
		rpc := fs.String("rpc", defaultWalletRPC, "RPC base URL")
		_ = fs.Parse(args[1:])
		id, zw := loadColdWallet(*file)
		valID, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(*valHex), "0x"))
		if err != nil {
			fatal(fmt.Errorf("invalid --validator: %w", err))
		}
		amtAtomic := uint64(math.Round(*amtQTP * float64(monetary.AtomicUnitsPerCoin)))
		req, err := staking.SignDelegate(id, valID, zw.Address().Encode(), amtAtomic, *nonce)
		if err != nil {
			fatal(err)
		}
		b, _ := json.Marshal(req)
		out, err := postJSON(strings.TrimRight(*rpc, "/")+"/api/staking/delegate", b)
		if err != nil {
			fatal(err)
		}
		fmt.Println(string(out))
	case "undelegate":
		fs := flag.NewFlagSet("validator undelegate", flag.ExitOnError)
		file := fs.String("file", "quantapay-wallet.json", "delegator cold wallet JSON file")
		valHex := fs.String("validator", "", "target validator_id (64-hex)")
		height := fs.Uint64("height", 0, "optional current block height")
		rpc := fs.String("rpc", defaultWalletRPC, "RPC base URL")
		_ = fs.Parse(args[1:])
		id, _ := loadColdWallet(*file)
		valID, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(*valHex), "0x"))
		if err != nil {
			fatal(fmt.Errorf("invalid --validator: %w", err))
		}
		req, err := staking.SignUndelegate(id, valID, *height)
		if err != nil {
			fatal(err)
		}
		b, _ := json.Marshal(req)
		out, err := postJSON(strings.TrimRight(*rpc, "/")+"/api/staking/undelegate", b)
		if err != nil {
			fatal(err)
		}
		fmt.Println(string(out))
	case "claim":
		fs := flag.NewFlagSet("validator claim", flag.ExitOnError)
		file := fs.String("file", "quantapay-wallet.json", "delegator cold wallet JSON file")
		valHex := fs.String("validator", "", "target validator_id (64-hex)")
		nonce := fs.Uint64("nonce", uint64(time.Now().Unix()), "unique claim nonce")
		rpc := fs.String("rpc", defaultWalletRPC, "RPC base URL")
		_ = fs.Parse(args[1:])
		id, _ := loadColdWallet(*file)
		valID, err := pqcrypto.ParseHash(strings.TrimPrefix(strings.TrimSpace(*valHex), "0x"))
		if err != nil {
			fatal(fmt.Errorf("invalid --validator: %w", err))
		}
		req, err := staking.SignClaimRewards(id, valID, *nonce)
		if err != nil {
			fatal(err)
		}
		b, _ := json.Marshal(req)
		out, err := postJSON(strings.TrimRight(*rpc, "/")+"/api/staking/claim", b)
		if err != nil {
			fatal(err)
		}
		fmt.Println(string(out))
	default:
		fatal(fmt.Errorf("unknown validator subcommand %q", args[0]))
	}
}

func runVaultCmd(args []string) {
	if len(args) < 1 {
		fmt.Println("Usage:")
		fmt.Println("  pqpay vault list    [--rpc=https://explorer.quantapay.org]")
		fmt.Println("  pqpay vault create  --file=owner.json --label=\"Savings\" --guardians=<pk1>,<pk2>,<pk3> --threshold=2 --delay=6 [--rpc=...]")
		fmt.Println("  pqpay vault approve --file=guardian.json --vault=<id> --new-owner-pk=<hex> --new-owner-addr=qtpzk1... [--rpc=...]")
		fmt.Println("  pqpay vault cancel  --file=owner.json --vault=<id> --initiated-height=<h> [--rpc=...]")
		fmt.Println("  pqpay vault execute --vault=<id> [--rpc=...]")
		os.Exit(2)
	}
	switch args[0] {
	case "list":
		fs := flag.NewFlagSet("vault list", flag.ExitOnError)
		rpc := fs.String("rpc", defaultWalletRPC, "RPC base URL")
		_ = fs.Parse(args[1:])
		resp, err := http.Get(strings.TrimRight(*rpc, "/") + "/api/vaults")
		if err != nil {
			fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		fmt.Println(string(raw))
	case "create":
		fs := flag.NewFlagSet("vault create", flag.ExitOnError)
		file := fs.String("file", "quantapay-wallet.json", "owner wallet file")
		label := fs.String("label", "QuantaPay PQ Vault", "vault label")
		guardsCSV := fs.String("guardians", "", "comma-separated 64-hex ML-DSA-87 Spend PK Hashes")
		threshold := fs.Int("threshold", 2, "guardian approval threshold M")
		delay := fs.Uint64("delay", 6, "timelock veto window in blocks")
		nonce := fs.Uint64("nonce", uint64(time.Now().Unix()), "unique vault nonce")
		rpc := fs.String("rpc", defaultWalletRPC, "RPC base URL")
		_ = fs.Parse(args[1:])
		id, zw := loadColdWallet(*file)
		var guardians []pqcrypto.Hash
		for _, s := range strings.Split(*guardsCSV, ",") {
			if t := strings.TrimSpace(s); t != "" {
				h, err := pqcrypto.ParseHash(t)
				if err != nil {
					fatal(fmt.Errorf("invalid guardian hash %q: %w", t, err))
				}
				guardians = append(guardians, h)
			}
		}
		req, err := vault.SignCreateVault(id, *label, zw.Address().Encode(), guardians, *threshold, *delay, *nonce)
		if err != nil {
			fatal(err)
		}
		b, _ := json.Marshal(req)
		out, err := postJSON(strings.TrimRight(*rpc, "/")+"/api/vaults/create", b)
		if err != nil {
			fatal(err)
		}
		fmt.Println(string(out))
	case "approve":
		fs := flag.NewFlagSet("vault approve", flag.ExitOnError)
		file := fs.String("file", "guardian.json", "guardian wallet file")
		vaultHex := fs.String("vault", "", "64-hex vault ID")
		newPKHex := fs.String("new-owner-pk", "", "64-hex new owner Spend PK Hash")
		newAddr := fs.String("new-owner-addr", "", "new owner qtpzk1... stealth address")
		rpc := fs.String("rpc", defaultWalletRPC, "RPC base URL")
		_ = fs.Parse(args[1:])
		id, _ := loadColdWallet(*file)
		vid, err := pqcrypto.ParseHash(*vaultHex)
		if err != nil {
			fatal(err)
		}
		npk, err := pqcrypto.ParseHash(*newPKHex)
		if err != nil {
			fatal(err)
		}
		req, err := vault.SignApproveRecovery(id, vid, npk, *newAddr)
		if err != nil {
			fatal(err)
		}
		b, _ := json.Marshal(req)
		out, err := postJSON(strings.TrimRight(*rpc, "/")+"/api/vaults/approve", b)
		if err != nil {
			fatal(err)
		}
		fmt.Println(string(out))
	case "cancel":
		fs := flag.NewFlagSet("vault cancel", flag.ExitOnError)
		file := fs.String("file", "owner.json", "current owner wallet file")
		vaultHex := fs.String("vault", "", "64-hex vault ID")
		initH := fs.Uint64("initiated-height", 0, "pending recovery initiated_height")
		rpc := fs.String("rpc", defaultWalletRPC, "RPC base URL")
		_ = fs.Parse(args[1:])
		id, _ := loadColdWallet(*file)
		vid, err := pqcrypto.ParseHash(*vaultHex)
		if err != nil {
			fatal(err)
		}
		req, err := vault.SignCancelRecovery(id, vid, *initH)
		if err != nil {
			fatal(err)
		}
		b, _ := json.Marshal(req)
		out, err := postJSON(strings.TrimRight(*rpc, "/")+"/api/vaults/cancel", b)
		if err != nil {
			fatal(err)
		}
		fmt.Println(string(out))
	case "execute":
		fs := flag.NewFlagSet("vault execute", flag.ExitOnError)
		vaultHex := fs.String("vault", "", "64-hex vault ID")
		rpc := fs.String("rpc", defaultWalletRPC, "RPC base URL")
		_ = fs.Parse(args[1:])
		vid, err := pqcrypto.ParseHash(*vaultHex)
		if err != nil {
			fatal(err)
		}
		b, _ := json.Marshal(map[string]any{"vault_id": vid})
		out, err := postJSON(strings.TrimRight(*rpc, "/")+"/api/vaults/execute", b)
		if err != nil {
			fatal(err)
		}
		fmt.Println(string(out))
	default:
		fatal(fmt.Errorf("unknown vault subcommand %q", args[0]))
	}
}

func loadIdentityFlexible(path string) *pqcrypto.Identity {
	if strings.TrimSpace(path) == "" {
		fatal(errors.New("--key path is required"))
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		fatal(err)
	}
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "{") {
		id, _ := loadColdWallet(path)
		return id
	}
	seedBytes, err := hex.DecodeString(trimmed)
	if err != nil || len(seedBytes) != 32 {
		fatal(errors.New("key file must be a 64-hex node.key seed or cold wallet JSON"))
	}
	var seed [32]byte
	copy(seed[:], seedBytes)
	id, err := pqcrypto.DeriveIdentityFromSeed(seed)
	if err != nil {
		fatal(err)
	}
	_ = zkpool.NewZKWallet(id)
	return id
}

func postJSON(url string, body []byte) ([]byte, error) {
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(out)))
	}
	return out, nil
}

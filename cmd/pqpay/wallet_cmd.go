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

	"pqpay/pkg/consensus"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/recovery"
	"pqpay/pkg/stark"
	"pqpay/pkg/zkpool"
)

const defaultWalletRPC = "https://explorer.quantapay.org"

type coldWalletFile struct {
	Version int    `json:"version"`
	SeedHex string `json:"seed_hex"`
	Address string `json:"address"`
}

func runWalletCmd(args []string) {
	if len(args) < 1 {
		walletUsage()
		os.Exit(2)
	}
	switch args[0] {
	case "init":
		runWalletInit(args[1:])
	case "address":
		runWalletAddress(args[1:])
	case "mnemonic":
		runWalletMnemonic(args[1:])
	case "split":
		runWalletSplit(args[1:])
	case "recover":
		runWalletRecover(args[1:])
	case "balance":
		runWalletBalance(args[1:])
	case "send":
		runWalletSend(args[1:])
	case "viewkey":
		runWalletViewKey(args[1:])
	case "audit":
		runWalletAudit(args[1:])
	default:
		walletUsage()
		os.Exit(2)
	}
}

func walletUsage() {
	fmt.Println("QuantaPay (QTP) Standalone Cold Wallet CLI (keys & zk-STARK proofs stay 100% local)")
	fmt.Println("Usage:")
	fmt.Println("  pqpay wallet init     [--file=wallet.json] [--seed=<64-hex>] [--mnemonic=\"24 words...\"] [--force]")
	fmt.Println("  pqpay wallet address  [--file=wallet.json]")
	fmt.Println("  pqpay wallet mnemonic [--file=wallet.json]")
	fmt.Println("  pqpay wallet split    [--file=wallet.json] [--threshold=2] [--shares=3]")
	fmt.Println("  pqpay wallet recover  [--file=wallet.json] [--force] <qtpshare1-...> <qtpshare1-...> [...]")
	fmt.Println("  pqpay wallet balance  [--file=wallet.json] [--rpc=https://explorer.quantapay.org]")
	fmt.Println("  pqpay wallet send     [--file=wallet.json] --to=<qtpzk1...|quantapay:URI> --amount=1.0 [--memo=...] [--rpc=...]")
	fmt.Println("  pqpay wallet viewkey  [--file=wallet.json]                                 Export read-only qtpvk1... audit key")
	fmt.Println("  pqpay wallet audit    --viewkey=qtpvk1... [--rpc=https://explorer.quantapay.org]")
}

func runWalletInit(args []string) {
	fs := flag.NewFlagSet("wallet init", flag.ExitOnError)
	path := fs.String("file", "quantapay-wallet.json", "output wallet file path (0600)")
	seedHex := fs.String("seed", "", "optional 64-char hex seed to import an existing wallet")
	mnemonic := fs.String("mnemonic", "", "optional 24-word QuantaPay recovery phrase to import")
	force := fs.Bool("force", false, "overwrite existing wallet file if present")
	_ = fs.Parse(args)

	if !*force {
		if _, err := os.Stat(*path); err == nil {
			fatal(fmt.Errorf("wallet file %s already exists (pass --force to overwrite)", *path))
		}
	}

	var id *pqcrypto.Identity
	var err error
	if strings.TrimSpace(*mnemonic) != "" {
		seed, decErr := recovery.DecodeMnemonic(*mnemonic)
		if decErr != nil {
			fatal(fmt.Errorf("invalid --mnemonic: %w", decErr))
		}
		id, err = pqcrypto.DeriveIdentityFromSeed(seed)
	} else if strings.TrimSpace(*seedHex) != "" {
		raw, decErr := hex.DecodeString(strings.TrimSpace(*seedHex))
		if decErr != nil || len(raw) != 32 {
			fatal(errors.New("--seed must be 64 hex characters (32 bytes)"))
		}
		var seed [32]byte
		copy(seed[:], raw)
		id, err = pqcrypto.DeriveIdentityFromSeed(seed)
	} else {
		id, err = pqcrypto.GenerateIdentity()
	}
	if err != nil {
		fatal(err)
	}

	zw := zkpool.NewZKWallet(id)
	wf := coldWalletFile{
		Version: 1,
		SeedHex: hex.EncodeToString(id.Seed[:]),
		Address: zw.Address().Encode(),
	}
	data, err := json.MarshalIndent(wf, "", "  ")
	if err != nil {
		fatal(err)
	}
	if err := os.WriteFile(*path, append(data, '\n'), 0o600); err != nil {
		fatal(err)
	}

	fmt.Printf("=== QuantaPay (QTP) Cold Wallet Saved (%s, mode 0600) ===\n", *path)
	fmt.Printf("Spend PK Hash (ML-DSA-87) : %s\n", id.SpendPKHash.Hex())
	fmt.Printf("Validator ID  (ML-DSA-65) : %s\n", consensus.ValidatorID(id).Hex())
	fmt.Printf("Receiving Address (qtpzk1...):\n%s\n", wf.Address)
	fmt.Printf("\n24-Word Recovery Phrase (write down offline or split with 'pqpay wallet split'):\n%s\n", recovery.EncodeMnemonic(id.Seed))
	fmt.Println("\nIMPORTANT: Back up offline. For un-losable quantum-safe backup run: pqpay wallet split --file=" + *path)
}

func runWalletMnemonic(args []string) {
	fs := flag.NewFlagSet("wallet mnemonic", flag.ExitOnError)
	path := fs.String("file", "quantapay-wallet.json", "wallet file path")
	_ = fs.Parse(args)

	id, _ := loadColdWallet(*path)
	fmt.Println(recovery.EncodeMnemonic(id.Seed))
}

func runWalletSplit(args []string) {
	fs := flag.NewFlagSet("wallet split", flag.ExitOnError)
	path := fs.String("file", "quantapay-wallet.json", "wallet file path")
	threshold := fs.Int("threshold", 2, "minimum shares needed to recover (2..16)")
	total := fs.Int("shares", 3, "total shares to generate (threshold..16)")
	_ = fs.Parse(args)

	id, zw := loadColdWallet(*path)
	shares, err := recovery.SplitSeed(id.Seed, *threshold, *total)
	if err != nil {
		fatal(err)
	}
	fmt.Printf("=== QuantaPay Quantum-Safe Shamir Backup (%d-of-%d over GF(256)) ===\n", *threshold, *total)
	fmt.Printf("Wallet Address : %s...\n", zw.Address().Encode()[:32])
	fmt.Printf("Rule           : Any %d shares recover 100%% of funds; any %d share(s) leak mathematically 0 bits.\n\n", *threshold, *threshold-1)
	for i, sh := range shares {
		fmt.Printf("Share %d of %d:\n  %s\n\n", i+1, *total, sh)
	}
	fmt.Println("Store each share in a separate physical/cloud location. Compatible with https://wallet.quantapay.org.")
}

func runWalletRecover(args []string) {
	fs := flag.NewFlagSet("wallet recover", flag.ExitOnError)
	path := fs.String("file", "quantapay-wallet.json", "output recovered wallet file path (0600)")
	force := fs.Bool("force", false, "overwrite existing wallet file if present")
	_ = fs.Parse(args)

	shares := fs.Args()
	if len(shares) < 2 {
		walletUsage()
		fatal(errors.New("pass at least 2 qtpshare1-... strings to recover"))
	}
	if !*force {
		if _, err := os.Stat(*path); err == nil {
			fatal(fmt.Errorf("wallet file %s already exists (pass --force to overwrite)", *path))
		}
	}

	seed, err := recovery.CombineShares(shares)
	if err != nil {
		fatal(fmt.Errorf("Shamir recovery failed: %w", err))
	}
	id, err := pqcrypto.DeriveIdentityFromSeed(seed)
	if err != nil {
		fatal(err)
	}
	zw := zkpool.NewZKWallet(id)
	wf := coldWalletFile{
		Version: 1,
		SeedHex: hex.EncodeToString(id.Seed[:]),
		Address: zw.Address().Encode(),
	}
	data, err := json.MarshalIndent(wf, "", "  ")
	if err != nil {
		fatal(err)
	}
	if err := os.WriteFile(*path, append(data, '\n'), 0o600); err != nil {
		fatal(err)
	}
	fmt.Printf("=== Wallet Cryptographically Recovered (%s, mode 0600) ===\n", *path)
	fmt.Printf("Spend PK Hash (ML-DSA-87) : %s\n", id.SpendPKHash.Hex())
	fmt.Printf("Receiving Address (qtpzk1...):\n%s\n", wf.Address)
}

func loadColdWallet(path string) (*pqcrypto.Identity, *zkpool.ZKWallet) {
	raw, err := os.ReadFile(path)
	if err != nil {
		fatal(fmt.Errorf("read wallet %s: %w", path, err))
	}
	var wf coldWalletFile
	if err := json.Unmarshal(raw, &wf); err != nil {
		fatal(fmt.Errorf("parse wallet %s: %w", path, err))
	}
	seedBytes, err := hex.DecodeString(strings.TrimSpace(wf.SeedHex))
	if err != nil || len(seedBytes) != 32 {
		fatal(errors.New("invalid seed_hex in wallet file"))
	}
	var seed [32]byte
	copy(seed[:], seedBytes)
	id, err := pqcrypto.DeriveIdentityFromSeed(seed)
	if err != nil {
		fatal(err)
	}
	return id, zkpool.NewZKWallet(id)
}

func runWalletAddress(args []string) {
	fs := flag.NewFlagSet("wallet address", flag.ExitOnError)
	path := fs.String("file", "quantapay-wallet.json", "wallet file path")
	_ = fs.Parse(args)

	_, zw := loadColdWallet(*path)
	fmt.Println(zw.Address().Encode())
}

type outputsPageResp struct {
	Height    uint64                  `json:"height"`
	StateRoot stark.Digest            `json:"state_root"`
	MinTxFee  uint64                  `json:"min_tx_fee"`
	NextSince uint64                  `json:"next_since"`
	HasMore   bool                    `json:"has_more"`
	Outputs   []zkpool.ZKOutputRecord `json:"outputs"`
}

func syncColdWalletFromRPC(rpcBase string, zw *zkpool.ZKWallet) (*zkpool.ZKPool, uint64, uint64, error) {
	base := strings.TrimRight(rpcBase, "/")
	client := &http.Client{Timeout: 20 * time.Second}

	allOutputs := make([]zkpool.ZKOutputRecord, 0, 512)
	var since uint64
	var lastHeight uint64
	var lastRoot stark.Digest
	var minFee uint64 = 10_000

	for {
		url := fmt.Sprintf("%s/api/outputs?since=%d&limit=1000", base, since)
		resp, err := client.Get(url)
		if err != nil {
			return nil, 0, 0, fmt.Errorf("fetch %s: %w", url, err)
		}
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			return nil, 0, 0, fmt.Errorf("RPC %s returned %d: %s", url, resp.StatusCode, strings.TrimSpace(string(body)))
		}
		var page outputsPageResp
		if err := json.NewDecoder(resp.Body).Decode(&page); err != nil {
			_ = resp.Body.Close()
			return nil, 0, 0, fmt.Errorf("decode outputs page: %w", err)
		}
		_ = resp.Body.Close()

		allOutputs = append(allOutputs, page.Outputs...)
		lastHeight = page.Height
		lastRoot = page.StateRoot
		if page.MinTxFee > 0 {
			minFee = page.MinTxFee
		}
		if !page.HasMore || len(page.Outputs) == 0 {
			break
		}
		since = page.NextSince
	}

	// Decrypt owned notes locally using 1-byte ViewTag + ML-KEM-1024 (ViewKey never leaves laptop!).
	candidateNFs := make([]stark.Digest, 0)
	for _, rec := range allOutputs {
		note, ok, err := zw.OpenZKNote(rec)
		if err != nil {
			return nil, 0, 0, err
		}
		if ok {
			candidateNFs = append(candidateNFs, note.Nullifier)
		}
	}

	// Query spent status only for our own decrypted note nullifiers (chunked by 500 for large wallets).
	spentNFs := make([]stark.Digest, 0)
	const nfChunk = 500
	for start := 0; start < len(candidateNFs); start += nfChunk {
		end := start + nfChunk
		if end > len(candidateNFs) {
			end = len(candidateNFs)
		}
		batch := candidateNFs[start:end]
		reqBody, _ := json.Marshal(map[string]any{"nullifiers": batch})
		resp, err := client.Post(base+"/api/nullifiers/check", "application/json", bytes.NewReader(reqBody))
		if err != nil {
			return nil, 0, 0, fmt.Errorf("check nullifiers: %w", err)
		}
		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			return nil, 0, 0, fmt.Errorf("nullifier check failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
		}
		var checkResp struct {
			Spent map[string]bool `json:"spent"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&checkResp); err != nil {
			_ = resp.Body.Close()
			return nil, 0, 0, err
		}
		_ = resp.Body.Close()
		for _, nf := range batch {
			if checkResp.Spent[nf.Hex()] {
				spentNFs = append(spentNFs, nf)
			}
		}
	}

	// Reconstruct the exact local Poseidon Merkle tree & verify its root matches remote state_root!
	snap := &zkpool.PoolSnapshot{
		Height:     lastHeight,
		StateRoot:  lastRoot,
		Outputs:    allOutputs,
		Nullifiers: spentNFs,
	}
	localPool, err := zkpool.RestoreFromSnapshot(monetary.DevnetFullEconomicsPolicy(), nil, snap)
	if err != nil {
		return nil, 0, 0, fmt.Errorf("local Poseidon root verification failed: %w", err)
	}
	if _, err := zw.Scan(localPool); err != nil {
		return nil, 0, 0, err
	}
	return localPool, lastHeight, minFee, nil
}

func runWalletBalance(args []string) {
	fs := flag.NewFlagSet("wallet balance", flag.ExitOnError)
	path := fs.String("file", "quantapay-wallet.json", "wallet file path")
	rpc := fs.String("rpc", defaultWalletRPC, "node RPC / Explorer base URL")
	_ = fs.Parse(args)

	_, zw := loadColdWallet(*path)
	localPool, height, minFee, err := syncColdWalletFromRPC(*rpc, zw)
	if err != nil {
		fatal(err)
	}
	notes := zw.UnspentNotes()
	fmt.Printf("=== QuantaPay (QTP) Local Cold Wallet Balance ===\n")
	fmt.Printf("RPC Endpoint        : %s\n", *rpc)
	fmt.Printf("Verified Height     : #%d (Poseidon Root=%s)\n", height, localPool.Root().Short())
	fmt.Printf("Active Min Fee      : %d atomic units (%s)\n", minFee, monetary.FormatQTP(minFee))
	fmt.Printf("Shielded Balance    : %s (%d atomic units)\n", monetary.FormatQTP(zw.Balance()), zw.Balance())
	fmt.Printf("Unspent Shielded    : %d notes\n", len(notes))
	for i, n := range notes {
		fmt.Printf("  [%d] Leaf=#%d | Value=%s | Memo=%q\n", i+1, n.LeafIndex, monetary.FormatQTP(n.Value), string(n.Memo))
	}
}

func runWalletSend(args []string) {
	fs := flag.NewFlagSet("wallet send", flag.ExitOnError)
	path := fs.String("file", "quantapay-wallet.json", "wallet file path")
	rpc := fs.String("rpc", defaultWalletRPC, "node RPC / Explorer base URL")
	toStr := fs.String("to", "", "recipient qtpzk1... stealth address")
	amtQTP := fs.Float64("amount", 0, "amount in QTP to send")
	memo := fs.String("memo", "", "optional encrypted ML-KEM-1024 memo")
	_ = fs.Parse(args)

	target := strings.TrimSpace(*toStr)
	effectiveMemo := *memo
	var amountAtomic uint64
	if strings.HasPrefix(strings.ToLower(target), zkpool.PaymentURIScheme+":") {
		parsedURI, err := zkpool.ParsePaymentURI(target)
		if err != nil {
			fatal(fmt.Errorf("invalid --to payment URI: %w", err))
		}
		target = parsedURI.Address
		if *amtQTP <= 0 && parsedURI.AmountAtoms > 0 {
			amountAtomic = parsedURI.AmountAtoms
		}
		if effectiveMemo == "" && parsedURI.Memo != "" {
			effectiveMemo = parsedURI.Memo
		}
	}
	if amountAtomic == 0 && *amtQTP > 0 {
		amountAtomic = uint64(math.Round(*amtQTP * float64(monetary.AtomicUnitsPerCoin)))
	}
	if target == "" || amountAtomic == 0 {
		walletUsage()
		fatal(errors.New("--to and --amount (> 0) are required"))
	}
	recipient, err := zkpool.ParseZKAddress(target)
	if err != nil {
		fatal(fmt.Errorf("invalid --to address: %w", err))
	}

	_, zw := loadColdWallet(*path)
	fmt.Printf("Syncing shielded outputs from %s...\n", *rpc)
	localPool, height, minFee, err := syncColdWalletFromRPC(*rpc, zw)
	if err != nil {
		fatal(err)
	}
	fmt.Printf("Verified Poseidon Root=%s @ Height #%d | Balance=%s\n",
		localPool.Root().Short(), height, monetary.FormatQTP(zw.Balance()))

	t0 := time.Now()
	fmt.Println("Generating 128-bit Goldilocks zk-STARK proof locally (SpendKey never leaves this device)...")
	tx, receipt, err := zw.CreateZKPaymentWithReceipt(localPool, recipient, amountAtomic, minFee, []byte(effectiveMemo))
	if err != nil {
		fatal(fmt.Errorf("build local ZK tx: %w", err))
	}
	proveDur := time.Since(t0)
	fmt.Printf("Proved locally in %v (proof=%d bytes) -> broadcasting via Dandelion++...\n", proveDur, len(tx.ProofBytes))

	rawBody, err := json.Marshal(tx)
	if err != nil {
		fatal(err)
	}
	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Post(strings.TrimRight(*rpc, "/")+"/api/tx/submit", "application/json", bytes.NewReader(rawBody))
	if err != nil {
		fatal(fmt.Errorf("broadcast raw tx: %w", err))
	}
	defer resp.Body.Close()
	respBytes, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		fatal(fmt.Errorf("broadcast rejected (%d): %s", resp.StatusCode, strings.TrimSpace(string(respBytes))))
	}
	fmt.Printf("SUCCESS: %s\n", strings.TrimSpace(string(respBytes)))
	if receipt != nil {
		if encodedProof, perr := receipt.Encode(); perr == nil {
			fmt.Printf("Selective Payment Proof (share to prove payment without revealing wallet):\n%s\n", encodedProof)
		}
	}
}

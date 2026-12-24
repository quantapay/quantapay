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
	"pqpay/pkg/scanserver"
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
	case "consolidate":
		runWalletConsolidate(args[1:])
	case "viewkey":
		runWalletViewKey(args[1:])
	case "audit":
		runWalletAudit(args[1:])
	case "tax-export":
		runWalletTaxExport(args[1:])
	default:
		walletUsage()
		os.Exit(2)
	}
}

func walletUsage() {
	fmt.Println("QuantaPay (QTP) Standalone Cold Wallet CLI (keys & zk-STARK proofs stay 100% local)")
	fmt.Println("Usage:")
	fmt.Println("  pqpay wallet init        [--file=wallet.json] [--seed=<64-hex>] [--mnemonic=\"24 words...\"] [--force]")
	fmt.Println("  pqpay wallet address     [--file=wallet.json]")
	fmt.Println("  pqpay wallet mnemonic    [--file=wallet.json]")
	fmt.Println("  pqpay wallet split       [--file=wallet.json] [--threshold=2] [--shares=3]")
	fmt.Println("  pqpay wallet recover     [--file=wallet.json] [--force] <qtpshare1-...> <qtpshare1-...> [...]")
	fmt.Println("  pqpay wallet balance     [--file=wallet.json] [--rpc=https://explorer.quantapay.org]")
	fmt.Println("  pqpay wallet send        [--file=wallet.json] --to=<qtpzk1...|quantapay:URI> --amount=1.0 [--memo=...] [--max-inputs=13] [--rpc=...]")
	fmt.Println("  pqpay wallet consolidate [--file=wallet.json] [--max-inputs=13] [--max-txs=20] [--rpc=https://explorer.quantapay.org]")
	fmt.Println("  pqpay wallet viewkey     [--file=wallet.json]                              Export read-only qtpvk1... audit key")
	fmt.Println("  pqpay wallet audit       --viewkey=qtpvk1... [--rpc=https://explorer.quantapay.org]")
	fmt.Println("  pqpay wallet tax-export  (--viewkey=qtpvk1... | --file=wallet.json) [--currency=USD,EUR,GBP,CHF,JPY] [--from-leaf=0] [--out=tax.csv] [--rates-file=rates.csv] [--rate=USD:1.0,EUR:0.92] [--fx=EUR:0.92] [--year=2026] [--rpc=...]")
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
	scanSrv := fs.String("scan-server", "", "optional read-only Viewing Key scan server URL (e.g. http://127.0.0.1:8090) for <50ms sync")
	scanToken := fs.String("scan-token", "", "optional admin Bearer token for --scan-server registration")
	_ = fs.Parse(args)

	_, zw := loadColdWallet(*path)
	if strings.TrimSpace(*scanSrv) != "" {
		runWalletBalanceViaScanServer(strings.TrimRight(strings.TrimSpace(*scanSrv), "/"), strings.TrimSpace(*scanToken), strings.TrimRight(strings.TrimSpace(*rpc), "/"), zw)
		return
	}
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

func runWalletBalanceViaScanServer(scanURL, adminToken, rpcURL string, zw *zkpool.ZKWallet) {
	t0 := time.Now()
	client := &http.Client{Timeout: 20 * time.Second}

	// 1. Register ONLY our read-only qtpvk1... Viewing Key (NEVER SpendKey!).
	regPayload, _ := json.Marshal(scanserver.RegisterRequest{
		ViewingKey: zw.ExportViewingKey().Encode(),
	})
	regReq, err := http.NewRequest(http.MethodPost, scanURL+"/api/scan/register", bytes.NewReader(regPayload))
	if err != nil {
		fatal(err)
	}
	regReq.Header.Set("Content-Type", "application/json")
	if adminToken != "" {
		regReq.Header.Set("Authorization", "Bearer "+adminToken)
	}
	regResp, err := client.Do(regReq)
	if err != nil {
		fatal(fmt.Errorf("scan-server register: %w", err))
	}
	defer regResp.Body.Close()
	if regResp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(regResp.Body)
		fatal(fmt.Errorf("scan-server register HTTP %d: %s", regResp.StatusCode, strings.TrimSpace(string(raw))))
	}
	var reg scanserver.RegisterResponse
	if err := json.NewDecoder(regResp.Body).Decode(&reg); err != nil {
		fatal(fmt.Errorf("decode register response: %w", err))
	}

	// 2. Fetch ONLY matched raw CompactOutputs for this wallet.
	var matched []scanserver.CompactOutput
	var height, minFee, indexedOutputs uint64
	var stateRoot string
	var since uint64
	for {
		req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("%s/api/scan/notes?since=%d&limit=4000", scanURL, since), nil)
		if err != nil {
			fatal(err)
		}
		req.Header.Set("X-Scan-Token", reg.AuthToken)
		resp, err := client.Do(req)
		if err != nil {
			fatal(fmt.Errorf("scan-server notes: %w", err))
		}
		if resp.StatusCode != http.StatusOK {
			raw, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			fatal(fmt.Errorf("scan-server notes HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw))))
		}
		var page scanserver.NotesResponse
		err = json.NewDecoder(resp.Body).Decode(&page)
		resp.Body.Close()
		if err != nil {
			fatal(fmt.Errorf("decode notes page: %w", err))
		}
		height = page.Height
		minFee = page.MinTxFee
		stateRoot = page.StateRoot
		indexedOutputs = page.IndexedOutputs
		matched = append(matched, page.CompactOutputs...)
		if !page.HasMore || len(page.CompactOutputs) == 0 || page.NextSince <= since {
			break
		}
		since = page.NextSince
	}

	// 3. Trustlessly decrypt, verify Poseidon commitments, and derive secret Nullifiers LOCALLY!
	owned := make([]*zkpool.ZKNote, 0, len(matched))
	nfHexes := make([]string, 0, len(matched))
	for _, co := range matched {
		note, ok, err := zw.OpenZKNote(co.ToZKOutputRecord())
		if err != nil {
			fatal(fmt.Errorf("local note verification failed: %w", err))
		}
		if ok {
			owned = append(owned, note)
			nfHexes = append(nfHexes, note.Nullifier.Hex())
		}
	}

	// 4. Query spent nullifiers from upstream RPC in <=500 batches (scan server NEVER sees nullifiers or spends!).
	spentMap := make(map[string]bool)
	const nfBatchSize = 500
	for start := 0; start < len(nfHexes); start += nfBatchSize {
		end := start + nfBatchSize
		if end > len(nfHexes) {
			end = len(nfHexes)
		}
		batch := nfHexes[start:end]
		body, _ := json.Marshal(map[string]any{"nullifiers": batch})
		nfResp, err := client.Post(rpcURL+"/api/nullifiers/check", "application/json", bytes.NewReader(body))
		if err != nil {
			fatal(fmt.Errorf("nullifier check against %s: %w", rpcURL, err))
		}
		if nfResp.StatusCode != http.StatusOK {
			rawErr, _ := io.ReadAll(nfResp.Body)
			_ = nfResp.Body.Close()
			fatal(fmt.Errorf("nullifier check HTTP %d from %s: %s", nfResp.StatusCode, rpcURL, strings.TrimSpace(string(rawErr))))
		}
		var nfData struct {
			Spent map[string]bool `json:"spent"`
		}
		if err := json.NewDecoder(nfResp.Body).Decode(&nfData); err != nil {
			_ = nfResp.Body.Close()
			fatal(fmt.Errorf("decode nullifier check response from %s: %w", rpcURL, err))
		}
		_ = nfResp.Body.Close()
		for k, v := range nfData.Spent {
			if v {
				spentMap[k] = true
			}
		}
	}

	unspent := make([]*zkpool.ZKNote, 0, len(owned))
	var balance uint64
	for _, n := range owned {
		if !spentMap[n.Nullifier.Hex()] {
			unspent = append(unspent, n)
			balance += n.Value
		}
	}

	fmt.Printf("=== QuantaPay (QTP) Turbo Light Scan Balance (Zero SpendKey) ===\n")
	fmt.Printf("Scan Server         : %s (synced in %v | %d/%d outputs fetched)\n",
		scanURL, time.Since(t0).Round(time.Millisecond), len(matched), indexedOutputs)
	fmt.Printf("Verified Height     : #%d (Root=%s)\n", height, stateRoot)
	fmt.Printf("Active Min Fee      : %d atomic units (%s)\n", minFee, monetary.FormatQTP(minFee))
	fmt.Printf("Shielded Balance    : %s (%d atomic units)\n", monetary.FormatQTP(balance), balance)
	fmt.Printf("Unspent Shielded    : %d notes\n", len(unspent))
	for i, n := range unspent {
		fmt.Printf("  [%d] Leaf=#%d | Value=%s | Memo=%q\n", i+1, n.LeafIndex, monetary.FormatQTP(n.Value), string(n.Memo))
	}
}

func runWalletSend(args []string) {
	fs := flag.NewFlagSet("wallet send", flag.ExitOnError)
	path := fs.String("file", "quantapay-wallet.json", "wallet file path")
	rpc := fs.String("rpc", defaultWalletRPC, "node RPC / Explorer base URL")
	toStr := fs.String("to", "", "recipient qtpzk1... stealth address or quantapay: URI")
	amtQTP := fs.Float64("amount", 0, "amount in QTP to send")
	memo := fs.String("memo", "", "optional encrypted ML-KEM-1024 memo")
	maxInputs := fs.Int("max-inputs", zkpool.NativeMaxInputsPerTx, "max shielded input notes per auto-split tx")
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
	fmt.Printf("Verified Poseidon Root=%s @ Height #%d | Balance=%s (%d notes)\n",
		localPool.Root().Short(), height, monetary.FormatQTP(zw.Balance()), len(zw.UnspentNotes()))

	t0 := time.Now()
	fmt.Println("Planning & proving 128-bit Goldilocks zk-STARK transaction(s) locally (SpendKey never leaves this device)...")
	txs, receipts, plan, err := zw.CreateAutoSplitZKPayments(localPool, recipient, amountAtomic, minFee, []byte(effectiveMemo), *maxInputs)
	if err != nil {
		fatal(fmt.Errorf("build local ZK tx: %w", err))
	}
	if len(txs) > 1 {
		fmt.Printf("Auto-Split: %s across %d notes -> %d disjoint 128-bit zk-STARK txs (total fee=%s, proved in %v)\n",
			monetary.FormatQTP(plan.TotalSend), plan.TotalInputNotes, len(txs), monetary.FormatQTP(plan.TotalFee), time.Since(t0).Round(time.Millisecond))
	} else {
		fmt.Printf("Proved locally in %v (proof=%d bytes) -> broadcasting via Dandelion++...\n",
			time.Since(t0).Round(time.Millisecond), len(txs[0].ProofBytes))
	}

	client := &http.Client{Timeout: 20 * time.Second}
	endpoint := strings.TrimRight(*rpc, "/") + "/api/tx/submit"
	for i, tx := range txs {
		rawBody, err := json.Marshal(tx)
		if err != nil {
			fatal(err)
		}
		resp, err := client.Post(endpoint, "application/json", bytes.NewReader(rawBody))
		if err != nil {
			fatal(fmt.Errorf("broadcast tx %d/%d: %w", i+1, len(txs), err))
		}
		respBytes, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			fatal(fmt.Errorf("broadcast tx %d/%d rejected (%d): %s", i+1, len(txs), resp.StatusCode, strings.TrimSpace(string(respBytes))))
		}
		fmt.Printf("SUCCESS [%d/%d] (%s): %s\n", i+1, len(txs), monetary.FormatQTP(plan.Chunks[i].SendAmount), strings.TrimSpace(string(respBytes)))
		if i < len(receipts) && receipts[i] != nil {
			if encodedProof, perr := receipts[i].Encode(); perr == nil {
				fmt.Printf("  Payment Proof [%d/%d]: %s\n", i+1, len(txs), encodedProof)
			}
		}
	}
}

func runWalletConsolidate(args []string) {
	fs := flag.NewFlagSet("wallet consolidate", flag.ExitOnError)
	path := fs.String("file", "quantapay-wallet.json", "wallet file path")
	rpc := fs.String("rpc", defaultWalletRPC, "node RPC / Explorer base URL")
	maxInputs := fs.Int("max-inputs", zkpool.NativeMaxInputsPerTx, "notes merged per consolidation tx (2..13)")
	maxTxs := fs.Int("max-txs", 20, "maximum consolidation transactions to broadcast in one run")
	_ = fs.Parse(args)

	_, zw := loadColdWallet(*path)
	fmt.Printf("Syncing shielded outputs from %s...\n", *rpc)
	localPool, height, minFee, err := syncColdWalletFromRPC(*rpc, zw)
	if err != nil {
		fatal(err)
	}
	unspent := zw.UnspentNotes()
	fmt.Printf("Verified Height #%d | Balance=%s | Unspent Notes=%d\n",
		height, monetary.FormatQTP(zw.Balance()), len(unspent))

	plan, err := zkpool.PlanConsolidation(unspent, minFee, *maxInputs, *maxTxs)
	if err != nil {
		fatal(err)
	}
	fmt.Printf("Consolidating %d notes -> %d large notes across %d txs (total fee=%s)...\n",
		plan.TotalInputNotes, len(plan.Chunks), len(plan.Chunks), monetary.FormatQTP(plan.TotalFee))

	selfAddr := zw.Address()
	root := localPool.Root()
	client := &http.Client{Timeout: 20 * time.Second}
	endpoint := strings.TrimRight(*rpc, "/") + "/api/tx/submit"

	for idx, ch := range plan.Chunks {
		t0 := time.Now()
		inputs := make([]zkpool.LightSpendInput, len(ch.Notes))
		for i, n := range ch.Notes {
			p, err := localPool.PathForLeaf(n.LeafIndex)
			if err != nil {
				fatal(fmt.Errorf("merkle path leaf %d: %w", n.LeafIndex, err))
			}
			inputs[i] = zkpool.LightSpendInput{Note: n, Path: p}
		}
		memo := fmt.Sprintf("Consolidate %d notes", len(ch.Notes))
		tx, _, err := zw.CreateLightZKPayment(inputs, root, selfAddr, ch.SendAmount, ch.Fee, []byte(memo))
		if err != nil {
			fatal(fmt.Errorf("prove batch %d/%d: %w", idx+1, len(plan.Chunks), err))
		}
		rawBody, _ := json.Marshal(tx)
		resp, err := client.Post(endpoint, "application/json", bytes.NewReader(rawBody))
		if err != nil {
			fatal(fmt.Errorf("broadcast batch %d/%d: %w", idx+1, len(plan.Chunks), err))
		}
		respBytes, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			fatal(fmt.Errorf("batch %d/%d rejected (%d): %s", idx+1, len(plan.Chunks), resp.StatusCode, strings.TrimSpace(string(respBytes))))
		}
		fmt.Printf("  [%d/%d] Merged %d notes -> %s (proved in %v) OK\n",
			idx+1, len(plan.Chunks), len(ch.Notes), monetary.FormatQTP(ch.SendAmount), time.Since(t0).Round(time.Millisecond))
	}
	fmt.Printf("Consolidation complete! Merged %d small notes into %d large notes.\n", plan.TotalInputNotes, len(plan.Chunks))
}

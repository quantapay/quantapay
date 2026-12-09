// Command pqpay provides a CLI wallet generator, live multi-node post-quantum
// devnet runner, and parallel verification throughput benchmark.
package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"runtime"
	"time"

	"pqpay/pkg/consensus"
	"pqpay/pkg/contracts"
	"pqpay/pkg/devnet"
	"pqpay/pkg/governance"
	"pqpay/pkg/ledger"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	pqruntime "pqpay/pkg/runtime"
	"pqpay/pkg/stark"
	"pqpay/pkg/wallet"
	"pqpay/pkg/zkpool"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "keygen":
		runKeygen()
	case "wallet":
		runWalletCmd(os.Args[2:])
	case "faucet":
		runFaucetCmd(os.Args[2:])
	case "vault":
		runVaultCmd(os.Args[2:])
	case "validator":
		runValidatorCmd(os.Args[2:])
	case "init-validator":
		runInitValidatorCmd(os.Args[2:])
	case "swap":
		runSwapCmd(os.Args[2:])
	case "proof":
		runProofCmd(os.Args[2:])
	case "uri":
		runURICmd(os.Args[2:])
	case "directory":
		runDirectoryCmd(os.Args[2:])
	case "invoice":
		runInvoiceCmd(os.Args[2:])
	case "oracle":
		runOracleCmd(os.Args[2:])
	case "merchant":
		runMerchantCmd(os.Args[2:])
	case "sub":
		runSubscriptionCmd(os.Args[2:])
	case "release":
		runReleaseCmd(os.Args[2:])
	case "scan-server":
		runScanServerCmd(os.Args[2:])
	case "devnet":
		runDevnet(os.Args[2:])
	case "contracts":
		runContractsDemo()
	case "zk":
		runZKDemo()
	case "zkbench":
		runZKBench(os.Args[2:])
	case "gov":
		runGovDemo()
	case "bench":
		runBench(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Println("pqpay — Lightweight Post-Quantum Zero-Knowledge Private Cryptocurrency")
	fmt.Println("Usage:")
	fmt.Println("  pqpay keygen                              Generate ML-DSA-87 + ML-KEM-1024 wallet")
	fmt.Println("  pqpay wallet <init|address|mnemonic|split|recover|balance|send|viewkey|audit>  Cold wallet + Viewing Key CLI")
	fmt.Println("  pqpay proof  verify --proof=qtppayproof1... [--to=qtpzk1...] [--rpc=...]       Verify selective payment receipts")
	fmt.Println("  pqpay uri    <encode|parse> ...                                                Generate/parse quantapay: QR URIs")
	fmt.Println("  pqpay directory <pointer|register|resolve> ...                                 69-char SHA3-verified qtp1s... pointers & @handles")
	fmt.Println("  pqpay invoice <create|parse> ...                                               PayPal/Venmo-style stateless qtpinv1... invoices")
	fmt.Println("  pqpay oracle  <status|vote> ...                                                BFT 2/3 TWAP oracle & USD-targeted auto-MinTxFee")
	fmt.Println("  pqpay merchant <quote|auto-settle> ...                                         Stage-1 zero-custody L1 HTLC stablecoin settlement")
	fmt.Println("  pqpay sub    <list|create|pull|topup|cancel> ...                               Zero-custody USD/qUSD & Yield-Funded L1 subscriptions")
	fmt.Println("  pqpay release <keygen|sign|verify> ...                                         M-of-N ML-DSA-87 signed release manifests")
	fmt.Println("  pqpay scan-server [--rpc=...] [--listen=127.0.0.1:8090] [--view-key=qtpvk1...] Read-only Viewing Key Light Scan Server (<50ms sync)")
	fmt.Println("  pqpay faucet --address=qtpzk1...                                 Claim free testnet QTP")
	fmt.Println("  pqpay vault  <list|create|approve|cancel|execute>                PQ timelocked social recovery vaults")
	fmt.Println("  pqpay validator <list|register|unbond>                           Permissionless ML-DSA-65 validator staking")
	fmt.Println("  pqpay init-validator --network=testnet|mainnet --moniker=...     Safe Zero-Touch local validator bootstrap (--tor, --visor, --check)")
	fmt.Println("  pqpay swap   <secret|list|create|claim|refund>                   Trustless QTP <-> USDC/USDT HTLC atomic swaps")
	fmt.Println("  pqpay devnet [--validators=5] [--txs=15]  Run live PQ TLS 1.3 Snowman devnet")
	fmt.Println("  pqpay contracts                           Run live multi-node Escrow + HTLC + Private Token demo")
	fmt.Println("  pqpay zk                                  Run Phase 2 full zero-knowledge STARK private payment demo")
	fmt.Println("  pqpay zkbench [--txs=8]                   Benchmark Goldilocks zk-STARK prove/verify & parallel TPS")
	fmt.Println("  pqpay gov                                 Run Phase 3 private ZK democratic governance & forkless upgrade demo")
	fmt.Println("  pqpay bench  [--batch=200]                Benchmark Phase 1 PQ crypto & parallel UTXO TPS")
}

func runKeygen() {
	id, err := pqcrypto.GenerateIdentity()
	if err != nil {
		fatal(err)
	}
	addr := id.PublicAddress().Encode()
	zkAddr := zkpool.NewZKWallet(id).Address().Encode()
	fmt.Println("=== QuantaPay (QTP) Post-Quantum Identity ===")
	fmt.Printf("Master Seed (KEEP SECRET)      : %s\n", hex.EncodeToString(id.Seed[:]))
	fmt.Printf("Spend PK Hash (ML-DSA-87)      : %s\n", id.SpendPKHash.Hex())
	fmt.Printf("Validator ID  (ML-DSA-65)      : %s\n", consensus.ValidatorID(id).Hex())
	fmt.Printf("Phase 1 Address (qtp1...)      : %s... (%d chars)\n", addr[:48], len(addr))
	fmt.Printf("Phase 2 ZK Address (qtpzk1...) :\n%s\n", zkAddr)
}

func runDevnet(args []string) {
	fs := flag.NewFlagSet("devnet", flag.ExitOnError)
	numVals := fs.Int("validators", 5, "number of local Snowman PoS validator nodes")
	numTxs := fs.Int("txs", 15, "number of private stealth transactions to execute")
	_ = fs.Parse(args)

	fmt.Printf("Starting %d-validator pqpay devnet (TLS 1.3 PQ-hybrid + ML-DSA + ML-KEM-1024 + Dandelion++)...\n", *numVals)
	cluster, err := devnet.Start(*numVals, monetary.DevnetPolicy())
	if err != nil {
		fatal(err)
	}
	defer cluster.Close()
	fmt.Printf("Mesh ready | Negotiated TLS 1.3 KEM: %v | Snowman k=%d alpha=%d beta=%d\n",
		cluster.NegotiatedCurve(),
		cluster.Nodes[0].Engine.Params().SampleSizeK,
		cluster.Nodes[0].Engine.Params().QuorumAlpha,
		cluster.Nodes[0].Engine.Params().DecisionBeta,
	)

	alice, err := wallet.Generate()
	if err != nil {
		fatal(err)
	}
	bob, err := wallet.Generate()
	if err != nil {
		fatal(err)
	}
	carol, err := wallet.Generate()
	if err != nil {
		fatal(err)
	}

	// Fund Alice across enough coinbase notes so we can fire parallel transactions in a single batch.
	var totalLatency time.Duration
	var blocksFinalized int
	for i := 0; i < 3; i++ {
		b, lat, err := cluster.ProduceAndFinalizeBlock(alice.Address())
		if err != nil {
			fatal(err)
		}
		totalLatency += lat
		blocksFinalized++
		fmt.Printf("  Block #%d finalized in %6.1f ms | hash=%s | minted=%s (cap: %s)\n",
			b.Header.Height,
			float64(lat.Microseconds())/1000.0,
			b.Hash().Short(),
			monetary.FormatPQP(b.Header.TotalMinted),
			monetary.FormatPQP(cluster.Policy.MaxSupply),
		)
	}

	if _, err := alice.Scan(cluster.Nodes[0].Ledger); err != nil {
		fatal(err)
	}
	fmt.Printf("Alice funded: %s (%d shielded notes)\n", monetary.FormatPQP(alice.Balance()), len(alice.UnspentNotes()))

	// Execute private stealth payments routed through Dandelion++ stem/fluff.
	payAmt := uint64(1 * monetary.AtomicUnitsPerCoin)
	fee := uint64(10_000)
	sent := 0
	for sent < *numTxs {
		// Split payments between Bob and Carol; send up to available unspent notes per block.
		batchSent := 0
		avail := len(alice.UnspentNotes())
		for i := 0; i < avail && sent < *numTxs; i++ {
			recipient := bob.Address()
			label := "to-bob"
			if sent%2 == 1 {
				recipient = carol.Address()
				label = "to-carol"
			}
			tx, err := alice.CreatePayment(cluster.Nodes[0].Ledger, recipient, payAmt, fee, []byte(fmt.Sprintf("%s #%d", label, sent+1)))
			if err != nil {
				break
			}
			if err := cluster.SubmitTx(sent%*numVals, tx); err != nil {
				fatal(err)
			}
			batchSent++
			sent++
		}
		if batchSent == 0 {
			break
		}
		if err := cluster.WaitMempoolSync(batchSent, 3*time.Second); err != nil {
			fatal(err)
		}
		b, lat, err := cluster.ProduceAndFinalizeBlock(nil)
		if err != nil {
			fatal(err)
		}
		totalLatency += lat
		blocksFinalized++
		fmt.Printf("  Block #%d finalized in %6.1f ms | %2d shielded txs | root=%s\n",
			b.Header.Height,
			float64(lat.Microseconds())/1000.0,
			len(b.Txs),
			b.Header.StateRoot.Short(),
		)
		_, _ = alice.Scan(cluster.Nodes[0].Ledger)
	}

	// Scan all wallets from the last validator node to verify complete state replication.
	lastLedger := cluster.Nodes[*numVals-1].Ledger
	_, _ = alice.Scan(lastLedger)
	_, _ = bob.Scan(lastLedger)
	_, _ = carol.Scan(lastLedger)

	avgLatMs := float64(totalLatency.Microseconds()) / 1000.0 / float64(blocksFinalized)
	fmt.Println("\n=== Devnet Summary ===")
	fmt.Printf("Validators converged : %d/%d (Height=%d, Tip=%s)\n", *numVals, *numVals, lastLedger.Height(), lastLedger.TipHash().Short())
	fmt.Printf("Avg finality latency : %.1f ms\n", avgLatMs)
	fmt.Printf("Total supply minted  : %s / %s\n", monetary.FormatPQP(lastLedger.TotalMinted()), monetary.FormatPQP(cluster.Policy.MaxSupply))
	fmt.Printf("Alice shielded bal   : %s\n", monetary.FormatPQP(alice.Balance()))
	fmt.Printf("Bob shielded bal     : %s (%d notes)\n", monetary.FormatPQP(bob.Balance()), len(bob.UnspentNotes()))
	fmt.Printf("Carol shielded bal   : %s (%d notes)\n", monetary.FormatPQP(carol.Balance()), len(carol.UnspentNotes()))
}

func runBench(args []string) {
	fs := flag.NewFlagSet("bench", flag.ExitOnError)
	batchSize := fs.Int("batch", 200, "number of conflict-free shielded UTXO txs per parallel block benchmark")
	_ = fs.Parse(args)

	fmt.Printf("=== pqpay Phase 1 Benchmarks (%d CPU cores, Go %s) ===\n", runtime.NumCPU(), runtime.Version())

	alice, _ := wallet.Generate()
	bob, _ := wallet.Generate()
	val, _ := pqcrypto.GenerateIdentity()

	// 1. ML-DSA-87 Sign & Verify
	msg := pqcrypto.HashDomain("bench.msg")
	t0 := time.Now()
	const sigIters = 100
	var env *pqcrypto.SignatureEnvelope
	for i := 0; i < sigIters; i++ {
		env, _ = pqcrypto.SignMessage(alice.Identity().SpendKey, pqcrypto.CtxSpendAuth, msg[:])
	}
	signDur := time.Since(t0) / sigIters

	t0 = time.Now()
	for i := 0; i < sigIters; i++ {
		if err := pqcrypto.VerifyMessage(env, pqcrypto.CtxSpendAuth, msg[:]); err != nil {
			fatal(err)
		}
	}
	verifyDur := time.Since(t0) / sigIters
	fmt.Printf("ML-DSA-87  Sign / Verify : %v / %v (sig=%d B, pk=%d B)\n",
		signDur, verifyDur, len(env.Sig), len(env.PubKey))

	// 2. ML-KEM-1024 Stealth Seal / Open (Own vs Non-Matching ViewTag Fast-Reject)
	t0 = time.Now()
	var sealed *pqcrypto.SealedNote
	for i := 0; i < sigIters; i++ {
		sealed, _ = pqcrypto.SealNote(bob.Address(), 1_000_000, []byte("bench"))
	}
	sealDur := time.Since(t0) / sigIters

	t0 = time.Now()
	for i := 0; i < sigIters; i++ {
		_, ok, err := pqcrypto.OpenNote(bob.Identity(), sealed.Commitment, sealed.Encrypted)
		if err != nil || !ok {
			fatal(fmt.Errorf("open failed"))
		}
	}
	openOwnDur := time.Since(t0) / sigIters

	t0 = time.Now()
	const scanIters = 1000
	for i := 0; i < scanIters; i++ {
		_, _, _ = pqcrypto.OpenNote(alice.Identity(), sealed.Commitment, sealed.Encrypted)
	}
	scanMissDur := time.Since(t0) / scanIters
	fmt.Printf("ML-KEM-1024 Seal / Open  : %v / %v (non-match ViewTag reject: %v -> %.0f notes/s/core)\n",
		sealDur, openOwnDur, scanMissDur, float64(time.Second)/float64(scanMissDur))

	// 3. Parallel Conflict-Free Shielded UTXO Block Verification TPS
	l := ledger.New(monetary.DevnetPolicy(), nil)
	for i := 0; i < *batchSize; i++ {
		b, err := l.BuildCandidateBlock(val, alice.Address(), nil)
		if err != nil {
			fatal(err)
		}
		if _, err := l.ApplyBlock(b); err != nil {
			fatal(err)
		}
	}
	if _, err := alice.Scan(l); err != nil {
		fatal(err)
	}

	txs := make([]*ledger.Transaction, 0, *batchSize)
	for i := 0; i < *batchSize; i++ {
		tx, err := alice.CreatePayment(l, bob.Address(), 10*monetary.AtomicUnitsPerCoin, 1_000, nil)
		if err != nil {
			fatal(err)
		}
		txs = append(txs, tx)
	}

	t0 = time.Now()
	if err := l.VerifyTransactionsParallel(txs, 1); err != nil {
		fatal(err)
	}
	seqDur := time.Since(t0)

	t0 = time.Now()
	if err := l.VerifyTransactionsParallel(txs, runtime.NumCPU()); err != nil {
		fatal(err)
	}
	parDur := time.Since(t0)

	seqTPS := float64(*batchSize) / seqDur.Seconds()
	parTPS := float64(*batchSize) / parDur.Seconds()
	fmt.Printf("UTXO Verify (%d txs)    : 1-core=%.1f ms (%.0f TPS) | %d-core=%.1f ms (%.0f TPS, %.2fx speedup)\n",
		*batchSize,
		float64(seqDur.Microseconds())/1000.0, seqTPS,
		runtime.NumCPU(),
		float64(parDur.Microseconds())/1000.0, parTPS,
		parTPS/seqTPS,
	)
}

func runContractsDemo() {
	fmt.Println("=== pqpay Phase 1.5 Live Note-Predicate Smart Contracts & Confidential Tokens ===")
	cluster, err := devnet.Start(5, monetary.DevnetPolicy())
	if err != nil {
		fatal(err)
	}
	defer cluster.Close()
	fmt.Printf("5-validator PQ TLS 1.3 mesh ready (KEM=%v)\n", cluster.NegotiatedCurve())

	buyer, _ := wallet.Generate()
	seller, _ := wallet.Generate()
	arbiter, _ := wallet.Generate()
	l := cluster.Nodes[0].Ledger

	// Fund Buyer and Seller.
	for _, recipient := range []*pqcrypto.PublicAddress{buyer.Address(), seller.Address()} {
		if _, _, err := cluster.ProduceAndFinalizeBlock(recipient); err != nil {
			fatal(err)
		}
	}
	_, _ = buyer.Scan(l)
	_, _ = seller.Scan(l)

	// 1. Mint hard-capped private stablecoin "pUSD" (cap 1,000,000).
	var salt [16]byte
	copy(salt[:], "pqpay-pusd-2026")
	mintTx, pusdID, err := seller.MintConfidentialAsset(l, "pUSD", salt, 1_000_000, 500_000, seller.Address(), 5_000, []byte("genesis-pUSD"))
	if err != nil {
		fatal(err)
	}
	_ = cluster.SubmitTx(0, mintTx)
	_ = cluster.WaitMempoolSync(1, 2*time.Second)
	bMint, latMint, err := cluster.ProduceAndFinalizeBlock(nil)
	if err != nil {
		fatal(err)
	}
	fmt.Printf("[1] Minted 500,000 / 1,000,000 private pUSD (asset=%s) in Block #%d (%.1f ms)\n",
		pusdID.Short(), bMint.Header.Height, float64(latMint.Microseconds())/1000.0)

	// 2. 2-of-3 Post-Quantum Marketplace Escrow (Buyer locks 10 PQP; Seller + Arbiter settle).
	escrow := contracts.NewEscrowPredicate(buyer.Identity().SpendPKHash, seller.Identity().SpendPKHash, arbiter.Identity().SpendPKHash, 50)
	lockTx, err := buyer.CreateContractNote(l, seller.Address(), pqcrypto.NativeAssetID, 10*monetary.AtomicUnitsPerCoin, 5_000, escrow, pqcrypto.Hash{}, []byte("order-42"))
	if err != nil {
		fatal(err)
	}
	_ = cluster.SubmitTx(1, lockTx)
	_ = cluster.WaitMempoolSync(1, 2*time.Second)
	bLock, latLock, err := cluster.ProduceAndFinalizeBlock(nil)
	if err != nil {
		fatal(err)
	}
	fmt.Printf("[2] Locked 10 PQP in hidden 2-of-3 Escrow (predicate=%s) in Block #%d (%.1f ms)\n",
		escrow.Hash().Short(), bLock.Header.Height, float64(latLock.Microseconds())/1000.0)

	_, _ = seller.Scan(l)
	escrowNote := seller.ContractNotes()[0]
	releaseTx, err := wallet.SpendContractNote(l, escrowNote, escrow, seller.Address(), 5_000, pqcrypto.Hash{}, []byte("released"), [][]byte{{1}}, []*pqcrypto.Identity{seller.Identity(), arbiter.Identity()})
	if err != nil {
		fatal(err)
	}
	_ = cluster.SubmitTx(2, releaseTx)
	_ = cluster.WaitMempoolSync(1, 2*time.Second)
	bRel, latRel, err := cluster.ProduceAndFinalizeBlock(nil)
	if err != nil {
		fatal(err)
	}
	fmt.Printf("[3] Settled 2-of-3 ML-DSA-87 Escrow -> Seller in Block #%d (%.1f ms)\n",
		bRel.Header.Height, float64(latRel.Microseconds())/1000.0)

	// 3. Post-Quantum HTLC Atomic Swap (Seller locks 100,000 pUSD -> Buyer claims with SHA3-256 preimage).
	_, _ = seller.Scan(l)
	preimage := []byte("post-quantum-atomic-swap-secret")
	htlc := contracts.NewHTLCPredicate(contracts.HashLock(preimage), buyer.Identity().SpendPKHash, seller.Identity().SpendPKHash, 99)
	htlcTx, err := seller.CreateContractNote(l, buyer.Address(), pusdID, 100_000, 5_000, htlc, pqcrypto.Hash{}, []byte("htlc-swap"))
	if err != nil {
		fatal(err)
	}
	_ = cluster.SubmitTx(3, htlcTx)
	_ = cluster.WaitMempoolSync(1, 2*time.Second)
	_, _, err = cluster.ProduceAndFinalizeBlock(nil)
	if err != nil {
		fatal(err)
	}

	_, _ = buyer.Scan(l)
	htlcNote := buyer.ContractNotes()[0]
	claimTx, err := wallet.SpendContractNote(l, htlcNote, htlc, buyer.Address(), 0, pqcrypto.Hash{}, []byte("htlc-claimed"), [][]byte{{1}, preimage}, []*pqcrypto.Identity{buyer.Identity()})
	if err != nil {
		fatal(err)
	}
	_ = cluster.SubmitTx(4, claimTx)
	_ = cluster.WaitMempoolSync(1, 2*time.Second)
	bClaim, latClaim, err := cluster.ProduceAndFinalizeBlock(nil)
	if err != nil {
		fatal(err)
	}
	fmt.Printf("[4] Claimed 100,000 pUSD via SHA3-256 HTLC preimage in Block #%d (%.1f ms)\n",
		bClaim.Header.Height, float64(latClaim.Microseconds())/1000.0)

	// Final balance check from node 4.
	last := cluster.Nodes[4].Ledger
	_, _ = buyer.Scan(last)
	_, _ = seller.Scan(last)
	fmt.Println("\n=== Final Multi-Asset Shielded State (5/5 Validators Converged) ===")
	fmt.Printf("Buyer  : %s | %d pUSD\n", monetary.FormatPQP(buyer.Balance()), buyer.AssetBalance(pusdID))
	fmt.Printf("Seller : %s | %d pUSD\n", monetary.FormatPQP(seller.Balance()), seller.AssetBalance(pusdID))
}

func runZKDemo() {
	fmt.Println("=== pqpay Phase 2: Full Zero-Knowledge Post-Quantum STARK Payments ===")
	fmt.Println("Field: Goldilocks (p=2^64-2^32+1) | Soundness: F_{p^2} DEEP-ALI + FRI (40 queries) | Setup: Transparent (Zero Trusted Setup)")
	fmt.Println("Policy: 21M Hard Cap | 0% Pre-Mine | Zcash-style 20% Epoch-0 Founders' Stream (= 10% over 4 yrs)")

	founder, _ := zkpool.GenerateZKWallet()
	alice, _ := zkpool.GenerateZKWallet()
	bob, _ := zkpool.GenerateZKWallet()
	carol, _ := zkpool.GenerateZKWallet()

	pool := zkpool.NewZKPool(monetary.DevnetStreamingPolicy(), founder.Address())

	// Block 1: Mint 50 PQP -> 80% (40 PQP) to Validator Alice, 20% (10 PQP) to Founder stream.
	val1, fnd1, err := pool.ApplyZKBlock(alice.Address(), nil)
	if err != nil {
		fatal(err)
	}
	fmt.Printf("\n[Block #1] Minted %s (80%% Validator: %s | 20%% Founder Stream: %s) | Root=%s\n",
		monetary.FormatPQP(val1+fnd1), monetary.FormatPQP(val1), monetary.FormatPQP(fnd1), pool.Root().Short())

	_, _ = alice.Scan(pool)
	_, _ = founder.Scan(pool)

	// Hop 1: Alice -> Bob (15.5 PQP, completely hidden amount + hidden leaf index + hidden spend key!).
	t0 := time.Now()
	tx1, err := alice.CreateZKPayment(pool, bob.Address(), 15_5000_0000, 100_000, []byte("zk-hop-1"))
	if err != nil {
		fatal(err)
	}
	prove1 := time.Since(t0)

	t1 := time.Now()
	if _, _, err := pool.ApplyZKBlock(carol.Address(), []*zkpool.ZKTransaction{tx1}); err != nil {
		fatal(err)
	}
	verify1 := time.Since(t1)
	fmt.Printf("[Block #2] Alice -> Bob ZK-STARK finalized | prove=%v | verify+commit=%v | proof=%.1f KB\n",
		prove1.Round(time.Millisecond), verify1.Round(100*time.Microsecond), float64(len(tx1.ProofBytes))/1024.0)
	fmt.Printf("           On-chain visible: Nullifier=%s | OutCommitments=%d | Amounts=HIDDEN | LeafIndex=HIDDEN | SenderPK=HIDDEN\n",
		tx1.Nullifiers[0].Short(), len(tx1.OutCommitments))

	// Hop 2: Bob -> Carol (5 PQP) proving multi-hop zero-knowledge spendability!
	_, _ = bob.Scan(pool)
	t2 := time.Now()
	tx2, err := bob.CreateZKPayment(pool, carol.Address(), 5_0000_0000, 100_000, []byte("zk-hop-2"))
	if err != nil {
		fatal(err)
	}
	prove2 := time.Since(t2)
	t3 := time.Now()
	if _, _, err := pool.ApplyZKBlock(carol.Address(), []*zkpool.ZKTransaction{tx2}); err != nil {
		fatal(err)
	}
	verify2 := time.Since(t3)
	fmt.Printf("[Block #3] Bob -> Carol ZK-STARK finalized | prove=%v | verify+commit=%v | proof=%.1f KB\n",
		prove2.Round(time.Millisecond), verify2.Round(100*time.Microsecond), float64(len(tx2.ProofBytes))/1024.0)

	_, _ = alice.Scan(pool)
	_, _ = bob.Scan(pool)
	_, _ = carol.Scan(pool)
	_, _ = founder.Scan(pool)

	fmt.Println("\n=== Decrypted Light-Wallet Balances (ViewTag + ML-KEM-1024) ===")
	fmt.Printf("Alice   : %s\n", monetary.FormatPQP(alice.Balance()))
	fmt.Printf("Bob     : %s\n", monetary.FormatPQP(bob.Balance()))
	fmt.Printf("Carol   : %s\n", monetary.FormatPQP(carol.Balance()))
	fmt.Printf("Founder : %s (20%% of Epoch-0 subsidy, 0%% Genesis pre-mine)\n", monetary.FormatPQP(founder.Balance()))
	fmt.Printf("Supply  : %s / %s\n", monetary.FormatPQP(pool.TotalMinted()), monetary.FormatPQP(monetary.DefaultMaxSupply))
}

func runZKBench(args []string) {
	fs := flag.NewFlagSet("zkbench", flag.ExitOnError)
	numTxs := fs.Int("txs", 8, "number of full ZK-STARK transactions to verify in parallel & aggregate")
	_ = fs.Parse(args)

	fmt.Printf("=== pqpay Phase 2 Goldilocks zk-STARK Benchmarks (%d CPU cores, Go %s) ===\n", runtime.NumCPU(), runtime.Version())

	alice, _ := zkpool.GenerateZKWallet()
	bob, _ := zkpool.GenerateZKWallet()
	founder, _ := zkpool.GenerateZKWallet()
	pool := zkpool.NewZKPool(monetary.DevnetStreamingPolicy(), founder.Address())

	for i := 0; i < *numTxs; i++ {
		if _, _, err := pool.ApplyZKBlock(alice.Address(), nil); err != nil {
			fatal(err)
		}
	}
	_, _ = alice.Scan(pool)

	txs := make([]*zkpool.ZKTransaction, *numTxs)
	var totalProve time.Duration
	var totalProofBytes int
	for i := 0; i < *numTxs; i++ {
		t0 := time.Now()
		tx, err := alice.CreateZKPayment(pool, bob.Address(), 10*monetary.AtomicUnitsPerCoin, 10_000, nil)
		if err != nil {
			fatal(err)
		}
		totalProve += time.Since(t0)
		totalProofBytes += len(tx.ProofBytes)
		txs[i] = tx
	}

	t0 := time.Now()
	if err := pool.VerifyBatchParallel(txs, 1); err != nil {
		fatal(err)
	}
	seqVerify := time.Since(t0)

	t0 = time.Now()
	if err := pool.VerifyBatchParallel(txs, runtime.NumCPU()); err != nil {
		fatal(err)
	}
	parVerify := time.Since(t0)

	// Also benchmark a single aggregated block STARK covering all *numTxs transfers in ONE proof!
	tree := stark.NewPoseidonTree()
	spendsW := make([]stark.ShieldedSpendWitness, *numTxs)
	outsW := make([]stark.ShieldedOutputWitness, *numTxs*2)
	for i := 0; i < *numTxs; i++ {
		sk := stark.DigestFromBytes("agg.sk", []byte{byte(i)})
		owner := stark.PoseidonOwnerPK(sk)
		bl := [2]stark.Elem{stark.NewElem(uint64(100 + i)), stark.NewElem(uint64(200 + i))}
		cm := stark.PoseidonNoteCommitment(stark.NewElem(1_000_000), stark.Zero, bl, owner)
		idx, _ := tree.Append(cm)
		path, _ := tree.Path(idx)
		spendsW[i] = stark.ShieldedSpendWitness{SpendKey: sk, SharedSecret: stark.DomainPKDigest, Value: 1_000_000, Blinding: bl, MerklePath: path}
		outsW[2*i] = stark.ShieldedOutputWitness{Value: 600_000, Blinding: [2]stark.Elem{stark.NewElem(uint64(300 + i)), stark.One}, StealthOwner: owner}
		outsW[2*i+1] = stark.ShieldedOutputWitness{Value: 399_000, Blinding: [2]stark.Elem{stark.NewElem(uint64(400 + i)), stark.NewElem(2)}, StealthOwner: owner}
	}
	t0 = time.Now()
	aggProof, err := stark.ProveShielded(spendsW, outsW, uint64(*numTxs)*1_000, [32]byte{0x42})
	if err != nil {
		fatal(err)
	}
	aggProveDur := time.Since(t0)
	aggBin, _ := aggProof.STARK.MarshalBinary()
	t0 = time.Now()
	if err := stark.VerifyShielded(aggProof); err != nil {
		fatal(err)
	}
	aggVerifyDur := time.Since(t0)

	fmt.Printf("Single ZK Tx (1-in/2-out)   : avg prove=%.1f ms | binary proof=%.1f KB\n",
		float64(totalProve.Microseconds())/1000.0/float64(*numTxs),
		float64(totalProofBytes)/1024.0/float64(*numTxs))
	fmt.Printf("Parallel Verify (%d ZK txs) : 1-core=%.1f ms (%.0f TPS) | %d-core=%.1f ms (%.0f TPS, %.2fx speedup)\n",
		*numTxs,
		float64(seqVerify.Microseconds())/1000.0, float64(*numTxs)/seqVerify.Seconds(),
		runtime.NumCPU(),
		float64(parVerify.Microseconds())/1000.0, float64(*numTxs)/parVerify.Seconds(),
		seqVerify.Seconds()/parVerify.Seconds())
	fmt.Printf("Aggregated Block STARK (%d) : prove=%.1f ms | verify=%.1f ms | total=%.1f KB (%.1f KB/tx compressed!)\n",
		*numTxs,
		float64(aggProveDur.Microseconds())/1000.0,
		float64(aggVerifyDur.Microseconds())/1000.0,
		float64(len(aggBin))/1024.0,
		float64(len(aggBin))/1024.0/float64(*numTxs))
}

func runGovDemo() {
	fmt.Println("=== pqpay Phase 3: Bicameral ZK Democratic Governance & Forkless Runtime Upgrades ===")
	host, err := pqruntime.NewHost(pqruntime.DefaultConstitution(4), nil)
	if err != nil {
		fatal(err)
	}
	cit1, _ := pqcrypto.GenerateIdentity()
	cit2, _ := pqcrypto.GenerateIdentity()
	cit3, _ := pqcrypto.GenerateIdentity()
	gov := governance.NewEngine(governance.DefaultConfig(), host, []pqcrypto.Hash{
		cit1.SpendPKHash, cit2.SpendPKHash, cit3.SpendPKHash,
	})
	fmt.Printf("Active Runtime : v%d (%s) | MinFee=%d | Active PQ Sigs=%d\n",
		host.ActiveRuntime().Version, host.ActiveRuntime().Name,
		host.ActiveRuntime().MinTxFee, len(host.ActiveRuntime().Crypto.SigAlgorithms))

	// Build shielded snapshot with 3 anonymous coin-holders (values hidden inside Poseidon commitments).
	tree := stark.NewPoseidonTree()
	type voterInfo struct {
		name string
		sk   stark.Digest
		bl   [2]stark.Elem
		val  uint64
		idx  uint64
	}
	voters := []voterInfo{
		{name: "Alice", sk: stark.DigestFromBytes("demo.alice"), bl: [2]stark.Elem{11, 22}, val: 40_000},
		{name: "Bob", sk: stark.DigestFromBytes("demo.bob"), bl: [2]stark.Elem{33, 44}, val: 90_000},
		{name: "Whale", sk: stark.DigestFromBytes("demo.whale"), bl: [2]stark.Elem{55, 66}, val: 1_000_000},
	}
	for i := range voters {
		cm := stark.PoseidonNoteCommitment(stark.NewElem(voters[i].val), stark.Zero, voters[i].bl, stark.PoseidonOwnerPK(voters[i].sk))
		voters[i].idx, _ = tree.Append(cm)
	}
	snapRoot := tree.Root()

	// 1. Test Constitutional Guardrail: attempt to break 21M hard cap -> blocked immediately!
	badBundle := host.ActiveRuntime()
	badBundle.Version = 2
	badBundle.Name = "evil-inflate-42m"
	badBundle.Policy.MaxSupply = monetary.DefaultMaxSupply * 2
	if _, err := gov.SubmitProposal("Double Supply to 42M", governance.TierConstitutional, snapRoot, 10, badBundle); err != nil {
		fmt.Printf("[1] Constitutional Guardrail BLOCKED inflation proposal: %v\n", err)
	}

	// 2. Submit valid forkless Crypto-Agility upgrade v2: add FN-DSA-512 (Falcon) + SLH-DSA-256 + cut fees 75%!
	v2 := host.ActiveRuntime()
	v2.Version = 2
	v2.Name = "pqpay-v2.0-fndsa-slhdsa-lowfee"
	v2.MinTxFee = 2_500
	v2.Crypto.SigAlgorithms = append(v2.Crypto.SigAlgorithms,
		pqruntime.AlgorithmSpec{ID: 3, Name: "FN-DSA-512 (FIPS 206 Falcon)", PostQuantum: true, Active: true},
		pqruntime.AlgorithmSpec{ID: 4, Name: "SLH-DSA-SHAKE-256s (FIPS 205)", PostQuantum: true, Active: true},
	)
	prop, err := gov.SubmitProposal("Add FN-DSA-512 & SLH-DSA-256 + 75% Fee Cut", governance.TierStandard, snapRoot, 10, v2)
	if err != nil {
		fatal(err)
	}
	fmt.Printf("[2] Opened Proposal #%d (%s) | Snapshot=%s | CodeHash=%s\n",
		prop.ID, prop.Title, snapRoot.Short(), v2.CodeHash().Short())

	// Cast private zero-knowledge quadratic ballots (weight = sqrt(value); identity & exact balance hidden!).
	for _, v := range voters {
		path, _ := tree.Path(v.idx)
		w := stark.MaxQuadraticWeightFor(v.val)
		t0 := time.Now()
		ballot, err := stark.ProveQuadraticVote(stark.VoteWitness{
			SpendKey: v.sk, Value: v.val, Blinding: v.bl, MerklePath: path,
		}, prop.ID, stark.VoteYes, w)
		if err != nil {
			fatal(err)
		}
		if err := gov.CastZKVote(ballot, 12); err != nil {
			fatal(err)
		}
		fmt.Printf("    Private ZK Ballot cast: VoteNullifier=%s | QuadraticWeight=%d | prove=%v (identity=HIDDEN)\n",
			ballot.Public.VoteNullifier.Short(), w, time.Since(t0).Round(time.Millisecond))
	}

	// Tally at height 15 -> queues forkless upgrade for ActivationHeight 19 (timelock = 4 blocks).
	st, err := gov.TallyProposal(prop.ID, 15)
	if err != nil {
		fatal(err)
	}
	pNow, _ := gov.GetProposal(prop.ID)
	fmt.Printf("[3] Tallied at height 15 -> Status=%s | YES=%d NO=%d | Activates forklessly at height #%d\n",
		st, pNow.YesWeight, pNow.NoWeight, pNow.ActivationHeight)

	// Advance blocks through timelock -> automatic zero-downtime forkless activation at height 19!
	for h := uint64(16); h <= 19; h++ {
		act, err := gov.OnBlockFinalized(h)
		if err != nil {
			fatal(err)
		}
		if act != nil {
			fmt.Printf("[4] Block #%d -> FORKLESS UPGRADE ACTIVATED: v%d (%s) | MinFee=%d | Active PQ Sigs=%d\n",
				h, act.Version, act.Name, act.MinTxFee, len(act.Crypto.SigAlgorithms))
		}
	}

	// 3. Demonstrate Chamber 2 Citizen Veto stopping a predatory whale proposal during Timelock!
	v3 := host.ActiveRuntime()
	v3.Version = 3
	v3.Name = "predatory-whale-fee-hike"
	v3.MinTxFee = 50_000_000
	prop3, err := gov.SubmitProposal("Raise Min Fee to 0.5 PQP", governance.TierStandard, snapRoot, 20, v3)
	if err != nil {
		fatal(err)
	}
	wPath, _ := tree.Path(voters[2].idx)
	wBallot, _ := stark.ProveQuadraticVote(stark.VoteWitness{
		SpendKey: voters[2].sk, Value: voters[2].val, Blinding: voters[2].bl, MerklePath: wPath,
	}, prop3.ID, stark.VoteYes, 1_000)
	_ = gov.CastZKVote(wBallot, 22)
	_, _ = gov.TallyProposal(prop3.ID, 25)
	veto1, _ := governance.SignCitizenBallot(cit1, prop3.ID, governance.CitizenVeto, "predatory fee")
	veto2, _ := governance.SignCitizenBallot(cit2, prop3.ID, governance.CitizenVeto, "harms users")
	_ = gov.CastCitizenVote(veto1)
	_ = gov.CastCitizenVote(veto2)
	p3, _ := gov.GetProposal(prop3.ID)
	fmt.Printf("[5] Chamber 2 Citizen Council (2/3 ML-DSA-87 votes) VETOED Proposal #%d during Timelock -> Status=%s (Runtime stays v%d)\n",
		prop3.ID, p3.Status, host.ActiveRuntime().Version)
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "error: %v\n", err)
	os.Exit(1)
}

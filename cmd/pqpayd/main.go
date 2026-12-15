// Command pqpayd runs a standalone persistent pqpay post-quantum zero-knowledge
// node daemon suitable for Oracle Cloud (OCI Always Free ARM64/AMD64), AWS, or Docker.
package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"pqpay/pkg/buildinfo"
	"pqpay/pkg/directory"
	"pqpay/pkg/monetary"
	"pqpay/pkg/node"
	"pqpay/pkg/staking"
	"pqpay/pkg/zkpool"
)

func main() {
	showVersion := flag.Bool("version", false, "print build version and exit")
	dataDir := flag.String("data-dir", "./pqpay-data", "persistent directory for node.key and state.json")
	p2pListen := flag.String("p2p-listen", "0.0.0.0:9000", "PQ TLS 1.3 P2P listen address")
	rpcListen := flag.String("rpc-listen", "127.0.0.1:8080", "HTTP JSON-RPC & Web Explorer listen address (bind 127.0.0.1 behind SSH tunnel or Caddy HTTPS)")
	chainIDFlag := flag.String("chain-id", os.Getenv("PQPAY_CHAIN_ID"), "network ChainID (defaults to quantapay-testnet-1 for roster-less full nodes or quantapay-mainnet-1 when --mainnet-* is set)")
	peersCSV := flag.String("peers", "", "comma-separated peer P2P addresses (e.g. seed1.quantapay.org:9000,seed2.quantapay.org:9000)")
	validatorsCSV := flag.String("validators", os.Getenv("PQPAY_VALIDATORS"), "comma-separated 64-char hex ML-DSA-65 ValidatorIDs for rotating-leader BFT")
	validator := flag.Bool("validator", false, "enable single-node block production when --validators is empty")
	blockInterval := flag.Duration("block-interval", 3*time.Second, "idle block interval / BFT view-change timeout")
	fastBlockDelayRaw := flag.String("fast-block-delay", os.Getenv("PQPAY_FAST_BLOCK_DELAY"), "event-driven Round-0 proposal delay when mempool has pending txs (default 1500ms)")
	founderAddr := flag.String("founder-addr", os.Getenv("PQPAY_FOUNDER_ADDR"), "optional override for consensus-enforced Epoch-0 20% founder address (defaults to canonical network address)")
	rewardAddr := flag.String("reward-addr", os.Getenv("PQPAY_REWARD_ADDR"), "optional cold qtpzk1... payout address for this validator's 80% block rewards")
	apiToken := flag.String("api-token", os.Getenv("PQPAY_API_TOKEN"), "optional Bearer token for wallet & mutating RPC/UI actions")
	timelockBlks := flag.Uint64("timelock-blocks", 4, "minimum constitutional timelock blocks for forkless upgrades")
	faucetAmtRaw := flag.String("faucet-amount", os.Getenv("PQPAY_FAUCET_AMOUNT"), "optional testnet faucet QTP amount per claim (0 or empty = disabled)")
	faucetCooldownRaw := flag.String("faucet-cooldown", os.Getenv("PQPAY_FAUCET_COOLDOWN"), "per-IP / per-wallet faucet cooldown duration (default 1h)")
	faucetMaxPerHr := flag.Int("faucet-max-per-hour", 30, "global maximum testnet faucet claims per rolling hour")
	torProxy := flag.String("tor-proxy", os.Getenv("PQPAY_TOR_PROXY"), "optional Tor SOCKS5 proxy address (e.g. 127.0.0.1:9050) for .onion P2P peering")
	torAllRaw := flag.String("tor-all", os.Getenv("PQPAY_TOR_ALL"), "set true/1 to route ALL outbound P2P peers through --tor-proxy")
	requireBondRaw := flag.String("require-bond", os.Getenv("PQPAY_REQUIRE_BOND"), "set true/1 to require verified on-chain zk-STARK staking BondTx for validator registration")
	mainnetStakingRaw := flag.String("mainnet-staking", os.Getenv("PQPAY_MAINNET_STAKING"), "set true/1 to enforce hardened Mainnet staking policy (250->10k QTP 90d progressive bond, churn=1/epoch, 2000-blk bootstrap guard, 14d unbond)")
	mainnetMonetaryRaw := flag.String("mainnet-monetary", os.Getenv("PQPAY_MAINNET_MONETARY"), "set true/1 to enforce canonical 3s Mainnet 21M monetary policy (0.24971460 QTP/blk, 42,048,000-blk 4-year halving, 600-blk reward epochs)")
	rewardEpochBlksRaw := flag.String("reward-epoch-blocks", os.Getenv("PQPAY_REWARD_EPOCH_BLOCKS"), "Phase 9.5 epoch-batched coinbase payout interval in blocks (0=legacy per-block, e.g. 60 testnet / 600 mainnet)")
	rewardBatchActRaw := flag.String("reward-batch-activation-height", os.Getenv("PQPAY_REWARD_BATCH_ACTIVATION_HEIGHT"), "consensus block height at which Phase 9.5 epoch-batched coinbase rewards activate (default 1 when --reward-epoch-blocks > 1)")
	maxBlockTxsRaw := flag.String("max-block-txs", os.Getenv("PQPAY_MAX_BLOCK_TXS"), "maximum shielded zk-STARK transactions per block for dynamic fee market (default 512)")
	archiveProofsRaw := flag.String("archive-proofs", os.Getenv("PQPAY_ARCHIVE_PROOFS"), "set true/1 to retain raw per-tx STARK proofs on disk instead of Phase 10.3 segregated witness pruning")
	wsCheckpointRaw := flag.String("weak-subjectivity-checkpoint", os.Getenv("PQPAY_WS_CHECKPOINT"), "comma-separated trusted height:roothex weak subjectivity checkpoints blocking Long-Range Attacks")
	oracleEpochBlksRaw := flag.String("oracle-epoch-blocks", os.Getenv("PQPAY_ORACLE_EPOCH_BLOCKS"), "Phase 10.5B BFT 2/3 TWAP oracle epoch length in blocks (default 60 testnet / 600 mainnet)")
	oraclePriceUSDRaw := flag.String("oracle-price-usd", os.Getenv("PQPAY_ORACLE_PRICE_USD"), "optional validator QTP/USD reference price feed (e.g. 50.00; 0=disabled)")
	enableExperimentalSwapsRaw := flag.String("enable-experimental-swaps", os.Getenv("PQPAY_EXPERIMENTAL_SWAPS"), "set true/1 on non-mainnet nodes to enable unescrowed /api/swaps/* HTLC coordination endpoints (default false)")
	flag.Parse()
	if *showVersion {
		fmt.Printf("pqpayd %s\n", buildinfo.Version)
		return
	}

	torAll := strings.EqualFold(strings.TrimSpace(*torAllRaw), "true") || strings.TrimSpace(*torAllRaw) == "1"
	requireBond := strings.EqualFold(strings.TrimSpace(*requireBondRaw), "true") || strings.TrimSpace(*requireBondRaw) == "1"
	mainnetStaking := strings.EqualFold(strings.TrimSpace(*mainnetStakingRaw), "true") || strings.TrimSpace(*mainnetStakingRaw) == "1"
	mainnetMonetary := strings.EqualFold(strings.TrimSpace(*mainnetMonetaryRaw), "true") || strings.TrimSpace(*mainnetMonetaryRaw) == "1"
	archiveProofs := strings.EqualFold(strings.TrimSpace(*archiveProofsRaw), "true") || strings.TrimSpace(*archiveProofsRaw) == "1"
	enableExperimentalSwaps := strings.EqualFold(strings.TrimSpace(*enableExperimentalSwapsRaw), "true") || strings.TrimSpace(*enableExperimentalSwapsRaw) == "1"
	stakePol := staking.DefaultTestnetPolicy()
	dirPol := directory.DefaultTestnetPolicy()
	if mainnetStaking {
		stakePol = staking.DefaultMainnetPolicy()
		dirPol = directory.DefaultMainnetPolicy()
	}
	if requireBond {
		stakePol.RequireOnChainBond = true
	}

	var faucetAmountQTP float64
	if s := strings.TrimSpace(*faucetAmtRaw); s != "" {
		if v, err := strconv.ParseFloat(s, 64); err == nil && v > 0 {
			faucetAmountQTP = v
		}
	}
	faucetCooldown := time.Hour
	if s := strings.TrimSpace(*faucetCooldownRaw); s != "" {
		if d, err := time.ParseDuration(s); err == nil && d > 0 {
			faucetCooldown = d
		}
	}

	if strings.TrimSpace(*rpcListen) == "" {
		*rpcListen = "127.0.0.1:8080"
	}

	var peers []string
	for _, raw := range strings.Split(*peersCSV, ",") {
		if trimmed := strings.TrimSpace(raw); trimmed != "" {
			peers = append(peers, trimmed)
		}
	}
	var validators []string
	for _, raw := range strings.Split(*validatorsCSV, ",") {
		if trimmed := strings.TrimSpace(raw); trimmed != "" {
			validators = append(validators, trimmed)
		}
	}
	chainID := strings.TrimSpace(*chainIDFlag)
	if chainID == "" {
		if mainnetMonetary || mainnetStaking {
			chainID = zkpool.MainnetChainID
		} else if !*validator && len(validators) == 0 {
			chainID = zkpool.TestnetChainID
		}
	}

	var fastBlockDelay time.Duration
	if s := strings.TrimSpace(*fastBlockDelayRaw); s != "" {
		if d, err := time.ParseDuration(s); err == nil && d > 0 {
			fastBlockDelay = d
		}
	}

	policy := monetary.DevnetFullEconomicsPolicy()
	if mainnetMonetary {
		policy = monetary.MainnetPolicy()
	}
	if s := strings.TrimSpace(*rewardEpochBlksRaw); s != "" {
		if v, err := strconv.ParseUint(s, 10, 64); err == nil && v > 1 {
			policy.RewardBatchEpochBlocks = v
		}
	}
	if s := strings.TrimSpace(*rewardBatchActRaw); s != "" {
		if v, err := strconv.ParseUint(s, 10, 64); err == nil && v > 0 {
			policy.RewardBatchActivationHeight = v
		}
	}
	var maxBlockTxs int
	if s := strings.TrimSpace(*maxBlockTxsRaw); s != "" {
		if v, err := strconv.Atoi(s); err == nil && v > 0 {
			maxBlockTxs = v
		}
	}
	wsCheckpoints, err := zkpool.ParseWeakSubjectivityCheckpoints(*wsCheckpointRaw)
	if err != nil {
		log.Fatalf("[pqpayd] invalid --weak-subjectivity-checkpoint: %v", err)
	}
	var oracleEpochBlks uint64
	if s := strings.TrimSpace(*oracleEpochBlksRaw); s != "" {
		if v, err := strconv.ParseUint(s, 10, 64); err == nil && v > 0 {
			oracleEpochBlks = v
		}
	}
	var oraclePriceMicroUSD uint64
	if s := strings.TrimSpace(*oraclePriceUSDRaw); s != "" {
		if v, err := strconv.ParseFloat(s, 64); err == nil && v > 0 {
			oraclePriceMicroUSD = uint64(v*1_000_000 + 0.5)
		}
	}

	d, err := node.Start(node.Config{
		DataDir:                     *dataDir,
		ChainID:                     chainID,
		P2PListen:                   *p2pListen,
		RPCListen:                   *rpcListen,
		Peers:                       peers,
		Validator:                   *validator,
		Validators:                  validators,
		BlockInterval:               *blockInterval,
		FastBlockDelay:              fastBlockDelay,
		FounderAddr:                 *founderAddr,
		RewardAddr:                  *rewardAddr,
		APIToken:                    *apiToken,
		Policy:                      policy,
		StakingPolicy:               stakePol,
		DirectoryPolicy:             dirPol,
		MaxBlockTxs:                 maxBlockTxs,
		ArchiveProofs:               archiveProofs,
		EnableExperimentalSwaps:     enableExperimentalSwaps,
		WeakSubjectivityCheckpoints: wsCheckpoints,
		TimelockBlks:     *timelockBlks,
		FaucetAmountQTP:  faucetAmountQTP,
		FaucetCooldown:   faucetCooldown,
		FaucetMaxPerHour: *faucetMaxPerHr,
		TorProxy:            strings.TrimSpace(*torProxy),
		TorAll:              torAll,
		OracleEpochBlocks:   oracleEpochBlks,
		OraclePriceMicroUSD: oraclePriceMicroUSD,
	})
	if err != nil {
		log.Fatalf("[pqpayd] fatal startup error: %v", err)
	}

	log.Printf("[pqpayd] READY | Version=%s | P2P=%s (PQ TLS 1.3) | Web/RPC=http://%s | Validator=%v | BFT_Roster=%d",
		buildinfo.Version, d.P2PAddr(), d.RPCAddr(), *validator, len(validators))
	log.Printf("[pqpayd] Validator ID (ML-DSA-65): %s", d.ValidatorID().Hex())
	log.Printf("[pqpayd] Node ZK Wallet Address: %s", d.Wallet().Address().Encode())

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	log.Printf("[pqpayd] Received %v, flushing disk state and shutting down...", sig)
	d.Stop()
	log.Printf("[pqpayd] Clean shutdown complete.")
}

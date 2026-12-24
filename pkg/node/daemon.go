// Package node implements the full standalone pqpayd daemon combining persistent
// disk storage, Phase 2 zero-knowledge STARK shielded pool, PQ TLS 1.3 P2P with
// Dandelion++ & catch-up sync, bicameral ZK governance, forkless runtime host,
// HTTP JSON-RPC API, and embedded Web Explorer / Wallet UI.
package node

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"path/filepath"
	goruntime "runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"pqpay/pkg/directory"
	"pqpay/pkg/governance"
	"pqpay/pkg/monetary"
	"pqpay/pkg/oracle"
	"pqpay/pkg/p2p"
	"pqpay/pkg/pqcrypto"
	pqruntime "pqpay/pkg/runtime"
	"pqpay/pkg/staking"
	"pqpay/pkg/stark"
	"pqpay/pkg/storage"
	"pqpay/pkg/subscription"
	"pqpay/pkg/swap"
	"pqpay/pkg/vault"
	"pqpay/pkg/zkpool"
)

// Config configures a standalone pqpayd node instance (local, Docker, or OCI/GCP VM).
type Config struct {
	DataDir          string
	ChainID          string // Optional network isolation ID ("quantapay-testnet-1" / "quantapay-mainnet-1"); Mainnet enforces strict P2P/tx/block replay protection
	GenesisTimeUnix  int64  // Optional synchronized UTC Unix timestamp gating Block #1 (Fair Launch); 0 = immediate
	P2PListen        string
	RPCListen        string
	Peers            []string
	Validator        bool
	Validators       []string // Optional multi-validator ML-DSA-65 ValidatorID hex roster for rotating-leader BFT
	BlockInterval    time.Duration
	FastBlockDelay   time.Duration // Event-driven Round-0 proposal delay when mempool has pending txs (default 1.5s)
	FounderAddr      string // Optional override for Epoch-0 20% Zcash-style founder stream (defaults to zkpool.CanonicalFounderAddress)
	RewardAddr       string // Optional cold qtpzk1... payout address for this validator's 80% block rewards (defaults to node's own wallet)
	APIToken         string // Optional Bearer token protecting wallet & admin RPC endpoints
	Policy           monetary.Policy
	TimelockBlks     uint64
	FaucetAmountQTP  float64        // Optional opt-in testnet faucet payout per claim (0 = disabled)
	FaucetCooldown   time.Duration  // Per-IP / per-address faucet cooldown (default 1h)
	FaucetMaxPerHour int            // Global rolling 1h faucet cap (default 30)
	StakingPolicy               staking.Policy                        // Optional validator staking parameters
	DirectoryPolicy             directory.Policy                      // Optional Mainnet @handle anti-squatting fee policy
	MaxBlockTxs                 int                                   // Per-block shielded tx cap (default 512 under Phase 10.3) for fee market & spam defense
	ArchiveProofs               bool                                  // If true, retain raw per-tx STARK ProofBytes in persisted WAL/snapshots (default false = Segregated Witness Pruning)
	EnableExperimentalSwaps     bool                                  // Non-mainnet opt-in for unescrowed /api/swaps/* HTLC coordination (always disabled on Mainnet)
	WeakSubjectivityCheckpoints []zkpool.WeakSubjectivityCheckpoint   // Pinned (Height, Root) anchors rejecting Long-Range Attack forks
	TorProxy                    string                                // Optional Tor SOCKS5 proxy address (e.g. 127.0.0.1:9050) for .onion peering
	TorAll                      bool                                  // If true and TorProxy is set, route ALL outbound P2P peering through Tor SOCKS5
	OracleEpochBlocks           uint64                                // BFT 2/3 TWAP oracle epoch cadence in blocks (default 60 testnet / 600 mainnet)
	OraclePriceMicroUSD         uint64                                // Optional validator auto-reporter QTP/USD reference price in micro-USD (0 = disabled)
	RPCRateLimitPerSec          float64                               // Per-IP sustained HTTP RPC rate limit (default 20 req/s)
	RPCRateLimitBurst           int                                   // Per-IP HTTP RPC burst capacity (default 60)
	RPCRateLimitLoopback        bool                                  // If true, apply rate limit to direct loopback callers too (used by tests)
}

// Daemon is a running pqpayd node instance.
type Daemon struct {
	cfg        Config
	store      *storage.Store
	identity   *pqcrypto.Identity
	wallet     *zkpool.ZKWallet
	rewardAddr *zkpool.ZKAddress
	pool       *zkpool.ZKPool
	host       *pqruntime.Host
	gov        *governance.Engine
	vaults     *vault.Registry
	staking    *staking.Registry
	swaps      *swap.Registry
	directory     *directory.Registry
	oracle        *oracle.Engine
	subscriptions *subscription.Registry
	faucet        *faucetLimiter
	rpcLimiter    *rpcRateLimiter
	events        *eventHub
	feeMarket  *feeMarketState
	net        *p2p.Node
	httpSrv    *http.Server
	bft        *bftState
	mvmSchedule zkpool.MVMSchedule

	mu                   sync.Mutex
	syncMu               sync.Mutex
	persistMu            sync.Mutex
	hasCheckpoint        bool
	lastCheckpointHeight uint64
	lastOracleVoteEpoch  uint64
	preTipAux            *poolAuxSnapshot
	preTipAuxHeight      uint64
	submitMu             sync.Mutex
	submitTimes          []time.Time
	mempool              map[pqcrypto.Hash]*zkpool.ZKTransaction
	stateOpPool          map[pqcrypto.Hash]zkpool.StateOp
	recentTxs            map[pqcrypto.Hash]*zkpool.ZKTransaction
	recentTxOrder  []pqcrypto.Hash
	bftWakeCh      chan struct{}
	starkVerifySem chan struct{}
	proposalTrees  map[uint64]*stark.PoseidonTree
	started        time.Time
	stopOnce       sync.Once
	ctx            context.Context
	cancel         context.CancelFunc
	wg             sync.WaitGroup
	bftLoopStarted   atomic.Bool
	snapshotApplying atomic.Bool
}

// Start initializes storage, restores persisted chain state (if any), starts PQ TLS 1.3 P2P,
// connects to peers, starts the JSON-RPC / Web UI server, and begins block production if Validator=true.
func Start(cfg Config) (*Daemon, error) {
	if cfg.DataDir == "" {
		return nil, errors.New("DataDir is required")
	}
	if cfg.P2PListen == "" {
		cfg.P2PListen = "0.0.0.0:9000"
	}
	if cfg.BlockInterval <= 0 {
		cfg.BlockInterval = 3 * time.Second
	}
	if cfg.FastBlockDelay <= 0 {
		if cfg.BlockInterval >= 2*time.Second {
			cfg.FastBlockDelay = 1500 * time.Millisecond
		} else {
			cfg.FastBlockDelay = cfg.BlockInterval / 2
		}
	}
	if cfg.FastBlockDelay > cfg.BlockInterval {
		cfg.FastBlockDelay = cfg.BlockInterval
	}
	if cfg.FastBlockDelay < 40*time.Millisecond {
		cfg.FastBlockDelay = 40 * time.Millisecond
	}
	if cfg.Policy.MaxSupply == 0 {
		cfg.Policy = monetary.DevnetStreamingPolicy()
	}
	if cfg.TimelockBlks == 0 {
		cfg.TimelockBlks = 4
	}
	if cfg.MaxBlockTxs <= 0 {
		cfg.MaxBlockTxs = DefaultMaxBlockTxs
	}
	if cfg.ChainID == zkpool.MainnetChainID {
		if cfg.EnableExperimentalSwaps {
			log.Printf("[pqpayd] WARN: disabling EnableExperimentalSwaps on Mainnet (%s): swaps require live on-chain L1 escrow", cfg.ChainID)
		}
		cfg.EnableExperimentalSwaps = false
	}

	store, err := storage.Open(cfg.DataDir)
	if err != nil {
		return nil, err
	}
	if err := store.AcquireExclusiveKeyLock(); err != nil {
		_ = store.Close()
		return nil, err
	}
	startedOK := false
	var closePool *zkpool.ZKPool
	var closeDir *directory.Registry
	var closeStake *staking.Registry
	defer func() {
		if !startedOK {
			if closeStake != nil {
				_ = closeStake.CloseDiskStore()
			}
			if closeDir != nil {
				_ = closeDir.CloseDiskStore()
			}
			if closePool != nil {
				_ = closePool.CloseDiskStore()
			}
			_ = store.Close()
		}
	}()
	id, createdKey, err := store.LoadOrCreateIdentity()
	if err != nil {
		return nil, err
	}
	w := zkpool.NewZKWallet(id)

	var founderAddr *zkpool.ZKAddress
	if strings.TrimSpace(cfg.FounderAddr) != "" {
		founderAddr, err = zkpool.ParseZKAddress(strings.TrimSpace(cfg.FounderAddr))
		if err != nil {
			return nil, fmt.Errorf("invalid --founder-addr: %w", err)
		}
	} else {
		// Default to the consensus-enforced canonical Founder address so every node joining
		// the network automatically verifies & enforces the exact Epoch-0 Founders' Stream.
		founderAddr, err = zkpool.ParseZKAddress(zkpool.CanonicalFounderAddress)
		if err != nil {
			return nil, fmt.Errorf("invalid canonical founder address: %w", err)
		}
	}

	rewardAddr := w.Address()
	if strings.TrimSpace(cfg.RewardAddr) != "" {
		rewardAddr, err = zkpool.ParseZKAddress(strings.TrimSpace(cfg.RewardAddr))
		if err != nil {
			return nil, fmt.Errorf("invalid --reward-addr: %w", err)
		}
	}

	// Restore persisted binary checkpoint + crash-safe WAL (auto-migrating legacy state.json).
	bootT0 := time.Now()
	loaded, err := store.LoadStateWithWAL()
	if err != nil {
		return nil, fmt.Errorf("load disk state: %w", err)
	}
	var diskState *storage.DiskState
	var baseCheckpointHeight uint64
	if loaded != nil && loaded.Base != nil {
		diskState = loaded.Base
		if loaded.MigratedFromJSON {
			log.Printf("[pqpayd] Seamlessly migrated legacy state.json -> binary checkpoint.qtp (%.2f MiB) + O(1) blocks.wal",
				float64(loaded.CheckpointBytes)/(1024*1024))
		}
		if loaded.TruncatedTornWAL {
			log.Printf("[pqpayd] Crash recovery: truncated partial power-cut tail of blocks.wal cleanly")
		}
	}

	var pool *zkpool.ZKPool
	var rtBundle *pqruntime.RuntimeBundle
	if diskState != nil && diskState.Pool != nil {
		poolT0 := time.Now()
		pool, err = zkpool.RestoreFromSnapshot(cfg.Policy, founderAddr, diskState.Pool)
		if err != nil {
			return nil, fmt.Errorf("restore ZKPool snapshot: %w", err)
		}
		baseCheckpointHeight = pool.Height()
		log.Printf("[pqpayd] Restored checkpoint Height=#%d (%d outputs, root=%s) in %v (tree=%v)",
			pool.Height(), len(diskState.Pool.Outputs), pool.Root().Short(),
			time.Since(bootT0).Round(time.Millisecond), time.Since(poolT0).Round(time.Millisecond))
		if pool.Root() != diskState.Pool.StateRoot {
			log.Printf("[pqpayd] Seamlessly migrated verified legacy depth-%d snapshot -> depth-%d (4.29B note capacity) | Height=%d | Outputs=%d | LegacyRoot=%s -> NewRoot=%s",
				stark.LegacyZKTreeDepth, stark.ZKTreeDepth, pool.Height(), len(diskState.Pool.Outputs),
				diskState.Pool.StateRoot.Short(), pool.Root().Short())
		}
		rtBundle = diskState.Runtime
	} else {
		pool = zkpool.NewZKPool(cfg.Policy, founderAddr)
	}
	pool.SetArchiveProofs(cfg.ArchiveProofs)
	pool.SetChainID(cfg.ChainID)

	if rtBundle == nil {
		rtBundle = &pqruntime.RuntimeBundle{
			Version:           1,
			Name:              "quantapay-v1.0-oci-testnet",
			MinTxFee:          10_000,
			MaxBlockGas:       10_000_000,
			ZeroKnowledgeMode: true,
			Policy:            cfg.Policy,
			Crypto:            pqruntime.DefaultCryptoRegistry(),
		}
	} else {
		if rtBundle.Crypto.ActiveSTARKVersion < 6 {
			// Seamlessly lift persisted v2/v3/v4/v5 runtime metadata to Johnson-hardened STARK v6 on binary upgrade.
			rtBundle = rtBundle.Clone()
			rtBundle.Crypto.ActiveSTARKVersion = 6
		}
		if rtBundle.Policy.RewardBatchEpochBlocks == 0 && cfg.Policy.RewardBatchEpochBlocks > 1 {
			rtBundle = rtBundle.Clone()
			rtBundle.Policy.RewardBatchEpochBlocks = cfg.Policy.RewardBatchEpochBlocks
			rtBundle.Policy.RewardBatchActivationHeight = cfg.Policy.RewardBatchActivationHeight
		}
	}
	host, err := pqruntime.NewHost(pqruntime.DefaultConstitution(cfg.TimelockBlks), rtBundle)
	if err != nil {
		return nil, fmt.Errorf("init runtime host: %w", err)
	}
	govCfg := governance.DefaultConfig()
	govCfg.MinQuorumWeight = 1
	govCfg.VotingPeriodBlocks = 6
	gov := governance.NewEngine(govCfg, host, []pqcrypto.Hash{id.SpendPKHash})
	gov.SetStrictSTARKV6(pool.StrictChainID())

	if len(cfg.Validators) == 0 && !cfg.Validator {
		if defaults := zkpool.DefaultTrustedValidatorsForChain(cfg.ChainID); len(defaults) > 0 {
			cfg.Validators = defaults
			log.Printf("[pqpayd] Auto-loaded %d built-in trusted BFT validators for network %s", len(cfg.Validators), cfg.ChainID)
		}
	}
	bft, err := parseValidatorRoster(cfg.Validators, id)
	if err != nil {
		return nil, err
	}
	bft.SetStrictQuorum(pool.StrictChainID())

	var vaultSnap *vault.Snapshot
	var stakeSnap *staking.Snapshot
	var swapSnap *swap.Snapshot
	var dirSnap *directory.Snapshot
	var oracleSnap *oracle.Snapshot
	var subSnap *subscription.Snapshot
	if diskState != nil {
		vaultSnap = diskState.Vaults
		stakeSnap = diskState.Staking
		swapSnap = diskState.Swaps
		dirSnap = diskState.Directory
		oracleSnap = diskState.Oracle
		subSnap = diskState.Subscriptions
	}
	vaultReg := vault.Restore(vaultSnap)
	swapReg := swap.Restore(swapSnap)
	dirReg := directory.Restore(dirSnap)
	dirReg.SetPolicy(cfg.DirectoryPolicy)
	subReg := subscription.Restore(subSnap)
	oracleEpochBlks := cfg.OracleEpochBlocks
	if oracleEpochBlks == 0 {
		oracleEpochBlks = oracle.DefaultEpochBlocks
	}
	oracleEng := oracle.Restore(oracleSnap, oracleEpochBlks)
	stakePol := cfg.StakingPolicy
	if stakePol.MinStakeAtomic == 0 {
		stakePol = staking.DefaultTestnetPolicy()
	}
	stakeReg := staking.Restore(stakePol, bft.roster, stakeSnap)

	var restoredPreTipAux *poolAuxSnapshot
	var restoredPreTipAuxHeight uint64
	var baseCheckpointGen uint64
	if diskState != nil {
		baseCheckpointGen = diskState.CheckpointGen
		if len(diskState.PreTipAuxJSON) > 0 && diskState.PreTipAuxHeight == pool.Height() {
			var pre poolAuxSnapshot
			if err := json.Unmarshal(diskState.PreTipAuxJSON, &pre); err == nil {
				pre.PreTipAux = true
				restoredPreTipAux = &pre
				restoredPreTipAuxHeight = diskState.PreTipAuxHeight
			}
		}
	}

	// Replay any trailing WAL blocks and metadata deltas in exact chronological order.
	if loaded != nil && len(loaded.WAL) > 0 {
		replayedBlocks, replayedMeta := 0, 0
		for _, entry := range loaded.WAL {
			switch entry.Type {
			case storage.WALRecordBlock:
				b := entry.Block
				if b == nil || b.Height <= pool.Height() {
					continue
				}
				if err := pool.ApplyWALBlock(b); err != nil {
					return nil, fmt.Errorf("replay wal block #%d: %w", b.Height, err)
				}
				// Capture pre-tip auxiliary state BEFORE applying block b's post-commit aux mutations
				// so restarted nodes can serve snapshots whose AuxStateJSON matches tip.AppStateRoot.
				restoredPreTipAux = &poolAuxSnapshot{
					PreTipAux:     true,
					Runtime:       host.ActiveRuntime(),
					Vaults:        vaultReg.Snapshot(),
					Staking:       stakeReg.Snapshot(),
					Swaps:         swapReg.Snapshot(),
					Directory:     dirReg.Snapshot(),
					Oracle:        oracleEng.Snapshot(),
					Subscriptions: subReg.Snapshot(),
				}
				restoredPreTipAuxHeight = b.Height
				if act, gerr := gov.OnBlockFinalized(b.Height); gerr == nil && act != nil {
					pool.SetPolicy(act.Policy)
				}
				wSnap := stakeReg.ActiveWeights()
				for _, op := range b.StateOps {
					switch {
					case op.Kind == zkpool.StateOpDirectoryRegister:
						_, _ = dirReg.ApplyStateOpWithPool(op, b.Height, pool)
					case op.Kind == zkpool.StateOpOraclePriceVote:
						_ = oracleEng.ApplyStateOp(op, b.Height, wSnap)
					case subscription.IsSubscriptionStateOp(op.Kind):
						_, _ = subReg.ApplyStateOp(op, b.Height, oracleEng.TWAPPriceMicroUSD(), oracleEng.IsStaleFrozen())
					case swap.IsSwapStateOp(op.Kind):
						_, _, _ = swapReg.ApplyStateOp(op, b.Height, b.ParentRoot, b.Txs, pool, pool.StrictChainID())
					default:
						_, _ = stakeReg.ApplyStateOp(op, b.Height, pool)
					}
				}
				oracleEng.OnBlockFinalized(b.Height, stakeReg.ActiveWeights())
				if b.ValidatorPay > 0 {
					signers := make([]pqcrypto.Hash, 0, len(b.QuorumCert))
					for _, v := range b.QuorumCert {
						if v != nil && !v.VoterID.IsZero() {
							signers = append(signers, v.VoterID)
						}
					}
					stakeReg.AccrueBlockReward(signers, b.ValidatorPay)
					_, _ = stakeReg.AccrueGenesisAutoBond(b.ProposerPKHash, b.ValidatorPay)
				}
				_, _ = stakeReg.AdvanceEpochWeights(b.Height)
				replayedBlocks++
			case storage.WALRecordMeta:
				m := entry.Meta
				if m == nil {
					continue
				}
				if (baseCheckpointGen > 0 && m.CheckpointGen < baseCheckpointGen) || (m.Height > 0 && m.Height < pool.Height()) {
					continue
				}
				if m.Runtime != nil {
					mr := m.Runtime.Clone()
					if mr.Crypto.ActiveSTARKVersion < 6 {
						mr.Crypto.ActiveSTARKVersion = 6
					}
					if mr.Policy.RewardBatchEpochBlocks == 0 && cfg.Policy.RewardBatchEpochBlocks > 1 {
						mr.Policy.RewardBatchEpochBlocks = cfg.Policy.RewardBatchEpochBlocks
						mr.Policy.RewardBatchActivationHeight = cfg.Policy.RewardBatchActivationHeight
					}
					if newHost, herr := pqruntime.NewHost(pqruntime.DefaultConstitution(cfg.TimelockBlks), mr); herr == nil {
						host = newHost
						gov = governance.NewEngine(govCfg, host, []pqcrypto.Hash{id.SpendPKHash})
						gov.SetStrictSTARKV6(pool.StrictChainID())
						pool.SetPolicy(mr.Policy)
					}
				}
				if m.Vaults != nil {
					vaultReg = vault.Restore(m.Vaults)
				}
				if m.Staking != nil {
					stakeReg = staking.Restore(stakePol, bft.roster, m.Staking)
				}
				if m.Swaps != nil {
					swapReg = swap.Restore(m.Swaps)
				}
				if m.Directory != nil {
					dirReg = directory.Restore(m.Directory)
				}
				if m.Oracle != nil {
					oracleEng = oracle.Restore(m.Oracle, oracleEpochBlks)
				}
				if m.Subscriptions != nil {
					subReg = subscription.Restore(m.Subscriptions)
				}
				replayedMeta++
			}
		}
		log.Printf("[pqpayd] Replayed blocks.wal -> +%d blocks, +%d metadata deltas (Height #%d)",
			replayedBlocks, replayedMeta, pool.Height())
	}

	// Attach Phase 9.4 pure-Go disk-backed KV store (outputs.dat/idx + LSM nullifiers/commitments)
	// so unbounded output & nullifier growth stays on disk with constant bounded RAM!
	kvT0 := time.Now()
	kvStore, err := zkpool.OpenDiskStore(filepath.Join(cfg.DataDir, "kv"))
	if err != nil {
		return nil, fmt.Errorf("open disk kv store: %w", err)
	}
	if err := pool.AttachDiskStore(kvStore); err != nil {
		_ = kvStore.Close()
		return nil, fmt.Errorf("attach disk kv store: %w", err)
	}
	closePool = pool
	// Release temporary startup checkpoint/WAL output slices immediately back to the Go runtime.
	loaded = nil
	diskState = nil
	goruntime.GC()
	kvStats := pool.DiskKVStats()
	log.Printf("[pqpayd] Disk KV store ACTIVE (outputs=%d, hot_cache=%d, nullifiers=%d, disk=%.2f MiB, init=%v)",
		kvStats.OutputsOnDisk, kvStats.HotCacheOutputs, kvStats.NullifiersCount,
		float64(kvStats.DiskBytes)/(1024*1024), time.Since(kvT0).Round(time.Millisecond))

	dirReg.SetPolicy(cfg.DirectoryPolicy)
	dirKV, err := directory.OpenDiskStore(filepath.Join(cfg.DataDir, "directory_kv"))
	if err != nil {
		_ = pool.CloseDiskStore()
		return nil, fmt.Errorf("open directory_kv store: %w", err)
	}
	if err := dirReg.AttachDiskStore(dirKV); err != nil {
		_ = dirKV.Close()
		_ = pool.CloseDiskStore()
		return nil, fmt.Errorf("attach directory_kv store: %w", err)
	}
	closeDir = dirReg
	if dStats := dirReg.DiskStats(); dStats.TotalPointers > 0 || cfg.DirectoryPolicy.EnforceHandleFees {
		log.Printf("[pqpayd] Directory DiskKV ACTIVE (pointers=%d, handles=%d, handle_fees=%v)",
			dStats.TotalPointers, dStats.TotalHandles, cfg.DirectoryPolicy.EnforceHandleFees)
	}
	stakeKV, err := staking.OpenDiskStore(filepath.Join(cfg.DataDir, "staking_kv"))
	if err != nil {
		_ = dirReg.CloseDiskStore()
		_ = pool.CloseDiskStore()
		return nil, fmt.Errorf("open staking_kv store: %w", err)
	}
	if err := stakeReg.AttachDiskStore(stakeKV); err != nil {
		_ = stakeKV.Close()
		_ = dirReg.CloseDiskStore()
		_ = pool.CloseDiskStore()
		return nil, fmt.Errorf("attach staking_kv store: %w", err)
	}
	closeStake = stakeReg
	if sStats := stakeReg.DiskStats(); sStats.TotalDelegations > 0 || stakePol.MaxDelegationMultiplier > 0 || stakePol.SaturationCapBps > 0 {
		log.Printf("[pqpayd] Staking DiskKV ACTIVE (delegations=%d, active=%d, max_del_mult=%dx, sat_cap=%.1f%%@>=%dvals)",
			sStats.TotalDelegations, sStats.ActiveDelegations, stakePol.MaxDelegationMultiplier,
			float64(stakePol.SaturationCapBps)/100.0, stakePol.MinValidatorsForSaturation)
	}
	if er := pool.EpochRewardStats(); er.Enabled {
		log.Printf("[pqpayd] Phase 9.5 Epoch-Batched Rewards ENABLED (epoch=%d blocks, activation=#%d, active_now=%v, next_founder_payout=#%d)",
			er.EpochBlocks, er.ActivationHeight, er.ActiveAtCurrentHeight, er.NextFounderPayoutBlock)
	}
	for _, cp := range cfg.WeakSubjectivityCheckpoints {
		if err := pool.AddWeakSubjectivityCheckpoint(cp.Height, cp.Root); err != nil {
			_ = stakeReg.CloseDiskStore()
			_ = dirReg.CloseDiskStore()
			_ = pool.CloseDiskStore()
			return nil, fmt.Errorf("apply weak subjectivity checkpoint #%d: %w", cp.Height, err)
		}
	}
	if ws := pool.WeakSubjectivityStats(); ws.Enabled {
		log.Printf("[pqpayd] Weak Subjectivity Long-Range Defense ACTIVE (%d pinned checkpoints, latest=#%d root=%s)",
			ws.Count, ws.LatestHeight, ws.LatestRootShort)
	}

	// NOTE: Do NOT synchronously scan the full chain with node.key at startup (or on every
	// block/snapshot commit). Validators and full nodes—especially low-vCPU hosts or Mainnet
	// chains with millions of outputs—must bring P2P/RPC/BFT online immediately. Local node
	// wallet scanning runs lazily on-demand in SendPrivatePayment, CastPrivateVote, and /api/wallet.
	bft.trackedHeight = pool.Height()
	if err := bft.AttachStateFile(filepath.Join(cfg.DataDir, "bft_state.json"), pool.Height()); err != nil {
		_ = stakeReg.CloseDiskStore()
		_ = dirReg.CloseDiskStore()
		_ = pool.CloseDiskStore()
		return nil, fmt.Errorf("attach bft state file: %w", err)
	}
	if activeWeights := stakeReg.ActiveWeights(); len(activeWeights) > 0 {
		// Auto-activate multi-validator BFT from persisted on-chain staking set even if
		// PQPAY_VALIDATORS was omitted on a joining validator restart (e.g. Danbo).
		if bft.enabled() || (!cfg.Validator && len(activeWeights) > 1) {
			bft.UpdateWeightedRoster(activeWeights)
		}
	}
	faucet := newFaucetLimiter(cfg.FaucetAmountQTP, cfg.FaucetCooldown, cfg.FaucetMaxPerHour)

	verifyWorkers := goruntime.NumCPU()
	if verifyWorkers < 2 {
		verifyWorkers = 2
	}
	ctx, cancel := context.WithCancel(context.Background())
	d := &Daemon{
		cfg:                  cfg,
		store:                store,
		identity:             id,
		wallet:               w,
		rewardAddr:           rewardAddr,
		pool:                 pool,
		host:                 host,
		gov:                  gov,
		vaults:               vaultReg,
		staking:              stakeReg,
		swaps:                swapReg,
		directory:            dirReg,
		oracle:               oracleEng,
		subscriptions:        subReg,
		hasCheckpoint:        diskState != nil,
		lastCheckpointHeight: baseCheckpointHeight,
		preTipAux:            restoredPreTipAux,
		preTipAuxHeight:      restoredPreTipAuxHeight,
		faucet:               faucet,
		rpcLimiter:     newRPCRateLimiter(cfg.RPCRateLimitPerSec, cfg.RPCRateLimitBurst, cfg.RPCRateLimitLoopback),
		events:         newEventHub(),
		feeMarket:      newFeeMarketState(oracleEng.AutoBaseFeeAtomic(host.ActiveRuntime().MinTxFee), cfg.MaxBlockTxs),
		bft:            bft,
		mvmSchedule:    zkpool.MVMScheduleForChain(cfg.ChainID),
		mempool:        make(map[pqcrypto.Hash]*zkpool.ZKTransaction),
		stateOpPool:    make(map[pqcrypto.Hash]zkpool.StateOp),
		recentTxs:      make(map[pqcrypto.Hash]*zkpool.ZKTransaction),
		bftWakeCh:      make(chan struct{}, 1),
		starkVerifySem: make(chan struct{}, verifyWorkers),
		proposalTrees:  make(map[uint64]*stark.PoseidonTree),
		started:        time.Now(),
		ctx:            ctx,
		cancel:         cancel,
	}

	netNode, err := p2p.NewNode(id, cfg.P2PListen, p2p.Handlers{
		ValidateZKTx: func(tx *zkpool.ZKTransaction) (bool, int, string) {
			return d.validateAndAdmitZKTx(tx)
		},
		LookupZKTx: func(sigHash pqcrypto.Hash) *zkpool.ZKTransaction {
			return d.lookupZKTx(sigHash)
		},
		ValidateZKBlock: func(b *zkpool.ZKBlock) (bool, bool) {
			return d.handleRemoteBlock(b)
		},
		OnZKBlock: func(b *zkpool.ZKBlock) {
			_, _ = d.handleRemoteBlock(b)
		},
		OnZKSyncReq: func(afterHeight uint64) []*zkpool.ZKBlock {
			return d.pool.BlocksSince(afterHeight)
		},
		OnZKSyncBatch: func(blocks []*zkpool.ZKBlock, hasMore bool) {
			d.handleRemoteSyncBatch(blocks, hasMore)
		},
		OnZKSyncSnapshotReq: func() *zkpool.PoolSnapshot {
			return d.buildFullPoolSnapshot()
		},
		OnZKSyncSnapshot: func(snap *zkpool.PoolSnapshot) {
			d.handleRemoteSnapshot(snap)
		},
		ValidateZKProposal: func(b *zkpool.ZKBlock) (bool, bool) {
			return d.handleRemoteProposal(b)
		},
		OnZKProposal: func(b *zkpool.ZKBlock) {
			_, _ = d.handleRemoteProposal(b)
		},
		OnZKVote: func(v *zkpool.ZKVote) {
			d.handleRemoteVote(v)
		},
		OnZKQuorumCert: func(qc *zkpool.ZKQuorumCert) (bool, bool) {
			return d.handleRemoteQuorumCert(qc)
		},
		OnStateOp: func(op zkpool.StateOp) bool {
			return d.admitStateOp(op)
		},
	})
	if err != nil {
		cancel()
		return nil, fmt.Errorf("start PQ TLS P2P: %w", err)
	}
	if strings.TrimSpace(cfg.TorProxy) != "" {
		netNode.SetSOCKS5Proxy(cfg.TorProxy, cfg.TorAll)
		log.Printf("[pqpayd] Tor SOCKS5 P2P enabled (%s, routeAll=%v)", strings.TrimSpace(cfg.TorProxy), cfg.TorAll)
	}
	netNode.SetChainID(cfg.ChainID)
	d.net = netNode
	if cfg.GenesisTimeUnix > 0 && pool.Height() == 0 && time.Now().Unix() < cfg.GenesisTimeUnix {
		log.Printf("[pqpayd] Fair-Launch Genesis Gate ACTIVE | ChainID=%s | Waiting until UTC %s (unix=%d)",
			pool.EffectiveChainID(), time.Unix(cfg.GenesisTimeUnix, 0).UTC().Format(time.RFC3339), cfg.GenesisTimeUnix)
	}

	if createdKey {
		log.Printf("[pqpayd] Generated new post-quantum identity in %s (SpendPKHash=%s, ValidatorID=%s)",
			cfg.DataDir, id.SpendPKHash.Short(), bft.selfID.Hex())
	} else {
		log.Printf("[pqpayd] Loaded existing post-quantum identity (SpendPKHash=%s, ValidatorID=%s, Height=%d, Root=%s)",
			id.SpendPKHash.Short(), bft.selfID.Hex(), pool.Height(), pool.Root().Short())
	}

	if cfg.RPCListen != "" {
		if err := d.startRPC(); err != nil {
			_ = netNode.Close()
			cancel()
			return nil, err
		}
	}

	// Peer dialer & catch-up sync loop.
	if len(cfg.Peers) > 0 {
		d.wg.Add(1)
		go d.peerSyncLoop(ctx)
	}

	// Consensus block production loop: multi-validator rotating BFT takes priority over single-validator mode.
	if d.bft.enabled() {
		log.Printf("[pqpayd] Multi-Validator BFT ACTIVE | roster=%d validators | quorum=%d | selfInRoster=%v",
			len(d.bft.roster), d.bft.quorum, d.bft.selfInRoster)
		d.ensureBFTLoopRunning()
	} else if cfg.Validator {
		d.wg.Add(1)
		go d.validatorLoop(ctx)
	}

	startedOK = true
	return d, nil
}

// ValidatorID returns this node's ML-DSA-65 consensus validator identifier.
func (d *Daemon) ValidatorID() pqcrypto.Hash { return d.bft.selfID }

// P2PAddr returns the actual bound P2P address (useful when listening on :0 in tests).
func (d *Daemon) P2PAddr() string { return d.net.Addr() }

// RPCAddr returns the actual bound HTTP RPC address.
func (d *Daemon) RPCAddr() string {
	if d.httpSrv == nil {
		return ""
	}
	return d.httpSrv.Addr
}

// Pool returns the underlying Phase 2 ZKPool.
func (d *Daemon) Pool() *zkpool.ZKPool { return d.pool }

// Wallet returns the node's built-in ZKWallet.
func (d *Daemon) Wallet() *zkpool.ZKWallet { return d.wallet }

// Host returns the forkless runtime Host.
func (d *Daemon) Host() *pqruntime.Host { return d.host }

// Governance returns the bicameral governance engine.
func (d *Daemon) Governance() *governance.Engine { return d.gov }

const maxMempoolTxs = 8192

func (d *Daemon) admitZKTx(tx *zkpool.ZKTransaction) bool {
	ok, _, _ := d.validateAndAdmitZKTx(tx)
	return ok
}

// validateAndAdmitZKTx bounds concurrent zk-STARK verification CPU usage and distinguishes
// benign mempool/block races (0 penalty) from forged zk-STARK proofs (StrikeInvalidSTARK).
func (d *Daemon) validateAndAdmitZKTx(tx *zkpool.ZKTransaction) (admit bool, penalty int, reason string) {
	if tx == nil {
		return false, p2p.StrikeInvalidFrame, "nil zk transaction"
	}
	if tx.Fee < d.EffectiveMinFee() {
		return false, 0, "fee below active dynamic MinTxFee"
	}
	id := pqcrypto.Hash(tx.SigHash())
	d.mu.Lock()
	if _, exists := d.mempool[id]; exists {
		d.mu.Unlock()
		return false, 0, "duplicate transaction"
	}
	if _, recent := d.recentTxs[id]; recent {
		d.mu.Unlock()
		return false, 0, "duplicate transaction"
	}
	if len(d.mempool) >= maxMempoolTxs {
		// Reject upfront only if mempool is full AND this tx cannot outbid the lowest-fee tx.
		canOutbid := false
		for _, existing := range d.mempool {
			if tx.Fee > existing.Fee {
				canOutbid = true
				break
			}
		}
		if !canOutbid {
			d.mu.Unlock()
			return false, 0, "mempool full (fee too low to evict)"
		}
	}
	d.mu.Unlock()

	// Acquire bounded STARK verification slot with a short timeout so P2P floods cannot
	// spawn unbounded goroutines or starve BFT consensus.
	timer := time.NewTimer(250 * time.Millisecond)
	select {
	case d.starkVerifySem <- struct{}{}:
		timer.Stop()
		defer func() { <-d.starkVerifySem }()
	case <-timer.C:
		return false, 0, "stark verifier saturated"
	}

	if err := d.pool.VerifyZKTransaction(tx); err != nil {
		msg := strings.ToLower(err.Error())
		// Benign mempool/block races (already-spent nullifier or rotated anchor window)
		// must never penalize honest peers.
		if strings.Contains(msg, "double-spend") ||
			strings.Contains(msg, "already spent") ||
			strings.Contains(msg, "unknown anchor") ||
			strings.Contains(msg, "stale anchor") {
			return false, 0, err.Error()
		}
		return false, p2p.StrikeInvalidSTARK, err.Error()
	}
	d.mu.Lock()
	admitted := d.insertMempoolWithPriorityLocked(id, tx)
	d.mu.Unlock()
	if !admitted {
		return false, 0, "mempool full (fee too low)"
	}
	d.publishMempoolTxEvent(tx)
	d.wakeBFT()
	return true, 0, ""
}

const maxRecentTxCache = 2048

func (d *Daemon) wakeBFT() {
	select {
	case d.bftWakeCh <- struct{}{}:
	default:
	}
}

func (d *Daemon) mempoolSize() int {
	d.mu.Lock()
	n := len(d.mempool)
	d.mu.Unlock()
	return n
}

// lookupZKTx serves BIP-152 Compact Block reconstruction from active mempool or recently committed txs.
func (d *Daemon) lookupZKTx(sigHash pqcrypto.Hash) *zkpool.ZKTransaction {
	d.mu.Lock()
	defer d.mu.Unlock()
	if tx, ok := d.mempool[sigHash]; ok {
		return tx
	}
	return d.recentTxs[sigHash]
}

func (d *Daemon) drainMempool() []*zkpool.ZKTransaction {
	d.mu.Lock()
	out := make([]*zkpool.ZKTransaction, 0, len(d.mempool))
	for _, tx := range d.mempool {
		out = append(out, tx)
	}
	d.mu.Unlock()
	return sortAndCapBlockTxs(out, d.cfg.MaxBlockTxs)
}

func (d *Daemon) pruneMempool(b *zkpool.ZKBlock) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, tx := range b.Txs {
		if tx == nil {
			continue
		}
		id := pqcrypto.Hash(tx.SigHash())
		delete(d.mempool, id)
		if _, exists := d.recentTxs[id]; !exists {
			if len(d.recentTxOrder) >= maxRecentTxCache {
				evict := d.recentTxOrder[0]
				d.recentTxOrder = d.recentTxOrder[1:]
				delete(d.recentTxs, evict)
			}
			d.recentTxs[id] = tx
			d.recentTxOrder = append(d.recentTxOrder, id)
		}
	}
}

func (d *Daemon) attachPreTipAuxLocked(st *storage.DiskState) {
	if st == nil || st.Pool == nil || d.preTipAux == nil || d.preTipAuxHeight != st.Pool.Height {
		return
	}
	if raw, err := json.Marshal(d.preTipAux); err == nil {
		st.PreTipAuxJSON = raw
		st.PreTipAuxHeight = d.preTipAuxHeight
	}
}

func (d *Daemon) saveCheckpointLocked() {
	d.persistMu.Lock()
	defer d.persistMu.Unlock()
	st := &storage.DiskState{
		Pool:          d.pool.Snapshot(),
		Runtime:       d.host.ActiveRuntime(),
		Vaults:        d.vaults.Snapshot(),
		Staking:       d.staking.Snapshot(),
		Swaps:         d.swaps.Snapshot(),
		Directory:     d.directory.Snapshot(),
		Oracle:        d.oracle.Snapshot(),
		Subscriptions: d.subscriptions.Snapshot(),
	}
	d.attachPreTipAuxLocked(st)
	if err := d.store.SaveCheckpoint(st); err != nil {
		log.Printf("[pqpayd] WARN: failed to save binary checkpoint: %v", err)
		return
	}
	d.hasCheckpoint = true
	d.lastCheckpointHeight = st.Pool.Height
}

// persistLocked persists non-pool metadata mutations (vaults, staking, swaps, directory, oracle, subscriptions, runtime)
// as an O(1) ~3 KB SHA3-framed WAL record instead of rewriting the full shielded output tree.
func (d *Daemon) persistLocked() {
	d.persistMu.Lock()
	defer d.persistMu.Unlock()
	if !d.hasCheckpoint {
		st := &storage.DiskState{
			Pool:          d.pool.Snapshot(),
			Runtime:       d.host.ActiveRuntime(),
			Vaults:        d.vaults.Snapshot(),
			Staking:       d.staking.Snapshot(),
			Swaps:         d.swaps.Snapshot(),
			Directory:     d.directory.Snapshot(),
			Oracle:        d.oracle.Snapshot(),
			Subscriptions: d.subscriptions.Snapshot(),
		}
		d.attachPreTipAuxLocked(st)
		if err := d.store.SaveCheckpoint(st); err != nil {
			log.Printf("[pqpayd] WARN: failed to write initial checkpoint: %v", err)
			return
		}
		d.hasCheckpoint = true
		d.lastCheckpointHeight = st.Pool.Height
		st = nil
		if d.pool != nil && d.pool.DiskKVStats().Enabled {
			debug.FreeOSMemory()
		}
		return
	}
	meta := &storage.MetaState{
		Height:        d.pool.Height(),
		Runtime:       d.host.ActiveRuntime(),
		Vaults:        d.vaults.Snapshot(),
		Staking:       d.staking.Snapshot(),
		Swaps:         d.swaps.Snapshot(),
		Directory:     d.directory.Snapshot(),
		Oracle:        d.oracle.Snapshot(),
		Subscriptions: d.subscriptions.Snapshot(),
	}
	if err := d.store.AppendMeta(meta); err != nil {
		log.Printf("[pqpayd] WARN: failed to append metadata WAL record: %v", err)
	}
}

// persistBlock appends a single finalized block to blocks.wal in O(1) disk I/O (~3 KB),
// compacting into a fresh binary checkpoint every DefaultCheckpointInterval blocks.
func (d *Daemon) persistBlock(b *zkpool.ZKBlock) {
	if b == nil {
		return
	}
	d.persistMu.Lock()
	defer d.persistMu.Unlock()
	if d.hasCheckpoint && b.Height <= d.lastCheckpointHeight {
		return
	}
	if !d.hasCheckpoint || b.Height >= d.lastCheckpointHeight+storage.DefaultCheckpointInterval {
		st := &storage.DiskState{
			Pool:          d.pool.Snapshot(),
			Runtime:       d.host.ActiveRuntime(),
			Vaults:        d.vaults.Snapshot(),
			Staking:       d.staking.Snapshot(),
			Swaps:         d.swaps.Snapshot(),
			Directory:     d.directory.Snapshot(),
			Oracle:        d.oracle.Snapshot(),
			Subscriptions: d.subscriptions.Snapshot(),
		}
		d.attachPreTipAuxLocked(st)
		if err := d.store.SaveCheckpoint(st); err != nil {
			log.Printf("[pqpayd] WARN: failed to compact binary checkpoint at #%d: %v", b.Height, err)
			if !d.hasCheckpoint {
				return
			}
			// Fall back to appending block b to blocks.wal so committed state is not lost on restart (R8-P1-2).
		} else {
			d.hasCheckpoint = true
			d.lastCheckpointHeight = st.Pool.Height
			st = nil
			if d.pool != nil && d.pool.DiskKVStats().Enabled {
				debug.FreeOSMemory()
			}
			return
		}
	}
	toWrite := b
	if !d.cfg.ArchiveProofs && len(b.Txs) > 0 {
		pruned, saved := zkpool.PruneBlockWitnesses(b)
		if saved > 0 {
			toWrite = pruned
			d.pool.RecordWitnessPruned(saved)
		}
	}
	if err := d.store.AppendBlock(toWrite); err != nil {
		log.Printf("[pqpayd] WARN: failed to append block #%d to WAL: %v", b.Height, err)
	}
}

func (d *Daemon) maybeAutoVoteOracle(height uint64) {
	if d.cfg.OraclePriceMicroUSD == 0 || d.oracle == nil {
		return
	}
	weights := d.activeOracleWeights()
	selfID := d.ValidatorID()
	if len(weights) > 0 && weights[selfID] == 0 {
		return
	}
	ep := d.oracle.EpochForHeight(height)
	d.mu.Lock()
	if ep <= d.lastOracleVoteEpoch {
		d.mu.Unlock()
		return
	}
	d.lastOracleVoteEpoch = ep
	d.mu.Unlock()

	vote, err := oracle.SignPriceVote(d.identity, ep, d.cfg.OraclePriceMicroUSD)
	if err != nil {
		return
	}
	op, err := oracle.EncodeStateOp(vote)
	if err != nil {
		return
	}
	if d.admitStateOp(op) && d.net != nil {
		_ = d.net.BroadcastStateOp(op)
	}
}

func (d *Daemon) applyPostCommitAuxForBlock(b *zkpool.ZKBlock) (oracleClosed bool, oracleTWAP uint64, rosterChanged bool, activeWeights map[pqcrypto.Hash]uint64) {
	if act, err := d.gov.OnBlockFinalized(b.Height); err == nil && act != nil {
		d.pool.SetPolicy(act.Policy)
		log.Printf("[pqpayd] FORKLESS UPGRADE ACTIVATED at height #%d -> v%d (%s) MinFee=%d",
			b.Height, act.Version, act.Name, act.MinTxFee)
	}
	d.applyBlockStateOps(b)
	if d.oracle != nil {
		oracleClosed, oracleTWAP = d.oracle.OnBlockFinalized(b.Height, d.activeOracleWeights())
	}
	if d.staking != nil {
		if b.ValidatorPay > 0 {
			signers := make([]pqcrypto.Hash, 0, len(b.QuorumCert))
			for _, v := range b.QuorumCert {
				if v != nil && !v.VoterID.IsZero() {
					signers = append(signers, v.VoterID)
				}
			}
			d.staking.AccrueBlockReward(signers, b.ValidatorPay)
			_, _ = d.staking.AccrueGenesisAutoBond(b.ProposerPKHash, b.ValidatorPay)
		}
		rosterChanged, activeWeights = d.staking.AdvanceEpochWeights(b.Height)
	}
	return oracleClosed, oracleTWAP, rosterChanged, activeWeights
}

func (d *Daemon) onBlockCommitted(b *zkpool.ZKBlock) {
	d.pruneMempool(b)
	d.pruneStateOps(b)
	if d.pool.StrictChainID() || !b.AppStateRoot.IsZero() {
		preAux, _ := d.captureAuxSnapshot(false)
		d.persistMu.Lock()
		d.preTipAux = preAux
		d.preTipAuxHeight = b.Height
		d.persistMu.Unlock()
	}
	closed, twap, changed, activeWeights := d.applyPostCommitAuxForBlock(b)
	if closed {
		newBase := d.BaseMinTxFee()
		if d.feeMarket != nil {
			d.feeMarket.SyncBaseFloor(newBase)
		}
		log.Printf("[pqpayd] ORACLE EPOCH FINALIZED at height #%d | TWAP=%s | AutoBaseFee=%s | stale_frozen=%v",
			b.Height, oracle.FormatMicroUSD(twap), monetary.FormatQTP(newBase), d.oracle.IsStaleFrozen())
	}
	if d.feeMarket != nil {
		d.feeMarket.ObserveBlock(len(b.Txs), d.BaseMinTxFee())
	}
	if d.staking != nil {
		epochBlocks := d.staking.Policy().EpochBlocks
		if d.bft.enabled() && (changed || (b.Height > 0 && epochBlocks > 0 && b.Height%epochBlocks == 0)) {
			d.bft.UpdateWeightedRoster(activeWeights)
			d.ensureBFTLoopRunning()
			if changed {
				log.Printf("[pqpayd] STAKING EPOCH BOUNDARY at height #%d -> stake-weighted BFT roster updated to %d active validators (totalStake=%s)",
					b.Height, len(activeWeights), monetary.FormatQTP(d.staking.TotalActiveStake()))
			}
		}
	}
	d.persistBlock(b)
	d.publishBlockEvent(b)
	d.maybeAutoVoteOracle(b.Height)
}

func (d *Daemon) handleRemoteBlock(b *zkpool.ZKBlock) (bool, bool) {
	if b == nil {
		return false, false
	}
	d.syncMu.Lock()
	defer d.syncMu.Unlock()

	cur := d.pool.Height()
	if b.Height <= cur {
		return true, false
	}
	if b.Height > cur+1 {
		// Gap detected: ask peers to send missing historical blocks.
		go func(h uint64) { _ = d.net.RequestZKSync(h) }(cur)
		return true, false
	}
	if b.Height == 1 && d.cfg.GenesisTimeUnix > 0 && b.TimestampUnix < d.cfg.GenesisTimeUnix {
		log.Printf("[pqpayd] Rejected premature Genesis Block #1 (ts=%d < genesis_time_unix=%d)", b.TimestampUnix, d.cfg.GenesisTimeUnix)
		return false, false
	}
	if d.bft.enabled() {
		weights, _, _ := d.bft.snapshotWeights()
		if err := zkpool.VerifyWeightedQuorumCertStrict(b, weights, d.pool.StrictChainID()); err != nil {
			log.Printf("[pqpayd] Rejected remote block #%d without valid stake-weighted ML-DSA-65 QuorumCert: %v", b.Height, err)
			return false, false
		}
	}
	if d.pool.StrictChainID() {
		wantAppRoot := d.ComputeAppStateRoot()
		if b.AppStateRoot != wantAppRoot {
			log.Printf("[pqpayd] Rejected remote block #%d: AppStateRoot mismatch got=%s want=%s",
				b.Height, b.AppStateRoot.Short(), wantAppRoot.Short())
			return false, false
		}
	}
	if len(b.StateOps) > 0 || len(b.EscrowReleases) > 0 {
		if err := d.validateBlockStateOps(b); err != nil {
			log.Printf("[pqpayd] Rejected remote block #%d with invalid StateOps/EscrowReleases: %v", b.Height, err)
			return false, false
		}
	}
	if d.cfg.MaxBlockTxs > 0 && len(b.Txs) > d.cfg.MaxBlockTxs {
		log.Printf("[pqpayd] Rejected oversized remote block #%d: %d txs > MaxBlockTxs %d",
			b.Height, len(b.Txs), d.cfg.MaxBlockTxs)
		return false, false
	}
	if err := d.pool.ApplyReplicatedBlock(b); err != nil {
		log.Printf("[pqpayd] Rejected remote block #%d: %v", b.Height, err)
		return false, false
	}
	d.bft.mu.Lock()
	d.bft.resetForHeightLocked(b.Height)
	d.bft.mu.Unlock()
	d.onBlockCommitted(b)
	log.Printf("[pqpayd] Synced remote block #%d | proposer=%s | QC=%d | txs=%d | root=%s",
		b.Height, b.ProposerPKHash.Short(), len(b.QuorumCert), len(b.Txs), b.NewRoot.Short())
	return true, true
}

func (d *Daemon) handleRemoteSyncBatch(blocks []*zkpool.ZKBlock, hasMore bool) {
	if len(blocks) == 0 {
		return
	}
	d.syncMu.Lock()
	appliedBlocks := make([]*zkpool.ZKBlock, 0, len(blocks))
	for _, b := range blocks {
		if b == nil || b.Height <= d.pool.Height() {
			continue
		}
		if b.Height != d.pool.Height()+1 {
			break
		}
		if b.Height == 1 && d.cfg.GenesisTimeUnix > 0 && b.TimestampUnix < d.cfg.GenesisTimeUnix {
			log.Printf("[pqpayd] Rejected premature sync Genesis Block #1 (ts=%d < genesis_time_unix=%d)", b.TimestampUnix, d.cfg.GenesisTimeUnix)
			break
		}
		if d.bft.enabled() {
			weights, _, _ := d.bft.snapshotWeights()
			if err := zkpool.VerifyWeightedQuorumCertStrict(b, weights, d.pool.StrictChainID()); err != nil {
				log.Printf("[pqpayd] Rejected sync block #%d without valid stake-weighted ML-DSA-65 QuorumCert: %v", b.Height, err)
				break
			}
		}
		if d.pool.StrictChainID() {
			wantAppRoot := d.ComputeAppStateRoot()
			if b.AppStateRoot != wantAppRoot {
				log.Printf("[pqpayd] Rejected sync block #%d: AppStateRoot mismatch got=%s want=%s",
					b.Height, b.AppStateRoot.Short(), wantAppRoot.Short())
				break
			}
		}
		if len(b.StateOps) > 0 || len(b.EscrowReleases) > 0 {
			if err := d.validateBlockStateOps(b); err != nil {
				log.Printf("[pqpayd] Rejected sync block #%d with invalid StateOps/EscrowReleases: %v", b.Height, err)
				break
			}
		}
		if d.cfg.MaxBlockTxs > 0 && len(b.Txs) > d.cfg.MaxBlockTxs {
			log.Printf("[pqpayd] Rejected oversized sync block #%d: %d txs > MaxBlockTxs %d",
				b.Height, len(b.Txs), d.cfg.MaxBlockTxs)
			break
		}
		if err := d.pool.ApplyReplicatedBlock(b); err != nil {
			log.Printf("[pqpayd] Rejected sync block #%d: %v", b.Height, err)
			break
		}
		d.pruneMempool(b)
		d.pruneStateOps(b)
		if d.pool.StrictChainID() || !b.AppStateRoot.IsZero() {
			preAux, _ := d.captureAuxSnapshot(false)
			d.persistMu.Lock()
			d.preTipAux = preAux
			d.preTipAuxHeight = b.Height
			d.persistMu.Unlock()
		}
		closed, _, changed, activeWeights := d.applyPostCommitAuxForBlock(b)
		if closed && d.feeMarket != nil {
			d.feeMarket.SyncBaseFloor(d.BaseMinTxFee())
		}
		if d.feeMarket != nil {
			d.feeMarket.ObserveBlock(len(b.Txs), d.BaseMinTxFee())
		}
		if d.staking != nil {
			epochBlocks := d.staking.Policy().EpochBlocks
			if d.bft.enabled() && (changed || (b.Height > 0 && epochBlocks > 0 && b.Height%epochBlocks == 0)) {
				d.bft.UpdateWeightedRoster(activeWeights)
				d.ensureBFTLoopRunning()
			}
		}
		appliedBlocks = append(appliedBlocks, b)
	}
	applied := len(appliedBlocks)
	newHeight := d.pool.Height()
	newRoot := d.pool.Root()
	var tipEvent *sseBlockEvent
	if applied > 0 {
		for _, ab := range appliedBlocks {
			d.persistBlock(ab)
			if d.net != nil {
				d.net.MarkBlockSeen(ab.HeaderDigest())
			}
		}
		tipEvent = d.prepareBlockEventLocked(appliedBlocks[len(appliedBlocks)-1])
		d.bft.mu.Lock()
		d.bft.resetForHeightLocked(newHeight)
		d.bft.mu.Unlock()
		log.Printf("[pqpayd] Synced batch of %d blocks -> Height #%d | root=%s | more=%v",
			applied, newHeight, newRoot.Short(), hasMore)
	}
	d.syncMu.Unlock()

	if tipEvent != nil {
		d.emitBlockEvent(tipEvent)
	}
	if applied > 0 {
		d.maybeAutoVoteOracle(newHeight)
	}
	if applied > 0 && hasMore {
		go func(h uint64) { _ = d.net.RequestZKSync(h) }(newHeight)
	}
}

type poolAuxSnapshot struct {
	PreTipAux     bool                     `json:"pre_tip_aux,omitempty"`
	Runtime       *pqruntime.RuntimeBundle `json:"runtime,omitempty"`
	Vaults        *vault.Snapshot          `json:"vaults,omitempty"`
	Staking       *staking.Snapshot        `json:"staking,omitempty"`
	Swaps         *swap.Snapshot           `json:"swaps,omitempty"`
	Directory     *directory.Snapshot      `json:"directory,omitempty"`
	Oracle        *oracle.Snapshot         `json:"oracle,omitempty"`
	Subscriptions *subscription.Snapshot   `json:"subscriptions,omitempty"`
}

func (d *Daemon) buildFullPoolSnapshot() *zkpool.PoolSnapshot {
	d.syncMu.Lock()
	defer d.syncMu.Unlock()
	d.persistMu.Lock()
	defer d.persistMu.Unlock()
	snap := d.pool.Snapshot()
	if snap == nil {
		return nil
	}
	var aux poolAuxSnapshot
	curRT := d.host.ActiveRuntime()
	if d.preTipAux != nil && d.preTipAuxHeight == snap.Height {
		// If a governance runtime upgrade activated on exact tip.Height, PreTipAux omits the
		// pending proposal that produced curRT. On strict chains, defer serving a snapshot
		// until tip.Height+1 commits curRT into AppStateRoot; on non-strict chains, serve
		// post-tip aux directly.
		upgradeActivatedAtTip := d.preTipAux.Runtime != nil && curRT != nil && d.preTipAux.Runtime.Version != curRT.Version
		if upgradeActivatedAtTip {
			if d.pool.StrictChainID() {
				return nil
			}
			aux = poolAuxSnapshot{
				Runtime:       curRT,
				Vaults:        d.vaults.Snapshot(),
				Staking:       d.staking.Snapshot(),
				Swaps:         d.swaps.Snapshot(),
				Directory:     d.directory.Snapshot(),
				Oracle:        d.oracle.Snapshot(),
				Subscriptions: d.subscriptions.Snapshot(),
			}
		} else {
			aux = *d.preTipAux
			aux.PreTipAux = true
			if d.vaults != nil {
				aux.Vaults = d.vaults.Snapshot()
			}
		}
	} else {
		aux = poolAuxSnapshot{
			Runtime:       curRT,
			Vaults:        d.vaults.Snapshot(),
			Staking:       d.staking.Snapshot(),
			Swaps:         d.swaps.Snapshot(),
			Directory:     d.directory.Snapshot(),
			Oracle:        d.oracle.Snapshot(),
			Subscriptions: d.subscriptions.Snapshot(),
		}
		if d.pool.StrictChainID() && snap.Height > 0 && len(snap.RecentBlocks) > 0 {
			tip := snap.RecentBlocks[len(snap.RecentBlocks)-1]
			if tip != nil && !tip.AppStateRoot.IsZero() && computeAppStateRootFromAux(&aux) != tip.AppStateRoot {
				return nil
			}
		}
	}
	if raw, err := json.Marshal(&aux); err == nil {
		snap.AuxStateJSON = raw
	}
	return snap
}

func (d *Daemon) ensureBFTLoopRunning() {
	if d.ctx == nil || d.ctx.Err() != nil || d.bft == nil || !d.bft.enabled() {
		return
	}
	d.bft.mu.Lock()
	inRoster := d.bft.selfInRoster
	d.bft.mu.Unlock()
	if !inRoster {
		return
	}
	if d.bftLoopStarted.CompareAndSwap(false, true) {
		log.Printf("[pqpayd] Starting Multi-Validator BFT consensus loop (ValidatorID=%s)", d.bft.selfID.Hex())
		d.wg.Add(1)
		go d.bftLoop(d.ctx)
	}
}

func (d *Daemon) handleRemoteSnapshot(snap *zkpool.PoolSnapshot) {
	if snap == nil {
		return
	}
	d.syncMu.Lock()

	if !d.bft.enabled() {
		log.Printf("[pqpayd] Rejected remote state snapshot #%d: BFT trusted validator set not configured", snap.Height)
		d.syncMu.Unlock()
		return
	}
	trustedWeights, _, _ := d.bft.snapshotWeights()
	if len(trustedWeights) == 0 {
		log.Printf("[pqpayd] Rejected remote state snapshot #%d: empty trusted validator weights", snap.Height)
		d.syncMu.Unlock()
		return
	}
	if snap.Height <= d.pool.Height() {
		d.syncMu.Unlock()
		return
	}
	if len(snap.RecentBlocks) == 0 {
		log.Printf("[pqpayd] Rejected remote state snapshot #%d: missing recent tip block", snap.Height)
		d.syncMu.Unlock()
		return
	}
	tip := snap.RecentBlocks[len(snap.RecentBlocks)-1]

	// Pre-validate and authenticate ALL auxiliary state BEFORE mutating d.pool so a bad
	// AuxStateJSON or unverified staking/runtime bundle never leaves d.pool out of sync.
	var aux *poolAuxSnapshot
	var normalizedRuntime *pqruntime.RuntimeBundle
	if len(snap.AuxStateJSON) > 0 {
		var decoded poolAuxSnapshot
		if err := json.Unmarshal(snap.AuxStateJSON, &decoded); err != nil {
			log.Printf("[pqpayd] Rejected remote state snapshot #%d: invalid aux_state_json: %v", snap.Height, err)
			d.syncMu.Unlock()
			return
		}
		if d.pool.StrictChainID() || (tip != nil && !tip.AppStateRoot.IsZero()) {
			if tip == nil || tip.AppStateRoot.IsZero() {
				log.Printf("[pqpayd] Rejected remote state snapshot #%d: strict chain requires QC-signed tip AppStateRoot", snap.Height)
				d.syncMu.Unlock()
				return
			}
			gotAppRoot := computeAppStateRootFromAux(&decoded)
			if gotAppRoot != tip.AppStateRoot {
				log.Printf("[pqpayd] Rejected remote state snapshot #%d: AuxStateJSON AppStateRoot mismatch got=%s want=%s",
					snap.Height, gotAppRoot.Short(), tip.AppStateRoot.Short())
				d.syncMu.Unlock()
				return
			}
		}
		if decoded.Staking != nil && d.staking != nil {
			if err := d.verifySnapshotAuxStaking(snap, decoded.Staking, trustedWeights); err != nil {
				log.Printf("[pqpayd] REJECTED snapshot #%d unverified staking/BFT aux state (pool untouched): %v", snap.Height, err)
				d.syncMu.Unlock()
				return
			}
		}
		if decoded.Runtime != nil {
			if decoded.Runtime.Policy.MaxSupply == 0 || decoded.Runtime.Policy.MaxSupply > monetary.DefaultMaxSupply {
				log.Printf("[pqpayd] REJECTED snapshot #%d runtime policy (pool untouched): MaxSupply=%d exceeds 21M cap", snap.Height, decoded.Runtime.Policy.MaxSupply)
				d.syncMu.Unlock()
				return
			}
			mr := decoded.Runtime.Clone()
			if mr.Crypto.ActiveSTARKVersion < 6 {
				mr.Crypto.ActiveSTARKVersion = 6
			}
			if mr.Policy.RewardBatchEpochBlocks == 0 && d.cfg.Policy.RewardBatchEpochBlocks > 1 {
				mr.Policy.RewardBatchEpochBlocks = d.cfg.Policy.RewardBatchEpochBlocks
				mr.Policy.RewardBatchActivationHeight = d.cfg.Policy.RewardBatchActivationHeight
			}
			if d.host != nil {
				if _, err := pqruntime.NewHost(pqruntime.DefaultConstitution(d.cfg.TimelockBlks), mr); err != nil {
					log.Printf("[pqpayd] REJECTED snapshot #%d runtime bundle (pool untouched): %v", snap.Height, err)
					d.syncMu.Unlock()
					return
				}
			}
			normalizedRuntime = mr
		}
		aux = &decoded
	} else if d.pool.StrictChainID() || (tip != nil && !tip.AppStateRoot.IsZero()) {
		log.Printf("[pqpayd] Rejected remote state snapshot #%d: missing aux_state_json required to verify AppStateRoot", snap.Height)
		d.syncMu.Unlock()
		return
	}

	d.snapshotApplying.Store(true)
	if err := d.pool.ReplaceFromSnapshot(snap, trustedWeights); err != nil {
		d.snapshotApplying.Store(false)
		log.Printf("[pqpayd] Rejected remote state snapshot #%d: %v", snap.Height, err)
		d.syncMu.Unlock()
		return
	}
	if d.net != nil {
		for _, rb := range snap.RecentBlocks {
			if rb != nil {
				d.net.MarkBlockSeen(rb.HeaderDigest())
			}
		}
	}
	if aux != nil {
		if aux.Staking != nil && d.staking != nil {
			if err := d.staking.ReplaceFromSnapshot(aux.Staking); err != nil {
				log.Printf("[pqpayd] WARN: failed to apply verified snapshot staking state #%d: %v", snap.Height, err)
			}
		}
		if aux.Directory != nil && d.directory != nil {
			if err := d.directory.ReplaceFromSnapshot(aux.Directory); err != nil {
				log.Printf("[pqpayd] WARN: failed to apply snapshot directory state #%d: %v", snap.Height, err)
			}
		}
		if aux.Oracle != nil && d.oracle != nil {
			d.oracle.ReplaceFromSnapshot(aux.Oracle)
			if d.feeMarket != nil {
				d.feeMarket.SyncBaseFloor(d.BaseMinTxFee())
			}
		}
		if aux.Subscriptions != nil && d.subscriptions != nil {
			d.subscriptions.ReplaceFromSnapshot(aux.Subscriptions)
		}
		if aux.Swaps != nil && d.swaps != nil {
			d.swaps.ReplaceFromSnapshot(aux.Swaps)
		}
		if aux.Vaults != nil && d.vaults != nil {
			d.vaults.ReplaceFromSnapshot(aux.Vaults)
		}
		if normalizedRuntime != nil {
			if d.host != nil {
				if err := d.host.RestoreActiveRuntime(normalizedRuntime); err != nil {
					log.Printf("[pqpayd] WARN: failed to apply verified snapshot runtime bundle #%d: %v", snap.Height, err)
				} else {
					d.pool.SetPolicy(normalizedRuntime.Policy)
					if d.feeMarket != nil {
						d.feeMarket.SyncBaseFloor(d.BaseMinTxFee())
					}
				}
			} else {
				d.pool.SetPolicy(normalizedRuntime.Policy)
			}
		}
		if aux.PreTipAux && tip != nil {
			preCopy := *aux
			d.persistMu.Lock()
			d.preTipAux = &preCopy
			d.preTipAuxHeight = tip.Height
			d.persistMu.Unlock()
			closed, _, _, _ := d.applyPostCommitAuxForBlock(tip)
			if closed && d.feeMarket != nil {
				d.feeMarket.SyncBaseFloor(d.BaseMinTxFee())
			}
		}
		if d.staking != nil && d.bft.enabled() {
			if activeWeights := d.staking.ActiveWeights(); len(activeWeights) > 0 {
				d.bft.UpdateWeightedRoster(activeWeights)
				d.ensureBFTLoopRunning()
			}
		}
	} else {
		log.Printf("[pqpayd] WARN: peer sent legacy pool-only snapshot #%d without aux_state_json (staking/directory state unchanged)", snap.Height)
	}
	d.saveCheckpointLocked()
	newHeight := d.pool.Height()
	d.bft.mu.Lock()
	d.bft.resetForHeightLocked(newHeight)
	activeVals := len(d.bft.roster)
	d.bft.mu.Unlock()
	rootShort := d.pool.Root().Short()
	d.snapshotApplying.Store(false)
	d.syncMu.Unlock()

	log.Printf("[pqpayd] Fast-synced verified state snapshot -> Height #%d | outputs=%d | active_vals=%d | root=%s",
		newHeight, len(snap.Outputs), activeVals, rootShort)
	if d.net != nil {
		go func(h uint64) { _ = d.net.RequestZKSync(h) }(newHeight)
	}
}

func (d *Daemon) verifySnapshotAuxStaking(
	snap *zkpool.PoolSnapshot,
	stSnap *staking.Snapshot,
	trustedWeights map[pqcrypto.Hash]uint64,
) error {
	if stSnap == nil {
		return errors.New("nil staking snapshot")
	}
	if len(trustedWeights) == 0 {
		return errors.New("empty trusted validator weights")
	}
	var maxTrustedStake uint64
	for _, w := range trustedWeights {
		if w > maxTrustedStake {
			maxTrustedStake = w
		}
	}

	byID := make(map[pqcrypto.Hash]*staking.ValidatorRecord, len(stSnap.Validators))
	hasUntrustedActive := false
	for _, rec := range stSnap.Validators {
		if rec == nil || rec.ValidatorID.IsZero() {
			continue
		}
		byID[rec.ValidatorID] = rec
		if rec.Status == staking.StatusActive {
			if _, isTrusted := trustedWeights[rec.ValidatorID]; !isTrusted {
				hasUntrustedActive = true
			}
		}
	}

	var qcProposers map[pqcrypto.Hash]struct{}
	if hasUntrustedActive {
		qcProposers = make(map[pqcrypto.Hash]struct{}, len(trustedWeights)+2)
		for _, b := range snap.RecentBlocks {
			if b == nil || b.ProposerSig == nil {
				continue
			}
			hd := b.HeaderDigest()
			if err := pqcrypto.VerifyMessage(b.ProposerSig, pqcrypto.CtxBlockPropose, hd[:]); err != nil {
				continue
			}
			if pqcrypto.PubKeyHash(b.ProposerSig) != b.ProposerPKHash {
				continue
			}
			if err := zkpool.VerifySnapshotTipWeightedQCStrict(b, trustedWeights, d.pool.StrictChainID()); err == nil {
				qcProposers[b.ProposerPKHash] = struct{}{}
			}
		}
	}

	// Ensure every locally trusted validator remains present and un-evicted unless genuinely slashed.
	for tid, tw := range trustedWeights {
		rec, ok := byID[tid]
		if !ok || rec.Status != staking.StatusActive {
			return fmt.Errorf("snapshot aux staking omits or deactivates trusted validator %s", tid.Short())
		}
		if !rec.BondVerified && rec.StakeAtomic > tw {
			return fmt.Errorf("snapshot aux staking inflates unbonded trusted validator %s stake (%d > %d)",
				tid.Short(), rec.StakeAtomic, tw)
		}
	}

	requireBond := d.staking != nil && d.staking.Policy().RequireOnChainBond
	for _, rec := range stSnap.Validators {
		if rec == nil || rec.ValidatorID.IsZero() || rec.Status != staking.StatusActive {
			continue
		}
		if rec.StakeAtomic == 0 {
			return fmt.Errorf("snapshot aux staking has zero-stake active validator %s", rec.ValidatorID.Short())
		}
		if _, isTrusted := trustedWeights[rec.ValidatorID]; isTrusted {
			continue
		}
		// Non-genesis / non-trusted entrants must be proven in-roster by at least one block
		// proposed by that validator and signed by >= 2/3 of trustedWeights.
		if _, confirmed := qcProposers[rec.ValidatorID]; !confirmed {
			return fmt.Errorf("snapshot aux staking promotes unattested active validator %s without trusted QC block",
				rec.ValidatorID.Short())
		}
		if requireBond && (!rec.BondVerified || rec.BondTxHash.IsZero()) {
			return fmt.Errorf("snapshot aux staking promotes unbonded active validator %s when on-chain bond is required",
				rec.ValidatorID.Short())
		}
		if !rec.BondVerified && maxTrustedStake > 0 && rec.StakeAtomic > maxTrustedStake {
			return fmt.Errorf("snapshot aux staking grants unbonded validator %s excessive weight (%d > %d)",
				rec.ValidatorID.Short(), rec.StakeAtomic, maxTrustedStake)
		}
	}
	return nil
}

// SubmitRawZKTransaction validates a client-proved (cold wallet) Goldilocks zk-STARK
// transaction and gossips it across the PQ TLS 1.3 mesh via Dandelion++.
func (d *Daemon) SubmitRawZKTransaction(tx *zkpool.ZKTransaction) error {
	if tx == nil {
		return errors.New("nil transaction")
	}
	minFee := d.EffectiveMinFee()
	if tx.Fee < minFee {
		return fmt.Errorf("fee %d below active minimum %d", tx.Fee, minFee)
	}
	id := pqcrypto.Hash(tx.SigHash())
	d.mu.Lock()
	if _, exists := d.mempool[id]; exists {
		d.mu.Unlock()
		return nil
	}
	d.mu.Unlock()
	if err := d.pool.VerifyZKTransaction(tx); err != nil {
		return fmt.Errorf("zk-STARK verification failed: %w", err)
	}
	d.mu.Lock()
	admitted := d.insertMempoolWithPriorityLocked(id, tx)
	d.mu.Unlock()
	if !admitted {
		return errors.New("mempool full: increase transaction fee to prioritize")
	}
	_ = d.net.SubmitZKTxDandelion(tx)
	d.publishMempoolTxEvent(tx)
	d.wakeBFT()
	return nil
}

// ProduceBlockNow immediately produces, broadcasts, and persists one block (used by validator loop & tests).
func (d *Daemon) ProduceBlockNow() (*zkpool.ZKBlock, error) {
	d.syncMu.Lock()
	if d.pool.Height() == 0 && d.cfg.GenesisTimeUnix > 0 && time.Now().Unix() < d.cfg.GenesisTimeUnix {
		d.syncMu.Unlock()
		return nil, fmt.Errorf("genesis fair-launch gate active until UTC unix %d", d.cfg.GenesisTimeUnix)
	}
	pending := d.drainMempool()
	validTxs := d.pool.FilterValidCandidates(pending)
	pendingOps := d.drainStateOps()
	validOps, releases := d.planBlockStateOpsAndEscrowReleases(d.pool.Height()+1, d.pool.Root(), validTxs, pendingOps)
	d.pool.SetAppStateRoot(d.ComputeAppStateRoot())
	blk, err := d.pool.ProduceBlockWithOpsAndReleases(d.identity, d.rewardAddr, validTxs, validOps, releases)
	if err != nil {
		d.syncMu.Unlock()
		return nil, err
	}
	if d.bft != nil && d.bft.enabled() {
		d.bft.mu.Lock()
		selfW := d.bft.weights[d.bft.selfID]
		qStake := d.bft.quorumStake
		d.bft.mu.Unlock()
		if selfW > 0 && selfW >= qStake {
			if vote, verr := zkpool.SignZKVote(d.identity, blk.Height, blk.Round, blk.HeaderDigest()); verr == nil {
				blk.QuorumCert = []*zkpool.ZKVote{vote}
			}
		}
	}
	d.onBlockCommitted(blk)
	d.syncMu.Unlock()
	_ = d.net.BroadcastZKBlock(blk)
	return blk, nil
}

// SendPrivatePayment builds a Phase 2 Goldilocks zk-STARK transfer from the node wallet,
// admits it locally, and diffuses it via Dandelion++ over PQ TLS 1.3.
func (d *Daemon) SendPrivatePayment(toEncoded string, amountAtomic uint64, memo []byte) (*zkpool.ZKTransaction, time.Duration, error) {
	recipient, err := zkpool.ParseZKAddress(toEncoded)
	if err != nil {
		return nil, 0, err
	}
	fee := d.EffectiveMinFee()
	_, _ = d.wallet.Scan(d.pool)
	t0 := time.Now()
	tx, err := d.wallet.CreateZKPayment(d.pool, recipient, amountAtomic, fee, memo)
	if err != nil {
		return nil, 0, err
	}
	proveDur := time.Since(t0)

	if !d.admitZKTx(tx) {
		return nil, proveDur, errors.New("transaction failed local STARK admission")
	}
	_ = d.net.SubmitZKTxDandelion(tx)
	return tx, proveDur, nil
}

// SubmitUpgradeProposal snapshots the current Poseidon Merkle tree and opens a governance proposal
// so voters can prove inclusion against SnapshotRoot even after subsequent blocks finalize.
func (d *Daemon) SubmitUpgradeProposal(title string, tier governance.ProposalTier, bundle *pqruntime.RuntimeBundle) (*governance.Proposal, error) {
	snapTree, snapRoot := d.pool.SnapshotTree()
	if snapTree.Size() == 0 {
		return nil, errors.New("cannot open governance snapshot before first block mints notes")
	}
	prop, err := d.gov.SubmitProposal(title, tier, snapRoot, d.pool.Height(), bundle)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	d.proposalTrees[prop.ID] = snapTree
	d.mu.Unlock()
	return prop, nil
}

// CastPrivateVote generates a Phase 3 ZK-STARK quadratic ballot against the proposal's exact
// historical SnapshotRoot using the wallet's largest note that existed at snapshot time.
func (d *Daemon) CastPrivateVote(proposalID uint64, choice stark.VoteChoice) (*stark.VoteProof, time.Duration, error) {
	_, _ = d.wallet.Scan(d.pool)
	notes := d.wallet.UnspentNotes()
	if len(notes) == 0 {
		return nil, 0, errors.New("no unspent shielded notes available to vote")
	}
	prop, ok := d.gov.GetProposal(proposalID)
	if !ok {
		return nil, 0, fmt.Errorf("unknown proposal %d", proposalID)
	}

	d.mu.Lock()
	snapTree := d.proposalTrees[proposalID]
	d.mu.Unlock()
	if snapTree == nil {
		return nil, 0, errors.New("historical snapshot tree unavailable for this proposal")
	}

	// Pick the largest unspent note that existed at or before the snapshot height.
	var best *zkpool.ZKNote
	for _, n := range notes {
		if n.LeafIndex < snapTree.Size() && (best == nil || n.Value > best.Value) {
			best = n
		}
	}
	if best == nil {
		return nil, 0, errors.New("no eligible notes existed at the proposal snapshot block")
	}
	path, err := snapTree.Path(best.LeafIndex)
	if err != nil {
		return nil, 0, err
	}
	if path.Root != prop.SnapshotRoot {
		return nil, 0, errors.New("snapshot tree root mismatch")
	}
	weight := stark.MaxQuadraticWeightFor(best.Value)
	t0 := time.Now()
	ballot, err := stark.ProveQuadraticVote(stark.VoteWitness{
		SpendKey:   d.wallet.SpendKey(),
		Value:      best.Value,
		Blinding:   best.Blinding,
		MerklePath: path,
	}, proposalID, choice, weight)
	if err != nil {
		return nil, 0, err
	}
	proveDur := time.Since(t0)
	if err := d.gov.CastZKVote(ballot, d.pool.Height()); err != nil {
		return nil, proveDur, err
	}
	return ballot, proveDur, nil
}

func (d *Daemon) peerSyncLoop(ctx context.Context) {
	defer d.wg.Done()
	dialAll := func() {
		connected := make(map[string]struct{})
		for _, a := range d.net.PeerAddrs() {
			connected[a] = struct{}{}
		}
		for _, addr := range d.cfg.Peers {
			if addr == "" || addr == d.net.Addr() {
				continue
			}
			if _, ok := connected[addr]; ok {
				continue
			}
			if err := d.net.Connect(addr); err == nil {
				log.Printf("[pqpayd] Connected to PQ TLS 1.3 peer %s", addr)
			}
		}
		if d.net.PeerCount() > 0 {
			_ = d.net.RequestZKSync(d.pool.Height())
		}
	}

	dialAll()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			dialAll()
		}
	}
}

func (d *Daemon) validatorLoop(ctx context.Context) {
	defer d.wg.Done()
	ticker := time.NewTicker(d.cfg.BlockInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if d.pool.Height() == 0 && d.cfg.GenesisTimeUnix > 0 && time.Now().Unix() < d.cfg.GenesisTimeUnix {
				continue
			}
			blk, err := d.ProduceBlockNow()
			if err != nil {
				log.Printf("[pqpayd] WARN: block production error: %v", err)
				continue
			}
			log.Printf("[pqpayd] Finalized Block #%d | txs=%d | val=%s | founder=%s | root=%s",
				blk.Height, len(blk.Txs),
				monetary.FormatQTP(blk.ValidatorPay),
				monetary.FormatQTP(blk.FounderPay),
				blk.NewRoot.Short())
		}
	}
}

// Stop gracefully flushes final state to disk and shuts down RPC & P2P listeners.
func (d *Daemon) Stop() {
	d.stopOnce.Do(func() {
		d.cancel()
		d.wg.Wait()
		if d.httpSrv != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = d.httpSrv.Shutdown(ctx)
			cancel()
		}
		if d.net != nil {
			_ = d.net.Close()
		}
		if d.events != nil {
			d.events.Close()
		}
		if d.bft != nil {
			d.bft.FlushState()
		}
		d.saveCheckpointLocked()
		if d.staking != nil {
			_ = d.staking.CloseDiskStore()
		}
		if d.directory != nil {
			_ = d.directory.CloseDiskStore()
		}
		_ = d.pool.CloseDiskStore()
		_ = d.store.Close()
	})
}

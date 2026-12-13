# QuantaPay (QTP)

**Lightweight, Post-Quantum, Zero-Knowledge Private Digital Cash**

[Website](https://quantapay.org) · [Testnet Guide & Test Cases](https://quantapay.org/testnet.html) · [Web Wallet (WASM)](https://wallet.quantapay.org) · [Wallet Setup Guide](https://quantapay.org/wallet-guide.html) · [Technical Whitepaper v1.5](https://quantapay.org/whitepaper.html) · [Live Testnet Explorer](https://explorer.quantapay.org) · [Audit Scope](audit/SECURITY_AUDIT_SCOPE.md)

QuantaPay (`QTP`) is a zero-dependency Go 1.27 cryptocurrency protocol engineered from the transport socket up to zero-knowledge proofs to resist cryptographically relevant quantum computers (CRQCs) and "harvest-now, decrypt-later" adversaries — while keeping node footprints tiny (DiskKV bounded hot cache) and browser proving sub-second.

> **Public Research Testnet Notice:** QuantaPay is currently an active open research testnet. Testnet `QTP` has zero monetary value. Independent third-party cryptographic and security audits will be completed prior to any mainnet launch.

---

## Protocol Comparison at a Glance

| Property | QuantaPay (`QTP`) | Bitcoin (`BTC`) | Monero (`XMR`) | Zcash (`ZEC`) |
| :--- | :--- | :--- | :--- | :--- |
| **Quantum Resistance** | **100% NIST PQ (`ML-DSA`, `ML-KEM`, Hash STARK v4)** | ECDSA / Schnorr (Shor-vulnerable) | Ed25519 RingCT (Shor-vulnerable) | Elliptic-Curve / Halo2 (Shor-vulnerable) |
| **Default Privacy** | **100% Mandatory Shielded Pool** | Transparent Ledger | Mandatory Ring Sigs | Opt-in Shielded + Transparent |
| **ZK Trusted Setup** | **None** (Pure Hash Goldilocks STARK) | N/A | None (Bulletproofs+) | None on Orchard (Legacy had ceremonies) |
| **Finality & UX** | **~3s HotStuff BFT · ~0.88s WASM · POS / Webhooks / L1 Subs** | ~10–60 min PoW | ~20 min (10 confs) | ~75s–12 min PoW |
| **Supply Cap** | **21,000,000 QTP · 0% Pre-mine (Constitutional)** | 21,000,000 BTC · 0% Pre-mine | Perpetual Tail Emission | 21,000,000 ZEC |
| **Auditability & Agility** | **0 External Go Deps · Python Verifier · Forkless `SLH-DSA`/Hybrid Ready** | C++ · Soft/Hard Forks | C++ + External Libs · Hard Forks | Rust · Network Upgrades |

---

## Key Properties

- **NIST Post-Quantum Cryptography**: Native **ML-DSA-87 / ML-DSA-65** (FIPS 204), **ML-KEM-1024** (FIPS 203), **SHA-3 / SHAKE** (FIPS 202), and hybrid **TLS 1.3 (`X25519MLKEM768` / `SecP384r1MLKEM1024`)** with channel-bound ML-DSA-87 mutual peer authentication.
- **128-Bit Transparent Goldilocks zk-STARK v4 (Zero Trusted Setup, Depth-32 / 4.29B Notes)**: Pure-Go hash-based zk-STARK v4 over the Goldilocks prime field ($p = 2^{64} - 2^{32} + 1$) with $\mathbb{F}_{p^2}$ DEEP-ALI, **4-to-1 FRI folding** ($\rho = 1/4$, **56 queries = 112 bits + 16-bit SHA3-256 PoW = 128-bit PQ soundness**), deduplicated batch Merkle proofs (**82.6 KB** single-tx proof, **~0.88 s** browser WASM proving), **512-tx parallel block execution + `BlockAggAIR` (50.6 KB / 4 txs) + witness pruning**, and an **independent pure-Python stdlib verifier** (`make audit-verify`).
- **Network Untraceability & Zero-Port Tor Validators**: Native pure-Go RFC 1928 **Tor SOCKS5** peering (`--tor-proxy` / `--tor-all`), **P2P keepalive / idle-read circuit recovery**, **bitmap-resumable chunked snapshot sync** (with bounded TTL auto-GC cache), **Dandelion++** stem/fluff transaction routing, per-peer token-bucket DoS shielding with invalid-STARK auto-banning, and 1-byte **ViewTag** 256× fast stealth scanning (`qtpzk1...`).
- **Canonical 3-Second 21M Monetary Constitution & USD-Targeted Auto-Fees**:
  - **21,000,000 QTP** immutable supply cap (`10^8` atomic units per QTP) and **0% Genesis pre-mine**.
  - **Canonical 3s Mainnet Schedule**: `0.24971460 QTP/block` (`24,971,460` atomic, zero rounding dust on 80/20 split), `42,048,000` blocks per exact 4-year halving epoch (1,460 days), ~100-year emission tail across 25 halvings (`--mainnet-monetary`).
  - **Zcash-Style Streaming Founders' Reward (90% / 10% Lifetime Split)**: Across all `21,000,000 QTP`, **90% (`18.9M QTP`)** goes to validators and **10% (`2.1M QTP`)** funds protocol development (Epoch-0 80/20 split → locked permanently to **100% validators / 0% founder** from Epoch 1 / Year 4 onward).
  - **BFT 2/3 TWAP Oracle USD-Targeted Auto-MinTxFee + Zero-Inflation Fee Smoothing Vault**: Active BFT validators reach 2/3 stake-weighted consensus on QTP/USD prices (±25% circuit breakers, stale-feed freeze) to auto-scale `MinTxFee` toward ~$0.005 even if QTP appreciates 100×, paired with EIP-1559 burst fees and a zero-inflation vault (`20%` immediate proposer tip + `80%` smoothed at `0.05%/blk`).
- **HotStuff Linear O(N) ML-DSA-65 BFT, Progressive Staking, DiskKV & Autonomous Upgrades**: Leader-aggregated `O(N)` BFT (`ceil(2S/3)` bonded-stake ML-DSA-65 QC), real Goldilocks zk-STARK `BondTx`, **Day-0 → Day-90 progressive Mainnet validator bond (`250 QTP → 10,000 QTP`)**, **10 QTP delegated staking**, 14-day unbonding (`403,200` blocks), 50% slashing, LSM **DiskKV** + 600-block epoch-batched rewards, Safe Zero-Touch **`pqpay init-validator`** (zero `curl | bash`, local `flock` `0600` key, cold `--reward-addr`, `FROM scratch` Docker), and **`pqpay-visor`** zero-downtime Canary/Rolling upgrades with 60s health auto-rollback.
- **Auto-Hedge Split POS, Viewing-Key Tax Export & Native Zero-Custody L1 Subscriptions**: Email-style `pay@yourdomain.com`, short verifiable QR (`qtp1s` / `@handle`), stateless invoices, **Configurable Auto-Hedge Split POS (`80/20` USDC/EURC + 1.5% max slippage guard + Shift CSV export)**, **Viewing-Key-only Multi-Currency Tax Compliance Export (`pqpay wallet tax-export --currency=USD,EUR,GBP,CHF,JPY --from-leaf=...`)**, read-only Viewing Key (`qtpvk1...`) Turbo Light Scan Server (`pqpay scan-server`) emitting Stripe-compatible **HMAC-SHA3-256** webhooks, and zero-custody USD / `YIELD_FIRST_FALLBACK` / `YIELD_ONLY` L1 subscriptions with 1-click cancel.
- **Unstoppable Cross-Chain `QTP ⇄ XMR / ZEC / ETH / LUSD / DAI / USDC / EURC / USDT / BTC` Atomic Swaps & Two-Sided Maker Bot (Zero CEX, Zero Bridge, Zero KYC)**: Native double-sided private **Monero (XMR)** 2-of-2 split-key Cancel/Refund-Reveal/Punish swaps (`OpEd25519PubCheck`), **Zcash (ZEC)** P2SH `t3...` BIP-199 HTLCs, **NIST SHA-256** (`OpSHA256 = 0x31`) HTLCs, **EIP-1167 per-swap `CREATE2` ephemeral escrows** ([QuantaPayEphemeralEscrow.sol](contracts/evm/QuantaPayEphemeralEscrow.sol)), Bitcoin BIP-199 P2WSH, **One-Tap Quick Swap RFQ**, plus an **ML-DSA-87 signed P2P Swap Orderbook** (`/api/swaps/offers`) and automated two-sided auto-renewing liquidity bot (`pqpay swap maker --side=BOTH --spread-bps=50`, see [Maker & POS Guide](docs/MAKER_AND_POS_GUIDE.md)) — integrated directly inside `wallet.quantapay.org`.
- **Installable Mobile PWA Wallet, Dead-Man's Switch Inheritance Vaults & Testnet Faucet**: 100% client-side Go-WebAssembly wallet ([wallet.quantapay.org](https://wallet.quantapay.org)) packaged as an installable **Mobile PWA** (WASM-hashed deterministic `sw.js`, QR image upload fallback, **5s High-Value Transfer Cooldown Guard**) + single-file air-gapped offline HTML + standalone CLI (`pqpay wallet|faucet|vault|validator|swap`). Features AES-256-GCM local vault encryption (310k PBKDF2), deterministic 24-word phrases, **information-theoretically quantum-safe `M-of-N` GF(256) Shamir Secret Sharing**, **Post-Quantum Family Inheritance (Dead-Man's Switch: 1y/90d) & Cooldown Vaults (`pkg/vault` + `pkg/contracts` VM)** with owner cancel veto, and an opt-in rate-limited **Testnet Faucet** (`POST /api/faucet`).
- **Private Note-Predicate Smart Contracts**: Gas-bounded (`MaxGas = 10,000`) deterministic VM supporting Timelocks, M-of-N ML-DSA Multisig, SHA-3 HTLC Atomic Swaps, 2-of-3 Mediated Escrow, Covenant Vaults, and hard-capped confidential tokens.
- **Bicameral ZK Democracy & Forkless Upgrades**: Chamber 1 private STARK quadratic voting ($w^2 \le v$ against historical snapshot Merkle roots) + Chamber 2 1-person-1-vote ML-DSA-87 Citizen Veto Council, timelocked hot-swappable runtimes, a versioned Crypto-Agility Registry, and hardcoded Constitutional invariants that reject supply-cap violations.

---

## Step-by-Step Wallet Setup & Quantum-Safe Recovery

Full illustrated guide: **[https://quantapay.org/wallet-guide.html](https://quantapay.org/wallet-guide.html)**

### Option A — Zero-Custody Web Wallet (`https://wallet.quantapay.org`, ~2 min)
1. **Open [https://wallet.quantapay.org](https://wallet.quantapay.org)** (or download the single-file offline `quantapay-wallet-offline.html` for air-gapped use). Wait ~1s for `PQ-WASM Ready`.
   > **Large-Holder Cold Storage Guidance:** Any live web origin carries residual server-compromise risk. For high-value Mainnet holdings, verify `SHA256SUMS.txt` from GitHub Releases and use air-gapped `quantapay-wallet-offline.html` or `pqpay wallet` CLI with `2-of-3` Shamir shares.
2. **Create New Wallet**: Choose an AES-256-GCM local vault passphrase (310,000 PBKDF2 iterations + 15m auto-lock) or leave blank for RAM-only ephemeral mode.
3. **Create a 2-of-3 Quantum-Safe Shamir Backup**: Open *Un-losable Recovery (Shamir)* → **Generate Quantum-Safe Recovery Shares** → click **Self-Test Recovery Math** → print/save the 3 cards in separate locations (e.g., Password Manager, Home Safe, Trusted Family). Lose any device or 1 card and still recover 100%; stealing 1 card leaks mathematically **0 bits** even against a quantum computer.
4. **Receive & Send Privately**: Share your `qtpzk1...` stealth address, click **Sync Shielded Notes** to decrypt incoming outputs locally, and prove Goldilocks zk-STARK transactions directly in WebAssembly.
5. **Recover Anytime**: On any new device, open `wallet.quantapay.org` → **Recover from Shares** → paste any 2 of your 3 `qtpshare1-...` cards.

### Option B — Standalone Cold Wallet CLI (`pqpay wallet`, macOS / Linux)
Every 24-word phrase and `qtpshare1-...` card is 100% cross-compatible between the Web Wallet and CLI:

```bash
go build -trimpath -ldflags="-s -w" -o pqpay ./cmd/pqpay
./pqpay wallet init --file=my-wallet.json                          # 0600 keyfile + 24-word phrase
./pqpay wallet split --file=my-wallet.json --threshold=2 --shares=3 # 2-of-3 GF(256) Shamir cards
./pqpay wallet balance --file=my-wallet.json                       # local ML-KEM-1024 decryption
./pqpay wallet send --file=my-wallet.json --to=qtpzk1... --amount=1.5 --memo="hello"
./pqpay wallet recover --file=restored.json "qtpshare1-..." "qtpshare1-..."
```

---

## Join the Live Multi-Region Public Testnet

Active public PQ TLS 1.3 (`X25519MLKEM768`) seed nodes:

| Seed Hostname | Port | Region | Role |
| :--- | :---: | :--- | :--- |
| `seed1.quantapay.org` | `9000` | Northern Europe (Sweden) | Rotating BFT Validator & Seed |
| `seed2.quantapay.org` | `9000` | Eastern Europe (Romania) | Rotating BFT Validator & Seed |
| `seed3.quantapay.org` | `9000` | Southeast Asia (Singapore) | Cross-Region BFT Validator & Seed |

### Quickstart (3-Minute Safe Zero-Touch Validator or Independent Audit)

```bash
# Option 1: Safe Zero-Touch Validator Bootstrap (no curl|bash; sync-only until on-chain BondTx)
# Download SHA-256 verified release binaries from GitHub Releases, then run:
sudo pqpay init-validator --network testnet --moniker my-validator \
  --reward-addr qtpzk1... --tor --apply
pqpay init-validator --check --rpc http://127.0.0.1:8080

# Option 2: Build deterministically from source (Go 1.27+, zero external deps)
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o pqpay  ./cmd/pqpay
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o pqpayd ./cmd/pqpayd
./pqpay wallet init --file=my-wallet.json
./pqpay wallet split --file=my-wallet.json --threshold=2 --shares=3
./scripts/build-wallet-web.sh
```

Open `http://127.0.0.1:8080` locally to inspect your synced node, or view the live public explorer at https://explorer.quantapay.org.

For structured tester checklists across wallets, commerce primitives, validators, and red-team security targets, see the **[Public Testnet Guide & Test Cases](docs/TESTNET_GUIDE.md)** (also published at https://quantapay.org/testnet.html).

---

## Independent Verification, Tests & Demos

```bash
# 1-command pre-audit gate: independent Python STARK v4 & 21M supply verifier + BFT chaos + 27-pkg -race
make audit-verify

# Full race-checked unit, adversarial, and multi-node integration suite (27 packages)
GOMAXPROCS=2 go test -race -count=1 ./...

# Interactive protocol demos & benchmarks
go run ./cmd/pqpay devnet --validators=5 --txs=15   # 5-validator PQ TLS 1.3 Snowman devnet
go run ./cmd/pqpay contracts                        # Private Token + 2-of-3 Escrow + HTLC Swap
go run ./cmd/pqpay zk                               # Phase 2 Goldilocks zk-STARK shielded payment
go run ./cmd/pqpay zkbench --txs=8                  # Aggregated zk-STARK prover/verifier benchmark
go run ./cmd/pqpay gov                              # Bicameral ZK quadratic vote & forkless upgrade
go run ./cmd/pqpay bench --batch=200                # Parallel PQ UTXO verification TPS benchmark
```

---

## Repository Structure

| Path | Responsibility |
| :--- | :--- |
| `pkg/pqcrypto` | NIST ML-DSA-87/65, ML-KEM-1024 + AES-256-GCM stealth notes, ViewTag fast-reject, SHA3-256 |
| `pkg/recovery` | Deterministic 24-word recovery mnemonic (2048 unique-prefix wordlist) + constant-time GF(256) Shamir Secret Sharing |
| `pkg/vault` | Post-quantum `M-of-N` ML-DSA-87 Timelocked Social Recovery Vaults with owner veto & `pkg/contracts` VM execution |
| `pkg/staking` | Permissionless `ML-DSA-65` proof-of-possession validator staking, epoch-boundary BFT activation, 50% slashing |
| `pkg/swap` | Unstoppable cross-chain `QTP ⇄ ETH/LUSD/DAI/USDC/USDT/BTC` HTLC registry (`OpSHA256` VM + BIP-199 Bitcoin P2WSH) |
| `contracts/evm/` | Zero-admin external EVM L1/L2 swap rails (QuantaPay stays pure L1): `QuantaPayEphemeralEscrow.sol` (per-swap EIP-1167 `CREATE2`, `lookupEscrowByTerms`, `MIN_REFUND_DELAY = 30m`) & `QuantaPayHTLC.sol` (`ETH`/`POL` + `LUSD`/`DAI`/`USDC`/`EURC`/`USDT`) |
| `pkg/stark` | Pure-Go Goldilocks $\mathbb{F}_p$/$\mathbb{F}_{p^2}$ DEEP-ALI + FRI zk-STARK engine, Poseidon-Goldilocks, Shielded Tx AIR, Block Aggregator, Quadratic Vote AIR, binary codec |
| `pkg/zkpool` | Full zero-knowledge shielded pool, replicable `ZKBlock`s, historical Merkle snapshots, verified snapshot fast-sync |
| `pkg/merkle` | Depth-32 SHA3-256 commitment tree with stateless inclusion proofs |
| `pkg/monetary` | Immutable 21M hard cap, canonical 3s ~100-year halving curve (`0.24971460 QTP/blk`, `42,048,000` blks/4yr), Zcash Epoch-0 80/20 founder stream, Fee Smoothing Vault |
| `pkg/oracle`, `pkg/qusd` | BFT 2/3 TWAP QTP/USD oracle (±25% circuit breaker, USD-targeted auto-`MinTxFee`) + Stage-1 P2P & Stage-2 qUSD design |
| `pkg/directory`, `pkg/scanserver`, `pkg/subscription` | Short PQ QR (`qtp1s`/`@handle`), read-only Viewing-Key (`qtpvk1...`) Stripe-compatible HMAC webhook scan server, native zero-custody USD/Yield L1 subscriptions |
| `pkg/visor`, `pkg/bootstrap`, `pkg/genesis` | Zero-downtime Canary/Rolling upgrade orchestrator (`pqpay-visor`), Safe Zero-Touch `pqpay init-validator`, and deterministic SHA3-verified `genesis.json` + Fair-Launch gate (`pqpay genesis`) |
| `audit/verifier_py/` | Independent zero-dependency Python stdlib STARK v4 (Barycentric Lagrange) & 21M supply verifier (`make audit-verify`) |
| `deploy/merchant/`, `deploy/monitoring/` | 1-command zero-spend-key Merchant POS & Stripe-compatible webhook Docker kit + pure-Python stdlib fleet health monitor (`pqpay-monitor.py`) |
| `pkg/contracts` | Gas-bounded deterministic Note-Predicate VM + Timelock, MultiSig, HTLC, Escrow, Covenant Vault |
| `pkg/ledger` | Parallel shielded UTXO + Note-Predicate verification, per-asset conservation, custom token caps |
| `pkg/consensus` | Snowman metastable PoS (`k`/`alpha`/`beta`), ML-DSA-65 voting, Byzantine equivocation slashing |
| `pkg/p2p` | PQ-hybrid TLS 1.3 transport, ML-DSA-87 channel-bound auth, Dandelion++ diffusion, paginated & snapshot sync |
| `pkg/runtime` | Thin native host, immutable Constitutional guardrails, Crypto-Agility registry, forkless hot-swaps |
| `pkg/governance` | Bicameral ZK quadratic voting + ML-DSA-87 Citizen Veto Council + timelocked activation |
| `pkg/storage` | Crash-safe `0600` node identity persistence + atomic fsync'd `state.json` |
| `pkg/node` | Persistent daemon (`pqpayd`), hardened JSON-RPC API with Bearer auth, embedded Web Explorer & ZK Wallet UI |
| `pkg/wallet`, `pkg/devnet` | Seed-derived PQ HD wallet helpers and localhost multi-validator devnet harness |
| `cmd/pqpay`, `cmd/pqpayd`, `cmd/pqpay-wasm` | Cold Wallet CLI (`wallet init/split/recover/balance/send`), BFT daemon, and browser Go-WASM engine |
| `wallet-web/`, `scripts/build-wallet-web.sh` | Zero-custody Web Wallet (`https://wallet.quantapay.org`) & air-gapped single-file offline HTML builder |
| `deploy/oci/` | Hardened Linux systemd unit, setup template, and Docker Compose guide |
| `site/`, `docs/` | Official static website, Technical Whitepaper (`https://quantapay.org`), and system blueprint |

---

## Security & License

- **Security Policy**: See [SECURITY.md](SECURITY.md) for responsible disclosure guidelines.
- **License**: Released under the [MIT License](LICENSE).

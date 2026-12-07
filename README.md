# QuantaPay (QTP)

**Lightweight, Post-Quantum, Zero-Knowledge Private Digital Cash**

[Website](https://quantapay.org) · [Web Wallet (WASM)](https://wallet.quantapay.org) · [Wallet Setup Guide](https://quantapay.org/wallet-guide.html) · [Technical Whitepaper v1.0](https://quantapay.org/whitepaper.html) · [Live Testnet Explorer](https://explorer.quantapay.org)

QuantaPay (`QTP`) is a zero-dependency Go 1.27 cryptocurrency protocol engineered from the transport socket up to zero-knowledge proofs to resist cryptographically relevant quantum computers (CRQCs) and "harvest-now, decrypt-later" adversaries — while keeping node footprints tiny (~2–15 MB RAM) and verification fast.

> **Public Research Testnet Notice:** QuantaPay is currently an active open research testnet. Testnet `QTP` has zero monetary value. Independent third-party cryptographic and security audits will be completed prior to any mainnet launch.

---

## Key Properties

- **NIST Post-Quantum Cryptography**: Native **ML-DSA-87 / ML-DSA-65** (FIPS 204), **ML-KEM-1024** (FIPS 203), **SHA-3 / SHAKE** (FIPS 202), and hybrid **TLS 1.3 (`X25519MLKEM768` / `SecP384r1MLKEM1024`)** with channel-bound ML-DSA-87 mutual peer authentication.
- **Transparent Goldilocks zk-STARKs (Zero Trusted Setup, Depth-32 / 4.29B Notes)**: Pure-Go hash-based zk-STARK engine over the Goldilocks prime field ($p = 2^{64} - 2^{32} + 1$) with $\mathbb{F}_{p^2}$ 128-bit DEEP-ALI + FRI soundness and depth-32 Poseidon Merkle trees (`4,294,967,296` shielded note capacity). Hides amounts, senders, and spent leaf indices on-chain (~475 ms prove / ~9.2 ms verify / 181 KB single binary proof).
- **Network Untraceability & P2P DoS Hardening**: **Dandelion++** stem/fluff transaction routing with stem-cycle protection resists IP-to-tx correlation, per-peer token-bucket rate limiting + invalid-STARK non-amplification + strike-based auto-banning defend validators against STARK CPU floods, and 1-byte **ViewTag** fast-rejection accelerates ML-KEM-1024 stealth scanning by 256× (`qtpzk1...` shielded addresses).
- **Hard-Capped 21M Monetary Constitution**:
  - **21,000,000 QTP** immutable supply cap (`10^8` atomic units per QTP) and **0% Genesis pre-mine**.
  - ~88-year smooth 4-year halving emission schedule.
  - **Zcash-Style Streaming Founders' Reward (90% / 10% Lifetime Split)**: Across all `21,000,000 QTP`, **90% (`18.9M QTP`)** goes to validators and **10% (`2.1M QTP`)** funds protocol development. Because Epoch 0 (Years 0–4) mints the first 50% of total supply, each Epoch-0 block splits **80% validators / 20% founder** (`20% × 50% = 10%` of total supply), then locks permanently to **100% validators / 0% founder** from Epoch 1 (Year 4) onward.
  - **Zero-Inflation Fee Smoothing Vault**: Transaction fees split **20%** immediate proposer tip + **80%** smoothed vault releasing `0.05%/block` (mainnet) to sustain predictable validator yield after subsidies fade.
- **Multi-Validator 2-Phase ML-DSA-65 BFT, Permissionless Staking & Fast-Sync**: Tendermint-style 2-phase Prevote/Polka-Lock/Commit BFT with `ceil(2N/3)` ML-DSA-65 Quorum Certificates (mathematically eliminating conflicting-round forks), automatic round view-change failover, permissionless `ML-DSA-65` proof-of-possession validator registration (`pkg/staking`) with epoch-boundary dynamic roster activation, unbonding cooldowns, automatic **50% Byzantine equivocation slashing**, consensus-enforced canonical Epoch-0 Founder Address (`pkg/zkpool/founder.go`), and **Verified State Snapshot Fast-Sync**.
- **Unstoppable Cross-Chain `QTP ⇄ XMR / ZEC / ETH / LUSD / DAI / USDC / USDT / BTC` Atomic Swaps (Zero CEX, Zero Bridge, Zero KYC)**: Native double-sided private **Monero (XMR)** 2-of-2 split-key Cancel/Refund-Reveal/Punish swaps verified directly by `OpEd25519PubCheck` (Cake Wallet / `monero-wallet-cli` compatible), **Zcash (ZEC)** P2SH `t3...` BIP-199 HTLCs, standard **NIST SHA-256** (`contracts.OpSHA256 = 0x31`) Hash Time-Lock Contracts, **EIP-1167 per-swap `CREATE2` ephemeral escrows** ([QuantaPayEphemeralEscrow.sol](contracts/evm/QuantaPayEphemeralEscrow.sol)), native ETH + USDT-safe ERC-20 escrow ([QuantaPayHTLC.sol](contracts/evm/QuantaPayHTLC.sol)), and BIP-199 Bitcoin P2WSH `OP_SHA256` scripts — integrated directly with `window.ethereum` (MetaMask) inside `wallet.quantapay.org`.
- **Zero-Custody WASM Web Wallet, Timelocked Social Recovery Vaults & Testnet Faucet**: 100% client-side Go-WebAssembly wallet ([wallet.quantapay.org](https://wallet.quantapay.org)) + single-file air-gapped offline HTML + standalone CLI (`pqpay wallet|faucet|vault|validator|swap`). Features AES-256-GCM local vault encryption (310k PBKDF2), deterministic 24-word phrases, **information-theoretically quantum-safe `M-of-N` GF(256) Shamir Secret Sharing**, **Post-Quantum Timelocked Social Recovery Vaults (`pkg/vault` + `pkg/contracts` VM)** with owner cancel veto, and an opt-in rate-limited **Testnet Faucet** (`POST /api/faucet`).
- **Private Note-Predicate Smart Contracts**: Gas-bounded (`MaxGas = 10,000`) deterministic VM supporting Timelocks, M-of-N ML-DSA Multisig, SHA-3 HTLC Atomic Swaps, 2-of-3 Mediated Escrow, Covenant Vaults, and hard-capped confidential tokens.
- **Bicameral ZK Democracy & Forkless Upgrades**: Chamber 1 private STARK quadratic voting ($w^2 \le v$ against historical snapshot Merkle roots) + Chamber 2 1-person-1-vote ML-DSA-87 Citizen Veto Council, timelocked hot-swappable runtimes, a versioned Crypto-Agility Registry, and hardcoded Constitutional invariants that reject supply-cap violations.

---

## Step-by-Step Wallet Setup & Quantum-Safe Recovery

Full illustrated guide: **[https://quantapay.org/wallet-guide.html](https://quantapay.org/wallet-guide.html)**

### Option A — Zero-Custody Web Wallet (`https://wallet.quantapay.org`, ~2 min)
1. **Open [https://wallet.quantapay.org](https://wallet.quantapay.org)** (or download the single-file offline `quantapay-wallet-offline.html` for air-gapped use). Wait ~1s for `PQ-WASM Ready`.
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

## Join the Live Multi-Cloud Public Testnet

Active public PQ TLS 1.3 (`X25519MLKEM768`) seed nodes:

| Seed Hostname | Port | Cloud / Region | Role |
| :--- | :---: | :--- | :--- |
| `seed1.quantapay.org` | `9000` | Oracle Cloud (US San Jose) | Primary Validator & Explorer |
| `seed2.quantapay.org` | `9000` | Oracle Cloud (US San Jose) | Sync Relay |
| `seed3.quantapay.org` | `9000` | Google Cloud (US Oregon) | Cross-Cloud Sync Relay |

### Quickstart (Requires Go 1.27+, zero external dependencies)

```bash
# 1. Build both binaries
go build -trimpath -ldflags="-s -w" -o pqpay  ./cmd/pqpay
go build -trimpath -ldflags="-s -w" -o pqpayd ./cmd/pqpayd

# 2. Create a Standalone Self-Custody Cold Wallet + Quantum-Safe 2-of-3 Shamir Backup
./pqpay wallet init --file=my-wallet.json
./pqpay wallet split --file=my-wallet.json --threshold=2 --shares=3
./pqpay wallet balance --file=my-wallet.json

# 3. Build the 100% Client-Side WASM Web Wallet + Single-File Offline HTML
./scripts/build-wallet-web.sh

# 4. Sync with the live multi-cloud testnet over PQ TLS 1.3
./pqpayd \
  --data-dir=./pqpay-data \
  --p2p-listen=0.0.0.0:9000 \
  --rpc-listen=127.0.0.1:8080 \
  --peers=seed1.quantapay.org:9000,seed2.quantapay.org:9000,seed3.quantapay.org:9000
```

Open `http://127.0.0.1:8080` locally to inspect your synced node, or view the live public explorer at https://explorer.quantapay.org.

---

## Running Tests & Demos

```bash
# Full race-checked unit, adversarial, and multi-node integration suite (19 packages)
go test -race -count=1 ./...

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
| `contracts/evm/` | Zero-admin `QuantaPayEphemeralEscrow.sol` (per-swap EIP-1167 `CREATE2`) & `QuantaPayHTLC.sol` (native ETH + LUSD/DAI/USDC/USDT) |
| `pkg/stark` | Pure-Go Goldilocks $\mathbb{F}_p$/$\mathbb{F}_{p^2}$ DEEP-ALI + FRI zk-STARK engine, Poseidon-Goldilocks, Shielded Tx AIR, Block Aggregator, Quadratic Vote AIR, binary codec |
| `pkg/zkpool` | Full zero-knowledge shielded pool, replicable `ZKBlock`s, historical Merkle snapshots, verified snapshot fast-sync |
| `pkg/merkle` | Depth-32 SHA3-256 commitment tree with stateless inclusion proofs |
| `pkg/monetary` | Immutable 21M hard cap, ~88-year halving curve, Zcash Epoch-0 80/20 founder stream, Fee Smoothing Vault |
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
| `deploy/oci/` | Hardened systemd unit, `setup-oci.sh`, Docker Compose, and cloud deployment guide |
| `site/`, `docs/` | Official static website, Technical Whitepaper (`https://quantapay.org`), and system blueprint |

---

## Security & License

- **Security Policy**: See [SECURITY.md](SECURITY.md) for responsible disclosure guidelines.
- **License**: Released under the [MIT License](LICENSE).

# QuantaPay (QTP)

**Lightweight, Post-Quantum, Zero-Knowledge Private Digital Cash**

[Website](https://quantapay.org) · [Technical Whitepaper v1.0](https://quantapay.org/whitepaper.html) · [Live Testnet Explorer](https://explorer.quantapay.org) · [Status API](https://explorer.quantapay.org/api/status)

QuantaPay (`QTP`) is a zero-dependency Go 1.27 cryptocurrency protocol engineered from the transport socket up to zero-knowledge proofs to resist cryptographically relevant quantum computers (CRQCs) and "harvest-now, decrypt-later" adversaries — while keeping node footprints tiny (~2–15 MB RAM) and verification fast.

> **Public Research Testnet Notice:** QuantaPay is currently an active open research testnet. Testnet `QTP` has zero monetary value. Independent third-party cryptographic and security audits will be completed prior to any mainnet launch.

---

## Key Properties

- **NIST Post-Quantum Cryptography**: Native **ML-DSA-87 / ML-DSA-65** (FIPS 204), **ML-KEM-1024** (FIPS 203), **SHA-3 / SHAKE** (FIPS 202), and hybrid **TLS 1.3 (`X25519MLKEM768` / `SecP384r1MLKEM1024`)** with channel-bound ML-DSA-87 mutual peer authentication.
- **Transparent Goldilocks zk-STARKs (Zero Trusted Setup)**: Pure-Go hash-based zk-STARK engine over the Goldilocks prime field ($p = 2^{64} - 2^{32} + 1$) with $\mathbb{F}_{p^2}$ 128-bit DEEP-ALI + FRI soundness and Poseidon commitments. Hides amounts, senders, and spent leaf indices on-chain (~250 ms prove / ~11 ms verify / 160 KB single proof, 28.5 KB/tx at 8-tx aggregation).
- **Network & Wallet Untraceability**: **Dandelion++** stem/fluff transaction routing with stem-cycle protection resists IP-to-tx correlation, and 1-byte **ViewTag** fast-rejection accelerates ML-KEM-1024 stealth scanning by 256× (`qtpzk1...` shielded addresses).
- **Hard-Capped 21M Monetary Constitution**:
  - **21,000,000 QTP** immutable supply cap (`10^8` atomic units per QTP) and **0% Genesis pre-mine**.
  - ~88-year smooth 4-year halving emission schedule.
  - **Zcash-Style Streaming Founders' Reward (90% / 10% Lifetime Split)**: Across all `21,000,000 QTP`, **90% (`18.9M QTP`)** goes to validators and **10% (`2.1M QTP`)** funds protocol development. Because Epoch 0 (Years 0–4) mints the first 50% of total supply, each Epoch-0 block splits **80% validators / 20% founder** (`20% × 50% = 10%` of total supply), then locks permanently to **100% validators / 0% founder** from Epoch 1 (Year 4) onward.
  - **Zero-Inflation Fee Smoothing Vault**: Transaction fees split **20%** immediate proposer tip + **80%** smoothed vault releasing `0.05%/block` (mainnet) to sustain predictable validator yield after subsidies fade.
- **Fast Consensus & Multi-Cloud Fast-Sync**: Avalanche **Snowman** metastable PoS with ML-DSA-65 voting and 50% Byzantine equivocation slashing, paginated 50-block catch-up sync, and **Verified State Snapshot Fast-Sync** (verifying ML-DSA-65 signed tip headers and deterministically rebuilding the Poseidon Merkle root).
- **Private Note-Predicate Smart Contracts**: Gas-bounded (`MaxGas = 10,000`) deterministic VM supporting Timelocks, M-of-N ML-DSA Multisig, SHA-3 HTLC Atomic Swaps, 2-of-3 Mediated Escrow, Covenant Vaults, and hard-capped confidential tokens.
- **Bicameral ZK Democracy & Forkless Upgrades**: Chamber 1 private STARK quadratic voting ($w^2 \le v$ against historical snapshot Merkle roots) + Chamber 2 1-person-1-vote ML-DSA-87 Citizen Veto Council, timelocked hot-swappable runtimes, a versioned Crypto-Agility Registry, and hardcoded Constitutional invariants that reject supply-cap violations.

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

# 2. Generate a Post-Quantum ML-DSA-87 + ML-KEM-1024 wallet (keep Master Seed offline!)
./pqpay keygen

# 3. Sync with the live multi-cloud testnet over PQ TLS 1.3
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
# Full race-checked unit, adversarial, and multi-node integration suite (15 packages)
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
| `cmd/pqpay`, `cmd/pqpayd` | CLI toolkit (`keygen`, demos, benchmarks) and production node daemon |
| `deploy/oci/` | Hardened systemd unit, `setup-oci.sh`, Docker Compose, and cloud deployment guide |
| `site/` | Official static website & Technical Whitepaper (`https://quantapay.org`) |

---

## Security & License

- **Security Policy**: See [SECURITY.md](SECURITY.md) for responsible disclosure guidelines.
- **License**: Released under the [MIT License](LICENSE).

# QuantaPay (QTP)

**Zero-Dependency Pure-Go Post-Quantum Shielded Layer-1 (`v0.23.22-testnet`)**

[Website](https://quantapay.org) · [Live Testnet Explorer](https://explorer.quantapay.org) · [Web Wallet (Go-WASM)](https://wallet.quantapay.org) · [Validator Call & Setup](https://github.com/quantapay/quantapay/discussions/2) · [Phase 1 Postmortem](docs/POSTMORTEM_PHASE1_STARK_V6.md) · [Security Policy](SECURITY.md) · [Audit Scope](audit/SECURITY_AUDIT_SCOPE.md)

QuantaPay (`QTP`) is an open-source, post-quantum, 100% shielded digital cash protocol written from scratch in pure Go 1.27 with **zero external Go module dependencies** (`go list -m all` outputs only `pqpay`).

> **Public Research Testnet Notice:** QuantaPay is currently an active open research testnet (`v0.23.22-testnet`). Testnet `QTP` has **zero monetary value**, is not offered for sale, and ledger state may be reset before Mainnet. Mainnet will not launch until independent third-party cryptographic and security audits complete and validator signing power is meaningfully decentralized beyond founding nodes.

---

## Core Architecture (4 Pillars)

1. **Johnson-Bound Goldilocks zk-STARK v6 (`pkg/stark`)**
   - Base execution traces stay in the 64-bit Goldilocks prime field ($`\mathbb{F}_p`$, $`p = 2^{64} - 2^{32} + 1`$), while DEEP-ALI and FRI run over the subfield-compatible quartic extension tower $`\mathbb{F}_{p^4} = \mathbb{F}_{p^2}[w]/(w^2 - u)`$ (~256 bits).
   - FRI rate $\rho = 1/16$ (`64×` blowup), `68` deduplicated queries + `16`-bit SHA3-256 PoW = **~146-bit proven classical Johnson-bound soundness** (~73-bit unconditional QROM Grover query-grinding, 128-bit Grover preimage / 85.3-bit BHT quantum collision on SHA3-256, >160-bit DEEP-ALI / commit-phase soundness), with zero trusted setup.
   - Measured native Go (`1-in/2-out` `ShieldedAIR`, `"STK\x06"`): `~146.0 KB` proof, `~289.1 ms` avg prove (`~280.9 ms` warm), `~7.5 ms` single-thread verify, `~5,588 TPS` parallel 16-core verify. `BlockAggAIR` verifies 256 shielded txs in `~16.9 ms` (`~183 KB`).
   - Independently cross-verified on every CI push by a zero-dependency pure-Python stdlib verifier (`audit/verifier_py/verify_stark.py`, `make audit-verify`).

2. **End-to-End Post-Quantum Cryptography & Hybrid Transport (`pkg/pqcrypto`, `pkg/p2p`)**
   - NIST FIPS 204 **ML-DSA-87 / ML-DSA-65** signatures, FIPS 203 **ML-KEM-1024** stealth notes with 1-byte ViewTag fast-reject, SHA-3 / SHAKE (FIPS 202), and hybrid **X25519MLKEM768** TLS 1.3 P2P transport.
   - Native pure-Go Tor SOCKS5 peering (`--tor`, `127.0.0.1:9050`), Dandelion++ transaction diffusion, pre-bitmap SHA3-256 Merkle-verified resumable snapshot sync, and deterministic binary `AppStateRoot v2` (zero JSON in consensus state hashing).

3. **Lightweight HotStuff BFT & Zero-Port Tor Validators (~48–108 MiB RSS)**
   - Leader-aggregated `O(N)` HotStuff BFT with ML-DSA-65 `QuorumCert` (strict `> 2/3` Mainnet quorum `floor(2S/3) + 1`), 50% equivocation slashing, bounded DiskKV hot cache, and `pqpay-visor` rolling upgrades with 60s health auto-rollback.
   - Observed live footprint across our 5 testnet nodes (Sweden, Romania, Singapore, 1 Tor-only hidden validator with zero open inbound ports, and 1 web sentry): **~48–108 MiB RSS**.

4. **0% Pre-Mine Monetary Policy & 75%/25% Genesis Auto-Bonding (`pkg/monetary`, `pkg/staking`)**
   - Hard `21,000,000 QTP` supply cap, `0%` pre-mine, 3-second block interval (`0.24971460 QTP/block`, `42,048,000` blocks per 4-year halving epoch).
   - Epoch-0 streaming development allocation capped at 10% lifetime (`2,100,000 QTP` max: `80%` validators / `20%` founder during Epoch 0; permanently `100%` / `0%` from Epoch 1 onward).
   - **75%/25% Genesis Auto-Bonding on Mainnet**: Because no tokens exist at Genesis, 75% of earned validator block rewards automatically bond toward the Day-0 `250 QTP` stake target while 25% remain liquid — allowing independent operators to participate without upfront token purchases.

---

## Security & Vulnerability Disclosure Track Record

We treat pre-audit testing adversarially and publish every confirmed finding openly:

- **6 Published GitHub Security Advisories** (3 Critical, 1 High, 2 Medium — including a Goldilocks mod-$p$ 256-output balance wraparound, self-signed snapshot takeover, catch-up sync QC bypass, nil-tx panic DoS, swap metadata bypass, and a fix-induced bootstrap deadlock) were reported, patched across `v0.23.7`–`v0.23.11`, and documented in our **[Phase 1 Security Postmortem](docs/POSTMORTEM_PHASE1_STARK_V6.md)** ([quantapay.org/postmortem-phase1.html](https://quantapay.org/postmortem-phase1.html)) and [GitHub Security Advisories](https://github.com/quantapay/quantapay/security/advisories).
- **8-Round Pre-Audit Static Hardening (`v0.23.15`–`v0.23.22-testnet`, incl. 100%-Full 134-File Final Audit)**: **117 confirmed fixes (+ 3 Info)** across all production files — **0 Critical** across the entire codebase, **STARK v6 + Python verifier (Pass 3)** and **ZKPool / DiskKV / Staking / Monetary / Governance / Runtime (Pass 4)** completely clean (0 findings), plus end-to-end fixes across compact blocks, sync dedup, orderbook, scanserver, CLI, wallet concurrency, and Web Wallet XMR swaps (zero external Go module dependencies preserved; full `-race` test suite green).
- **Phase 1 Self-Funded Bug Bounty**: **Closed (2026-12-15)** with **\$3,700 USD** paid across qualifying first-reporter findings.
- **Ongoing Coordinated Vulnerability Disclosure**: Private disclosures via [GitHub Private Security Advisories](https://github.com/quantapay/quantapay/security/advisories/new) remain open for **GHSA credit / Security Hall of Fame recognition**. Paid Phase 2 rounds will be announced separately ahead of Mainnet code freeze (see [SECURITY.md](SECURITY.md)).

---

## Join the Live Public Testnet (`v0.23.22-testnet`)

Active public PQ TLS 1.3 (`X25519MLKEM768`) seed nodes:

| Seed Hostname | Port | Region | Role |
| :--- | :---: | :--- | :--- |
| `seed1.quantapay.org` | `9000` | Northern Europe (Sweden) | Rotating BFT Validator & Seed |
| `seed2.quantapay.org` | `9000` | Eastern Europe (Romania) | Rotating BFT Validator & Seed |
| `seed3.quantapay.org` | `9000` | Southeast Asia (Singapore) | Cross-Region BFT Validator & Seed |

*(Plus a 4th live BFT validator running in `--tor` zero-inbound-port mode.)*

### Quickstart (SHA-256 Verified — No `curl | bash`)

#### Option 1: Build Deterministically From Source & Verify (No `sudo`)
```bash
# Requires Go 1.27+ (zero external Go dependencies: `go list -m all` == pqpay)
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o pqpay  ./cmd/pqpay
CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o pqpayd ./cmd/pqpayd

# 1-command pre-audit gate: independent Python STARK v4/v5/v6 & 21M supply verifier
make audit-verify

# Full race-checked unit, adversarial, and multi-node integration suite
GOMAXPROCS=2 go test -race -count=1 ./...
```

#### Option 2: Join as a Testnet Validator (Clearnet or `--tor` Behind NAT)
1. Download `pqpay`, `pqpayd`, `pqpay-visor`, and `SHA256SUMS.txt` from [GitHub Releases (`v0.23.22-testnet`)](https://github.com/quantapay/quantapay/releases/tag/v0.23.22-testnet) and verify checksums:
   ```bash
   sha256sum -c SHA256SUMS.txt --ignore-missing
   ```
2. Bootstrap (`--tor` requires local Tor SOCKS5 on `127.0.0.1:9050` and zero open inbound ports):
   ```bash
   sudo pqpay init-validator --network testnet --moniker my-validator \
     --reward-addr qtpzk1... --tor --apply
   pqpay init-validator --check --rpc http://127.0.0.1:8080
   ```
3. Request testnet QTP and register on-chain (full walkthrough & active external validator call: [Discussion #2](https://github.com/quantapay/quantapay/discussions/2)):
   ```bash
   pqpay faucet --address=qtpzk1... --rpc=https://explorer.quantapay.org
   pqpay validator register --key=/var/lib/pqpay/node.key --moniker=my-validator --stake=100 --reward=qtpzk1... --rpc=https://explorer.quantapay.org
   ```

Open `http://127.0.0.1:8080` locally to inspect your synced node, or view the live public explorer at https://explorer.quantapay.org. For structured tester checklists, see the **[Public Testnet Guide & Test Cases](docs/TESTNET_GUIDE.md)** ([quantapay.org/testnet.html](https://quantapay.org/testnet.html)).

---

## Client-Side Wallet & Quantum-Safe Recovery

Full illustrated guide: **[https://quantapay.org/wallet-guide.html](https://quantapay.org/wallet-guide.html)**

- **Zero-Custody Web Wallet (Go-WASM PWA):** [wallet.quantapay.org](https://wallet.quantapay.org) — 100% client-side proving with zero server key custody; also ships as an air-gapped single-file `quantapay-wallet-offline.html` in each GitHub Release.
  > **Large-Holder Cold Storage Guidance:** Any live web origin carries residual server-compromise risk. For meaningful value, verify `SHA256SUMS.txt` and use air-gapped `quantapay-wallet-offline.html` or `pqpay wallet` CLI with `2-of-3` GF(256) Shamir shares.
- **Standalone Cold CLI (`pqpay wallet`):** Every 24-word phrase and `qtpshare1-...` card is 100% cross-compatible between Web Wallet and CLI:
  ```bash
  ./pqpay wallet init --file=my-wallet.json                           # 0600 keyfile + 24-word phrase
  ./pqpay wallet split --file=my-wallet.json --threshold=2 --shares=3 # 2-of-3 GF(256) Shamir cards
  ./pqpay wallet balance --file=my-wallet.json                        # local ML-KEM-1024 decryption
  ./pqpay wallet send --file=my-wallet.json --to=qtpzk1... --amount=1.5 --memo="hello"
  ./pqpay wallet recover --file=restored.json "qtpshare1-..." "qtpshare1-..."
  ```

---

## Interactive Protocol Demos & Benchmarks

```bash
go run ./cmd/pqpay devnet --validators=5 --txs=15   # 5-validator PQ TLS 1.3 devnet
go run ./cmd/pqpay contracts                        # Private Token + 2-of-3 Escrow + HTLC Swap
go run ./cmd/pqpay zk                               # Goldilocks zk-STARK v6 shielded payment
go run ./cmd/pqpay zkbench --txs=8                  # Aggregated zk-STARK prover/verifier benchmark
go run ./cmd/pqpay gov                              # Bicameral ZK quadratic vote & forkless upgrade
go run ./cmd/pqpay bench --batch=200                # Parallel PQ UTXO verification TPS benchmark
```

---

<details>
<summary><strong>Experimental &amp; Extended Protocol Modules (Atomic Swaps, Note-Predicate VM, Merchant POS, Governance)</strong></summary>

These modules live in the same repository for end-to-end integration testing and are explicitly secondary to core shielded consensus prior to third-party audit:

- **Cross-Chain Split-Boundary Atomic Swaps (`pkg/swap`, `contracts/evm/`)**: Native L1 shielded escrows (Go SHA-256 / Ed25519 VM + EIP-1167 `CREATE2` EVM escrows + BTC BIP-199 P2WSH), Mode C ML-KEM implicit-rejection deterministic release recovery, and maker bot ([Maker & POS Guide](docs/MAKER_AND_POS_GUIDE.md)).
- **Note-Predicate VM & Recovery Vaults (`pkg/contracts`, `pkg/vault`)**: Gas-bounded (`MaxGas = 10,000`) deterministic VM supporting Timelocks, M-of-N ML-DSA Multisig, HTLCs, 2-of-3 Escrow, and timelocked recovery vaults with owner veto.
- **Merchant Tooling & Viewing-Key Services (`pkg/directory`, `pkg/scanserver`, `pkg/subscription`, `pkg/oracle`)**: Read-only `qtpvk1...` Viewing-Key scan server with Stripe-compatible HMAC-SHA3-256 webhooks, short QR pointers (`qtp1s`), viewing-key tax export, and BFT 2/3 TWAP oracle USD-targeted `MinTxFee`.
- **Bicameral ZK Governance & Runtime (`pkg/governance`, `pkg/runtime`)**: Private STARK quadratic voting (`vote_air.go`), Citizen Veto Council, Crypto-Agility Registry, and Constitutional monetary invariants.

</details>

---

## Repository Structure

| Path | Responsibility |
| :--- | :--- |
| `pkg/stark` | Pure-Go Goldilocks $`\mathbb{F}_p`$/$`\mathbb{F}_{p^4}`$ DEEP-ALI + FRI zk-STARK v6 engine (`air_v6.go`, `fri_v6.go`, `field_ext4.go`), Poseidon-Goldilocks, Shielded Tx AIR, Block Aggregator, Quadratic Vote AIR, binary codec |
| `audit/verifier_py/` | Independent zero-dependency Python stdlib STARK v4/v5/v6 (Barycentric Lagrange over $`\mathbb{F}_{p^4}`$) & 21M supply verifier (`make audit-verify`) |
| `pkg/pqcrypto` | NIST ML-DSA-87/65, ML-KEM-1024 + AES-256-GCM stealth notes, ViewTag fast-reject, SHA3-256 |
| `pkg/zkpool` | Full zero-knowledge shielded pool, replicable `ZKBlock`s, historical Merkle snapshots, verified snapshot fast-sync, deterministic binary `AppStateRoot v2` |
| `pkg/merkle` | Depth-32 SHA3-256 commitment tree with stateless inclusion proofs |
| `pkg/node` | Persistent daemon (`pqpayd`), HotStuff ML-DSA-65 BFT, hardened JSON-RPC API with Bearer auth, embedded Web Explorer & ZK Wallet UI |
| `pkg/p2p` | PQ-hybrid TLS 1.3 transport (`X25519MLKEM768`), ML-DSA-87 channel-bound auth, Tor SOCKS5 (`--tor`), Dandelion++ diffusion, Merkle-verified chunked snapshot sync |
| `pkg/monetary` | Immutable 21M hard cap, canonical 3s ~100-year halving curve (`0.24971460 QTP/blk`, `42,048,000` blks/4yr), Epoch-0 80/20 founder stream, Fee Smoothing Vault |
| `pkg/staking` | Permissionless `ML-DSA-65` proof-of-possession validator staking, 75%/25% Genesis auto-bonding, epoch-boundary BFT activation, 50% slashing |
| `pkg/visor`, `pkg/bootstrap`, `pkg/genesis` | Zero-downtime Canary/Rolling upgrade orchestrator (`pqpay-visor`), Safe Zero-Touch `pqpay init-validator`, and deterministic SHA3-verified `genesis.json` + Fair-Launch gate (`pqpay genesis`) |
| `pkg/recovery`, `pkg/vault` | Deterministic 24-word recovery mnemonic + constant-time GF(256) Shamir Secret Sharing + timelocked M-of-N ML-DSA-87 recovery vaults |
| `pkg/swap`, `contracts/evm/` | Split-Boundary cross-chain L1 shielded atomic swaps (`OpSHA256` / `OpEd25519PubCheck` + BIP-199 P2WSH + EIP-1167 `CREATE2` EVM escrows) |
| `pkg/contracts`, `pkg/ledger` | Gas-bounded deterministic Note-Predicate VM + parallel shielded UTXO verification |
| `pkg/oracle`, `pkg/qusd` | BFT 2/3 TWAP QTP/USD oracle (±25% circuit breaker, USD-targeted auto-`MinTxFee`) + Stage-1 P2P & Stage-2 qUSD design |
| `pkg/directory`, `pkg/scanserver`, `pkg/subscription` | Short PQ QR (`qtp1s`/`@handle`), read-only Viewing-Key (`qtpvk1...`) HMAC webhook scan server, native zero-custody L1 subscriptions |
| `pkg/consensus`, `pkg/runtime`, `pkg/governance` | Snowman/HotStuff consensus helpers, Constitutional guardrails, Crypto-Agility registry, and bicameral ZK quadratic voting |
| `pkg/storage`, `pkg/wallet`, `pkg/devnet` | Crash-safe `0600` node identity persistence, atomic WAL/DiskKV storage, PQ HD wallet helpers, and localhost devnet harness |
| `cmd/pqpay`, `cmd/pqpayd`, `cmd/pqpay-wasm` | Cold Wallet CLI (`wallet init/split/recover/balance/send`), BFT daemon, and browser Go-WASM engine |
| `wallet-web/`, `scripts/build-wallet-web.sh` | Zero-custody Web Wallet (`https://wallet.quantapay.org`) & air-gapped single-file offline HTML builder |
| `deploy/oci/`, `deploy/merchant/`, `deploy/monitoring/` | Hardened Linux systemd unit, Docker Compose guides, Merchant POS kit, and pure-Python fleet health monitor |
| `site/`, `docs/` | Official static website (`https://quantapay.org`), Technical Whitepaper, Phase 1 Security Postmortem, and Testnet Guide |

---

## Security & License

- **Security Policy**: See [SECURITY.md](SECURITY.md) for Coordinated Vulnerability Disclosure guidelines and bounty status.
- **License**: Released under the [MIT License](LICENSE).

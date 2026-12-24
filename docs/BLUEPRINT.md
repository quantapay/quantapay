# QuantaPay (QTP) — Complete System, Cryptography & Multi-Cloud Operations Blueprint

> **Version:** 1.2 (Live 3-Validator Multi-Cloud BFT Research Testnet — Phases 1–6.5)  
> **Domain:** https://quantapay.org · **Web Wallet:** https://wallet.quantapay.org · **Explorer:** https://explorer.quantapay.org · **Repository:** https://github.com/quantapay/quantapay  
> **Ticker:** `QTP` (`1 QTP = 10^8 atomic units`) · **Hard Cap:** `21,000,000 QTP` (Immutable)

---

## 1. Executive Architecture Overview

QuantaPay (`QTP`) is a zero-dependency Go 1.27 post-quantum, zero-knowledge cryptocurrency engineered to solve four structural problems simultaneously:

1. **Quantum Vulnerability ("Harvest Now, Decrypt Later")**: Replaces ECDSA, Ed25519, Pedersen commitments, and pairing-based SNARKs with NIST-standardized post-quantum primitives (FIPS 202/203/204) and pure hash-based Goldilocks zk-STARKs.
2. **Privacy vs. Speed Trade-off**: Combines unlinkable stealth notes (`ML-KEM-1024` + 1-byte `ViewTag` 256× fast-scan), Dandelion++ network routing, Snowman metastable PoS finality, parallel conflict-free UTXO verification, and block-level aggregated STARK compression.
3. **Post-Subsidy Security Budget & Fair Launch**: Enforces a hardcoded 21M supply cap with **0% Genesis pre-mine**, a transparent Zcash-style **Epoch-0 80/20 Streaming Founders' Reward** (`2.1M QTP` = 10% streamed over 4 years, `0%` forever from Epoch 1+), and a zero-inflation **Fee Smoothing Vault** (`20%` immediate proposer tip + `80%` smoothed vault releasing `0.05%/block`).
4. **Contentious Hard Forks & Governance Capture**: Pairs Chamber 1 **private STARK quadratic voting** ($w^2 \le v$) with Chamber 2 **1-person-1-vote `ML-DSA-87` Citizen Veto Council**, a timelocked forkless runtime host, a versioned Crypto-Agility Registry, and hardcoded Constitutional invariants.

```
┌──────────────────────────────────────────────────────────────────────────────┐
│                          QUANTAPAY (QTP) LAYER STACK                         │
├──────────────────────────────────────────────────────────────────────────────┤
│ Layer 6: Web & Interfaces                                                    │
│   quantapay.org (CF Workers Static) · explorer.quantapay.org (CF Tunnel)     │
│   Embedded Explorer/ZK Wallet UI · Hardened JSON-RPC (127.0.0.1 + Bearer)    │
├──────────────────────────────────────────────────────────────────────────────┤
│ Layer 5: Democratic Governance & Forkless Runtime Host                       │
│   pkg/governance (ZK Quadratic Chamber 1 + ML-DSA-87 Veto Chamber 2)         │
│   pkg/runtime (Immutable Constitution · Crypto-Agility Registry · Hot-Swap)  │
├──────────────────────────────────────────────────────────────────────────────┤
│ Layer 4: Consensus, Monetary Policy & Smart Contracts                        │
│   pkg/consensus (Avalanche Snowman PoS · ML-DSA-65 · 50% Slashing)           │
│   pkg/monetary (21M Cap · 88y Halving · Epoch-0 Stream · Fee Vault)          │
│   pkg/contracts (Gas-bounded 10k Note-Predicate VM: HTLC/Escrow/MultiSig)    │
├──────────────────────────────────────────────────────────────────────────────┤
│ Layer 3: Zero-Knowledge Shielded Pool & Storage                              │
│   pkg/stark (Goldilocks Fp/Fp2 · Poseidon · DEEP-ALI + FRI · 35-Row AIR)     │
│   pkg/zkpool (Shielded UTXOs · ZKBlocks · Verified Snapshot Fast-Sync)       │
│   pkg/storage (0600 node.key · Atomic fsync state.json)                      │
├──────────────────────────────────────────────────────────────────────────────┤
│ Layer 2: Post-Quantum P2P Transport & Network Privacy                        │
│   pkg/p2p (TLS 1.3 X25519MLKEM768 · ML-DSA-87 EKM Auth · Dandelion++ Mesh)   │
├──────────────────────────────────────────────────────────────────────────────┤
│ Layer 1: NIST Post-Quantum Cryptographic Primitives (Go 1.27 stdlib)         │
│   pkg/pqcrypto (FIPS 204 ML-DSA-87/65 · FIPS 203 ML-KEM-1024 · FIPS 202 SHA3)│
└──────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Cryptographic & Protocol Specification

### 2.1 Post-Quantum Primitives (`pkg/pqcrypto`)
| Purpose | Algorithm | Standard / Notes |
| :--- | :--- | :--- |
| Transaction & Governance Auth | `ML-DSA-87` | NIST FIPS 204 (Security Level 5) |
| Block Proposals & Snowman Votes | `ML-DSA-65` | NIST FIPS 204 (Security Level 3) |
| Shielded Note Encryption | `ML-KEM-1024` + `HKDF-SHA3` + `AES-256-GCM` | NIST FIPS 203 (Level 5), resists harvest-now-decrypt-later |
| Wallet Fast Scanning | 1-byte `ViewTag` | `SHA3("pqpay.viewtag.v1" \|\| sharedSecret)[0]` — 256× rejection speedup |
| P2P Transport Encryption | TLS 1.3 `X25519MLKEM768` / `SecP384r1MLKEM1024` | Channel-bound via TLS EKM signed by peer `ML-DSA-87` key |
| Address Encoding | `qtp1...` (Phase 1) / `qtpzk1...` (Phase 2 ZK) | Encodes viewing key + algebraic owner PK hash |

### 2.2 Transparent Goldilocks zk-STARK Engine (`pkg/stark`, `pkg/zkpool`)
- **Base Field:** Goldilocks prime $p = 2^{64} - 2^{32} + 1$ (`0xFFFFFFFF00000001`), enabling fast native radix-2 NTTs.
- **Extension Field:** $\mathbb{F}_{p^2} = \mathbb{F}_p[u]/(u^2 - 7)$ providing 128-bit algebraic soundness for Fiat-Shamir challenges.
- **Algebraic Hash:** Width-8, 30-round Poseidon-Goldilocks ($x^7$ S-box, Cauchy MDS matrix) for depth-32 shielded Merkle trees (**4,294,967,296** shielded notes) with automatic cryptographic depth-16 → depth-32 snapshot migration.
- **FRI & Zero-Knowledge Blinding:** Blowup factor `16` (rate `1/4`), `40` Merkle queries, degree-44 random trace blinding, DEEP-ALI out-of-domain checks, compact binary codec.
- **35-Constraint `ShieldedAIR`:** Proves 56-bit non-negative value ranges, `OwnerPK` ownership, depth-32 Merkle membership against a valid recent anchor, exact `Nullifier = Poseidon(SpendKey, Commitment, LeafIndex)`, strict value + fee conservation, and Signature-of-Knowledge binding over `TxSigHash`.
- **Measured Performance:**
  - Single 1-in/2-out Depth-32 zk-STARK: **~474 ms prove / ~9.2 ms verify / 181 KB** binary proof.
  - 4-tx Aggregated Depth-32 Block STARK: **2.07 s prove / ~29 ms verify**.
  - Parallel Phase 1 UTXO Verification: **23,068 TPS** (24-core x86_64).

### 2.3 P2P Synchronization, DoS Guard & Dandelion++ (`pkg/p2p`, `pkg/node`)
- **Dandelion++ Stem/Fluff Routing & Per-Peer DoS Guard:** Transactions route privately along randomized stem hops before global fluff broadcast. Per-peer traffic-class token buckets, per-message payload size ceilings (`<= 2 MiB` ZK tx), pre-relay zk-STARK validation (zero invalid-STARK amplification), bounded concurrent STARK verification slots, bounded `seen*` dedup maps, and decaying misbehavior strike auto-bans protect validators without ever throttling honest BFT consensus.
- **Paginated Catch-Up Sync:** `MsgZKSyncReq` / `MsgZKSyncResp` streams up to **50 blocks** (or 4 MiB) per frame with `has_more` pipelining and batch persistence (1 disk `fsync` per batch).
- **Verified State Snapshot Fast-Sync:** When a new node joins behind a pruned peer's retained 64-block window, the peer transmits its `PoolSnapshot`. The joining node verifies the tip block's `ML-DSA-65` signature and deterministically rebuilds the entire Poseidon Merkle tree from all outputs to prove `rebuiltRoot == tip.NewRoot` before streaming live blocks.

### 2.4 Note-Predicate Smart Contracts, Social Vaults & Cross-Chain Swaps (`pkg/contracts`, `pkg/vault`, `pkg/swap`)
Deterministic, non-Turing-complete stack VM bounded strictly to `MaxGas = 10,000`:
- **Timelocked Social Recovery Vaults (`pkg/vault`)**: `M-of-N` `ML-DSA-87` guardian recovery with owner veto + GF(256) Shamir seed splitting (`pkg/recovery`).
- **Censorship-Resistant Cross-Chain Atomic Swaps (`pkg/swap`, `contracts/evm/`)**: NIST `SHA-256` (`OpSHA256 = 0x31`) HTLCs supporting native `ETH`/`POL`, immutable zero-blacklist `LUSD`, `DAI`, pure-Go Bitcoin BIP-199 P2WSH (`OP_SHA256` `bc1q...`), and SafeERC20 `USDC`/`EURC`/`USDT` across external EVM L1/L2 rails (while QuantaPay itself stays 100% pure L1), backed by zero-admin EIP-1167 Minimal Proxy **`CREATE2` Per-Swap Escrows** (`QuantaPayEphemeralEscrow.sol`) with anti-griefing `lookupEscrowByTerms` and `MIN_REFUND_DELAY = 30m`.
- **Timelock, M-of-N ML-DSA Multisig, 2-of-3 Mediated Escrow, Covenants & Confidential Custom Tokens**.

---

## 3. Monetary Constitution & Bicameral Governance

### 3.1 Tokenomics Parameters (`pkg/monetary`)
| Parameter | Mainnet Value | Constitutional Rule |
| :--- | :--- | :--- |
| Hard Supply Cap | `21,000,000 QTP` (`2.1e15` atomic) | Hardcoded upper bound (`MaxSupply <= 21M`) |
| Genesis Pre-mine | `0 QTP` (0%) | Strictly fair launch |
| Block Time / Emission | `3 s` canonical (`0.24971460 QTP/blk`, `42,048,000` blks / 4 yrs, ~100-year 25-halving tail) | Smooth geometric halving (`--mainnet-monetary`) |
| Mainnet Validator Bond | Day-0 `250 QTP` → Day-90 `10,000 QTP` progressive ramp (`2,592,000` blks) + `10 QTP` delegation | Supply-aligned entry + 14-day unbonding (`403,200` blks) |
| Lifetime Supply Split (21M) | **`90%` Validators (`18.9M`) / `10%` Founder (`2.1M`)** | `FounderMaxTotal <= 10%` |
| Years 0–4 (Epoch 0 · first 50% of supply) | `80%` Validator / `20%` Founder per block (`20% × 50% = 10%` total) | `FounderStreamEpochs <= 1` |
| Year 4+ (Epoch 1+ · Forever) | `100%` Validators / `0%` Founder | Locked to 0% forever |
| Fee Smoothing Vault | `20%` immediate tip / `80%` vault (`0.05%/blk` release) | Exact atomic conservation (zero inflation) |

### 3.2 Forkless Governance (`pkg/runtime`, `pkg/governance`)
1. **Proposal Submission:** Anchored to a frozen historical `PoseidonTree` snapshot root so advancing blocks never invalidate voter Merkle proofs. Validated immediately against the immutable **Constitution** (e.g. a 42M inflation proposal is rejected before voting can even open).
2. **Chamber 1 (Private ZK Quadratic Voting):** 1024-row Goldilocks zk-STARK `VoteAIR` proves $w^2 \le v$ (via 56-bit range proof on $v - w^2$) with per-proposal `VoteNullifier`s disjoint from spend nullifiers.
3. **Chamber 2 (Citizen Veto Council):** 1-person-1-vote `ML-DSA-87` veto check during the mandatory timelock window.
4. **Forkless Activation:** At `ActivationHeight`, every synced node automatically hot-swaps its active `RuntimeBundle` (fee parameters, Crypto-Agility Registry algorithms such as FIPS 206 `FN-DSA-512` Falcon) without halting or forking the chain.

---

## 4. Sovereign Multi-Region Production Infrastructure Blueprint

### 4.1 Live Network Topology
```
                          ┌────────────────────────────────────────┐
                          │        DNS Only (Zero Proxy MITM)      │
                          │  • quantapay.org / www / wallet / exp  │
                          │  • seed1/2/3.quantapay.org (A records) │
                          └──────┬───────────────────────┬─────────┘
                                 │ Direct TLS 1.3 (Caddy)│ Raw TCP 9000 (PQ TLS 1.3)
                                 │                       │
         ┌───────────────────────▼───────────┐           │
         │   Northern Europe — Sentry Host   │           │
         │  ┌─────────────────────────────┐  │           │
         │  │ qtp-web-01 (Sentry + Caddy) │  │◄──────────┤
         │  │ Static Site + Strict-CSP    │  │           │
         │  │ Explorer RPC: 127.0.0.1:8080│  │           │
         │  └──────────────▲──────────────┘  │           │
         └─────────────────┼─────────────────┘           │
                           │ X25519MLKEM768              │
   ┌───────────────────────┼─────────────────────────────┼───────────────────────┐
   │                       ▼                             ▼                       │
   │  qtp-se-01 (Sweden)          qtp-ro-01 (Romania)          qtp-ap-01 (SG)    │
   │  seed1.quantapay.org:9000    seed2.quantapay.org:9000     seed3:9000        │
   └───────────────────────▲─────────────────────────────▲───────────────────────┘
                           │        Tor v3 / SOCKS5      │
                 ┌─────────┴─────────────────────────────┴─────────┐
                 │  qtp-nl-01 / Danbo (Tor-only BFT Validator)     │
                 │  PQPAY_TOR_ALL=true · zero inbound clearnet     │
                 └─────────────────────────────────────────────────┘
```

### 4.2 Sovereign Resource Inventory (Testnet)
| Component | Region | Role | Exposed Ports | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `qtp-se-01` | Northern Europe (Sweden) | Rotating BFT Validator (`seed1.quantapay.org`) | TCP `9000` only | SSH via Tor `.onion` hidden service |
| `qtp-ro-01` | Eastern Europe (Romania) | Rotating BFT Validator (`seed2.quantapay.org`) | TCP `9000` only | SSH via Tor `.onion` hidden service |
| `qtp-ap-01` | Southeast Asia (Singapore) | Cross-Region BFT Validator (`seed3.quantapay.org`) | TCP `9000` only | SSH via Tor `.onion` hidden service |
| `qtp-nl-01` | Europe (Tor-only) | 4th BFT Validator (`PQPAY_TOR_ALL=true`) | Zero clearnet ports | IPv6 + Tor `.onion` hidden service |
| `qtp-web-01` | Northern Europe (Finland) | Independent Sentry + Caddy HTTPS | TCP `80`, `443`, `9000` | Serves `quantapay.org`, `wallet`, `explorer` |
| `quantapay/quantapay` | GitHub Public (MIT) | GitHub Actions CI + Reproducible Releases | Public Git | Source code & SHA-256 verified releases |

### 4.3 DNS Blueprint (`quantapay.org`)
| Type | Name | Target | Proxy Status | Notes |
| :---: | :--- | :--- | :---: | :--- |
| `A` | `@`, `www` | Sentry Host IP | **DNS only (Grey)** | Direct Caddy TLS 1.3 (`quantapay.org` static site) |
| `A` | `wallet` | Sentry Host IP | **DNS only (Grey)** | Direct Caddy TLS 1.3 (Zero-custody WASM Web Wallet) |
| `A` | `explorer` | Sentry Host IP | **DNS only (Grey)** | Direct Caddy TLS 1.3 (`127.0.0.1:8080` RPC proxy) |
| `A` | `seed1.quantapay.org` | Sweden Validator IP | **DNS only (Grey)** | Raw TCP `9000` PQ TLS 1.3 |
| `A` | `seed2.quantapay.org` | Romania Validator IP | **DNS only (Grey)** | Raw TCP `9000` PQ TLS 1.3 |
| `A` | `seed3.quantapay.org` | Singapore Validator IP | **DNS only (Grey)** | Raw TCP `9000` PQ TLS 1.3 |

---

## 5. Security Hardening & Operations Playbook

### 5.1 Defense-in-Depth Controls
- **Zero Proxy MITM / Direct Caddy TLS:** `pqpayd` binds `--rpc-listen=127.0.0.1:8080`; Caddy terminates TLS 1.3 directly on the Sentry host with Let's Encrypt and strict CSP headers on `wallet.quantapay.org`. Validator hosts block HTTP ports `80`, `443`, and `8080`, and accept SSH exclusively over Tor v3 `.onion` hidden services.
- **Endpoint Separation & Auth:**
  - Public read-only (`GET`, CORS-enabled): `/api/status`, `/api/blocks`, `/api/proposals`, `/healthz`.
  - Authenticated (`Authorization: Bearer <PQPAY_API_TOKEN>`, constant-time compare, NO CORS): `/api/wallet`, `/api/wallet/new`, `/api/tx/send`, `/api/gov/propose`, `/api/gov/vote`, `/api/gov/tally`.
- **OS Sandboxing (`pqpayd.service`):** Dedicated `pqpay` system user (`nologin`), `NoNewPrivileges=true`, `ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`, `ReadWritePaths=/var/lib/pqpay`, `node.key` mode `0600`, `pqpayd.env` mode `0640`.

### 5.2 Day-2 Operations Commands

**Check 3-Node Consensus Parity:**
```bash
for HOST in "https://explorer.quantapay.org"; do
  echo "=== node1 ===" && curl -s "$HOST/api/status" | grep -oE '"(height|state_root|peer_count|pq_tls_curve)":[^,]+'
done
for IP in <NODE2_IP> <NODE3_IP>; do
  echo "=== $IP ===" && ssh -i ~/.ssh/<your_ssh_key> -o IdentitiesOnly=yes ubuntu@$IP \
    "curl -s http://127.0.0.1:8080/api/status | grep -oE '\"(height|state_root|peer_count|pq_tls_curve)\":[^,]+'"
done
```

**Rotate `PQPAY_API_TOKEN` on Any Node:**
```bash
sudo sed -i "s/^PQPAY_API_TOKEN=.*/PQPAY_API_TOKEN=$(openssl rand -hex 24)/" /etc/pqpay/pqpayd.env
sudo systemctl restart pqpayd
sudo grep PQPAY_API_TOKEN /etc/pqpay/pqpayd.env
```

**Point Epoch-0 Founder Stream to an Offline Cold Wallet:**
```bash
# On an air-gapped or offline machine (NEVER paste Master Seed online):
./pqpay keygen
# Copy ONLY the qtpzk1... public address into /etc/pqpay/pqpayd.env on validator nodes:
# PQPAY_FOUNDER_ADDR=qtpzk1...
sudo systemctl restart pqpayd
```

**Zero-Loss Sovereign Node Migration:**
All validator identity and ledger state lives inside `/var/lib/pqpay/`:
1. `node.key` (32-byte post-quantum master seed, mode `0600`)
2. `checkpoint.qtp` / `kv` / `staking_kv` / `directory_kv` (verified state snapshot & DiskKV stores)

Stop `pqpayd`, copy `/var/lib/pqpay/node.key` + `/etc/pqpay/pqpayd.env` (or join fresh via P2P verified snapshot fast-sync with `node.key` preserved) to the new host, start `pqpayd`, and update the `seed*.quantapay.org` `DNS Only` `A` record.

---

## 6. Path to Mainnet Roadmap

| Phase | Milestone | Key Deliverables |
| :---: | :--- | :--- |
| **Phase 1–3** | Core Protocol & Multi-Region Mesh ✅ | Pure-Go NIST PQ crypto, Goldilocks zk-STARKs, Dandelion++, Note-Predicate VM, Bicameral Governance, `quantapay.org` + GitHub CI |
| **Phase 4–4.5** | 2-Phase ML-DSA-65 BFT & Zero-Custody Wallets ✅ | Live 4-Validator Multi-Region BFT (`Prevote → 2/3 Polka → Commit QC`), Cold CLI (`pqpay wallet`), WASM Web Wallet (`wallet.quantapay.org`), 2.06 MB air-gapped HTML, GF(256) Shamir Recovery |
| **Phase 5** | Faucet, Social Vaults & Permissionless Staking ✅ | Rate-limited Testnet Faucet, `M-of-N` Timelocked Social Recovery Vaults with Owner Veto, permissionless `ML-DSA-65` validator staking & 50% equivocation slashing |
| **Phase 6–6.5** | Unstoppable Cross-Chain Swaps & Hardening ✅ | NIST `SHA-256` HTLCs (`ETH`/`LUSD`/`DAI`/`USDC`/`USDT`/`BTC` BIP-199 P2WSH), Ephemeral Per-Swap EIP-1167 `CREATE2` Escrows, Pure-Go Tor v3 `.onion` P2P (`--tor-proxy`), Reproducible Releases, `deploy/hardened/` |
| **Phase 6.6** | Network Hardening, Multi-Currency Tax Compliance & Mobile PWA UX ✅ | P2P keepalive/idle-read timeouts, bitmap-resumable (`HaveChunksBitmap`) chunked snapshot sync with bounded `32 MiB` / `2m` auto-GC cache, viewing-key-only (`qtpvk1...`) local CSV cost-basis export (`pqpay wallet tax-export --currency=USD,EUR,GBP,CHF,JPY --from-leaf=...`), installable Mobile PWA (`manifest.webmanifest` + WASM+UI-hashed `sw.js`), QR image fallback, Dead-Man's Switch Inheritance/Cooldown Vault presets, and High-Value Send Guard |
| **Phase 6.7** | Ecosystem Commerce & Liquidity Automation ✅ | Configurable Auto-Hedge Split POS (`0/50/80/100%` + `1.5%` Max Slippage Guard + BFT-finality auto-reserve + Shift CSV export), Borderless FX Send UX (`I Pay With → QTP ~3s Rail → Recipient Receives` + local External Receiving Address Book auto-fill), Quick Swap one-tap asset/amount chips, two-sided spread-aware auto-renewing `pqpay swap maker` (`--side=BOTH`, `--spread-bps`, `--price=oracle`, `--renew-margin`, `15s` HTTP timeout, `BoundedHashSet`, graceful `SIGINT`/`SIGTERM`), Whitepaper v1.5, and `docs/MAKER_AND_POS_GUIDE.md` |
| **Phase 6.8–6.9** | Pre-Mainnet Security & Split-Boundary Native L1 Swap Escrows (`v0.23.9–v0.23.10`) ✅ | STARK v5 (`"STK\x05"`, 64 FRI queries + 16-bit PoW, blinding degrees `80`/`160`), crash-safe directory `fsync` + stale `WALRecordMeta` guard, **Split-Boundary Native L1 Shielded Atomic Swap Escrows** (`8×32-bit` Goldilocks Poseidon hashlock binding + native Go `crypto/sha256` / Ed25519 VM + zero-inflation `ZKBlock.EscrowReleases` + directed asymmetric timelocks), 0%-premine Mainnet **75%/25% Genesis auto-bonding** (`0 → 250 QTP`), strict `> 2/3` Mainnet quorum (`floor(2S/3)+1`), canonical fixed-width binary `AppStateRoot` (`v2`), and automatic WASM Web Worker linear memory recycling |
| **Phase 6.10** | Post-Audit Johnson-Bound STARK v6 & BFT/P2P Hardening (`v0.23.11-testnet`) ✅ | **Johnson-bound STARK v6 (`"STK\x06"`)**: subfield-compatible quartic tower extension $\mathbb{F}_{p^4} = \mathbb{F}_{p^2}[w]/(w^2 - u)$ (`~256-bit` DEEP-ALI / commit field), FRI rate $\rho = 1/16$ (`V6BlowupFactor = 64`), `68` deduplicated FRI queries + `16-bit` SHA3-256 PoW = **138-bit proven Johnson PQ soundness / 146-bit classical** (`~146 KB`, `~0.29s` native / `~7.5 ms` verify, independent Python second-implementation verifier updated); **BFT future-round lookahead gate** (`MaxBFTRoundLookahead = 16`); **Mode C ML-KEM implicit-rejection deterministic swap release recovery** (`ReleaseParentRoot`); **pre-bitmap snapshot chunk SHA3-256 Merkle verification**; **7200-block Mainnet genesis auto-bonding window** + epoch-boundary weight sync |
| **Phase 6.11** | 7-Round Pre-Audit Static Convergence Hardening (`v0.23.15–v0.23.21-testnet`) ✅ | **97 confirmed fixes (+ 3 Info)** converging to **`0 Critical / 0 High`**: authenticated `PendingRewardsRoot` + `AnchorQueue` rebuild in `ReplaceFromSnapshot`, duplicate-voter rejection in QCs, `bftTick` re-lock guard, `buildFullPoolSnapshot` `syncMu→persistMu` lock DAG, `Stop()` shutdown order, deterministic mutual-dial tie-break, compact block pagination & early alt-peer fallback, snapshot chunk ownership/resume hardening, overflow-safe `bits.Mul64`/`bits.Div64` monetary & fee math, exact `RedeemQUSD`/`LiquidateVault` peg & zero-dust liquidation, `StatusUnbonding` guards, WASM `parseJSUint64`, and full `-race` regression suites (`audit_r1`–`audit_r7`) |
| **Phase 6.12** | 8-Round 100%-Full Production Audit Hardening (`v0.23.22-testnet`, 134 Files) ✅ | **117 cumulative fixes (+ 3 Info)** — **0 Critical** across all 134 production files; STARK v6 + Python verifier (Pass 3) and ZKPool/DiskKV/Staking/Monetary/Governance/Runtime (Pass 4) **0 findings**; Round-8 landed 20 fixes (5 High, 5 Medium, 10 Low): compact block header sig/QC verification & backup headers (`R8-P2-1`), post-validation `MarkBlockSeen` (`R8-P2-2`), JSON leading-whitespace guard (`R8-P2-3`), orderbook `StatusEscrowClaimed` completion (`R8-P5-1`), `ceilQTPAtomic` finite/loop guard (`R8-P5-2`), ZEC minimal `OP_1..OP_16` push (`R8-P5-3`), EVM `termsKey` front-run overwrite/cleanup (`R8-P5-4`), `scanserver` `saveMu` serialization (`R8-P6-1`), strict `handleVote` & exact `2^56` float guards (`R8-P6-2`/`R8-P6-3`), atomic `wallet.reserveNotes` (`R8-P7-1`), CLI SHA-256 HTLC & chunked nullifier checks (`R8-P8-1`/`R8-P8-2`), SSE `EscrowReleases` & lock-safe capture (`R8-P1-1`), checkpoint fallback WAL write (`R8-P1-2`), critical `stateOpPool` eviction (`R8-P1-3`), Snowman `seenVotes` pruning & equivocator exclusion (`R8-P1-4`/`R8-P1-5`), Web Wallet Maker/Taker XMR key-share separation & pending-spent preview (`R8-P9-1`/`R8-P9-2`) |
| **Phase 7** | Independent Security Audit & Bug Bounty | Formal review of `pkg/stark` AIR/FRI soundness, `pkg/node/bft.go`, `contracts/evm/`, `pkg/p2p` DoS resistance, and public bug bounty |
| **Phase 8** | Fair-Launch Mainnet Genesis | Public reproducible `genesis.json`, 0% pre-mine verification, canonical 3s mainnet monetary policy (`--mainnet-monetary`) + Day-0→90 progressive `MinStake`, independent community validator set |

> **STARK Soundness Basis Note:** STARK v6 targets **138-bit post-quantum (146-bit classical)** security under the **proven Johnson list-decoding bound** (`Guruswami–Sudan m = 8`) using the quartic extension tower $\mathbb{F}_{p^4}$ (`~256-bit` DEEP-ALI & commit field), FRI rate $\rho = 1/16$ (`64×` blowup), `68` queries, and `16`-bit SHA3-256 PoW grinding — yielding compact `~146 KB` 1-in/2-out shielded proofs (`~289 ms` native prove / `~7.5 ms` verify), while preserving full backward-compatible verification of legacy v3/v4/v5 proofs.

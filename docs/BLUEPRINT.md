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
- **Censorship-Resistant Cross-Chain Atomic Swaps (`pkg/swap`, `contracts/evm/`)**: NIST `SHA-256` (`OpSHA256 = 0x31`) HTLCs supporting native `ETH`/`POL`, immutable zero-blacklist `LUSD`, `DAI`, pure-Go Bitcoin BIP-199 P2WSH (`OP_SHA256` `bc1q...`), and USDT-void-return-safe `USDC`/`USDT`, backed by zero-admin EIP-1167 Minimal Proxy **`CREATE2` Per-Swap Escrows** (`QuantaPayEphemeralEscrow.sol`).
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

## 4. Multi-Cloud Production Infrastructure Blueprint

### 4.1 Live Network Topology
```
                          ┌────────────────────────────────────────┐
                          │             Cloudflare Edge            │
                          │  • quantapay.org (Workers Static, $0)  │
                          │  • explorer.quantapay.org (Tunnel TLS) │
                          │  • seed1/2/3.quantapay.org (DNS Only)  │
                          └──────┬───────────────────────┬─────────┘
                                 │ QUIC/TLS Tunnel       │ Raw TCP 9000 (PQ TLS 1.3)
                                 │ (Zero open HTTP ports)│
         ┌───────────────────────▼───────────┐           │
         │   Oracle Cloud — US San Jose      │           │
         │  ┌─────────────────────────────┐  │           │
         │  │ quantapay-node1 (Validator) │  │◄──────────┤
         │  │ seed1.quantapay.org:9000    │  │           │
         │  │ RPC: 127.0.0.1:8080 (local) │  │           │
         │  └──────────────▲──────────────┘  │           │
         │                 │ PQ TLS 1.3      │           │
         │  ┌──────────────▼──────────────┐  │           │
         │  │ quantapay-node2 (Relay)     │  │◄──────────┤
         │  │ seed2.quantapay.org:9000    │  │           │
         │  └──────────────▲──────────────┘  │           │
         └─────────────────┼─────────────────┘           │
                           │ Cross-Cloud X25519MLKEM768  │
         ┌─────────────────▼─────────────────┐           │
         │   Google Cloud — US Oregon ($0)   │           │
         │  ┌─────────────────────────────┐  │           │
         │  │ quantapay-node3 (e2-micro)  │◄─┼───────────┘
         │  │ seed3.quantapay.org:9000    │  │
         │  │ 30GB pd-standard + 2GB swap │  │
         │  └─────────────────────────────┘  │
         └───────────────────────────────────┘
```

### 4.2 Cloud Resource Inventory (Testnet)
| Component | Provider / Region | Spec | Exposed Ports | Role |
| :--- | :--- | :--- | :--- | :--- |
| `quantapay-node1` | OCI `us-sanjose-1` (`AD-1`) | `VM.Standard.E5.Flex` (1 OCPU, 8 GB, Ubuntu 24.04) | TCP `22`, `9000` only | Rotating BFT Validator + Testnet Faucet + `cloudflared` Explorer origin |
| `quantapay-node2` | OCI `us-sanjose-1` (`AD-1`) | `VM.Standard.E5.Flex` (1 OCPU, 4–8 GB, Ubuntu 24.04) | TCP `22`, `9000` only | Rotating BFT Validator (`seed2.quantapay.org`) |
| `quantapay-node3` | GCP `us-west1-b` (Oregon) | Always Free `e2-micro` + 30 GB `pd-standard` + 2 GB swap | TCP `22`, `9000` only | Cross-Cloud Rotating BFT Validator (`seed3.quantapay.org`) |
| `quantapay-site` | Cloudflare Workers Static Assets | Unlimited free static requests (`$0/mo`) | HTTPS `443` | `quantapay.org`, `/whitepaper.html`, `/wallet-guide.html` |
| `wallet-quantapay` | Cloudflare Workers Static Assets | Unlimited free static requests (`$0/mo`) | HTTPS `443` | `wallet.quantapay.org` (Zero-Custody WASM + Offline HTML + MetaMask Swaps) |
| `quantapay-node1` Tunnel | Cloudflare Zero Trust Free | `cloudflared` (`$0/mo`) → `http://127.0.0.1:8080` | Outbound only | `https://explorer.quantapay.org` |
| `quantapay/quantapay` | GitHub Public (MIT) | GitHub Actions CI + Ephemeral Reproducible Releases | Public Git | Source code & SHA-256 verified releases |

### 4.3 Cloudflare DNS Blueprint (`quantapay.org`)
| Type | Name | Target | Proxy Status | Notes |
| :---: | :--- | :--- | :---: | :--- |
| Worker | `quantapay.org` | `quantapay-site` | Proxied | Official landing page, whitepaper v1.2, wallet guide |
| Worker | `wallet.quantapay.org` | `wallet-quantapay` | Proxied | Zero-custody WASM Web Wallet & offline HTML bundle |
| Tunnel | `explorer.quantapay.org` | `quantapay-node1` tunnel | Proxied | HTTPS Explorer (`http://127.0.0.1:8080`) |
| `A` | `seed1.quantapay.org` | `<NODE1_PUBLIC_IP>` | **DNS only (Grey)** | Required for raw TCP `9000` PQ TLS 1.3 |
| `A` | `seed2.quantapay.org` | `<NODE2_PUBLIC_IP>` | **DNS only (Grey)** | Required for raw TCP `9000` PQ TLS 1.3 |
| `A` | `seed3.quantapay.org` | `<NODE3_PUBLIC_IP>` | **DNS only (Grey)** | Required for raw TCP `9000` PQ TLS 1.3 |

---

## 5. Security Hardening & Operations Playbook

### 5.1 Defense-in-Depth Controls
- **Zero Plaintext HTTP Exposure:** `pqpayd` defaults to `--rpc-listen=127.0.0.1:8080`; OCI & GCP firewalls block TCP `80`, `443`, and `8080`. All browser traffic flows over TLS 1.3 through Cloudflare Tunnel.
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

**Zero-Loss Cloud Migration (e.g., Moving Off 30-Day OCI Trial):**
All node state lives in just **two files** inside `/var/lib/pqpay/`:
1. `node.key` (32-byte post-quantum master seed, mode `0600`)
2. `state.json` (atomic persisted Merkle outputs, nullifiers, runtime state)

Stop `pqpayd`, copy `/var/lib/pqpay/{node.key,state.json}` + `/etc/pqpay/pqpayd.env` to the new host (e.g., Always Free OCI PAYG `VM.Standard.A1.Flex`, GCP `e2-micro`, or Hetzner `CAX11`), start `pqpayd`, and update the `seed*.quantapay.org` DNS `A` record.

---

## 6. Path to Mainnet Roadmap

| Phase | Milestone | Key Deliverables |
| :---: | :--- | :--- |
| **Phase 1–3** | Core Protocol & Multi-Cloud Mesh ✅ | Pure-Go NIST PQ crypto, Goldilocks zk-STARKs, Dandelion++, Note-Predicate VM, Bicameral Governance, `quantapay.org` + GitHub CI |
| **Phase 4–4.5** | 2-Phase ML-DSA-65 BFT & Zero-Custody Wallets ✅ | Live 3-Validator Multi-Cloud BFT (`Prevote → 2/3 Polka → Commit QC`), Cold CLI (`pqpay wallet`), WASM Web Wallet (`wallet.quantapay.org`), 2.06 MB air-gapped HTML, GF(256) Shamir Recovery |
| **Phase 5** | Faucet, Social Vaults & Permissionless Staking ✅ | Rate-limited Testnet Faucet, `M-of-N` Timelocked Social Recovery Vaults with Owner Veto, permissionless `ML-DSA-65` validator staking & 50% equivocation slashing |
| **Phase 6–6.5** | Unstoppable Cross-Chain Swaps & Hardening ✅ | NIST `SHA-256` HTLCs (`ETH`/`LUSD`/`DAI`/`USDC`/`USDT`/`BTC` BIP-199 P2WSH), Ephemeral Per-Swap EIP-1167 `CREATE2` Escrows, Pure-Go Tor v3 `.onion` P2P (`--tor-proxy`), Reproducible Releases, `deploy/hardened/` |
| **Phase 7** | Independent Security Audit & Bug Bounty | Formal review of `pkg/stark` AIR/FRI soundness, `pkg/node/bft.go`, `contracts/evm/`, `pkg/p2p` DoS resistance, and public bug bounty |
| **Phase 8** | Fair-Launch Mainnet Genesis | Public reproducible `genesis.json`, 0% pre-mine verification, canonical 3s mainnet monetary policy (`--mainnet-monetary`) + Day-0→90 progressive `MinStake`, independent community validator set |

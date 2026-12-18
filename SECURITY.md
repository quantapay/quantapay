# Security Policy & Coordinated Vulnerability Disclosure (CVD)

## Pre-Mainnet Research Status

QuantaPay (`QTP`) is currently an open-source research testnet. Independent third-party cryptographic and security audits have **not yet been completed** (see [`audit/SECURITY_AUDIT_SCOPE.md`](audit/SECURITY_AUDIT_SCOPE.md)). Do not use testnet keys or binaries to protect real financial value.

---

## Reporting a Vulnerability

If you discover a security vulnerability — including zk-STARK soundness bugs, AIR constraint under-constraining, post-quantum signature/KEM misuse, BFT consensus/slashing bypasses, monetary supply-cap violations, ChainID/replay bugs, or P2P/RPC memory/CPU DoS vectors — please report it privately rather than opening a public issue:

- **Only Accepted Channel**: GitHub **Private Vulnerability Reporting** ([https://github.com/quantapay/quantapay/security/advisories/new](https://github.com/quantapay/quantapay/security/advisories/new) — "Security" tab -> "Report a vulnerability").

Please include:
1. A clear description of the affected package and concrete exploit impact.
2. Minimal reproduction steps or a failing Go test case (`go test -race`).
3. Any suggested mitigation or patch (optional).

---

## Coordinated Vulnerability Disclosure (CVD) Process & SLAs

| Severity | Scope Examples | Initial Ack | Target Fix / Patch |
| :--- | :--- | :---: | :---: |
| **Critical** | Unsound zk-STARK / inflation / supply cap bypass / double-spend / RCE / BFT safety break | <= 24h | Emergency Canary + Rolling patch via signed release |
| **High** | Privacy leak (ViewTag/KEM/Dandelion++), slashing bypass, chain halt / remote crash DoS | <= 48h | Priority patch within 7 days |
| **Medium** | Single-node memory/CPU DoS, RPC rate-limit bypass, wallet UX phishing edge cases | <= 72h | Next scheduled release |
| **Low** | Hardening improvements, non-exploitable warnings, documentation discrepancies | <= 72h | Batched into standard releases |

**Disclosure Policy**:
- We coordinate embargoed fixes with reporters prior to publishing a GitHub Security Advisory (`GHSA`).
- Emergency consensus or cryptography patches are rolled out via deterministic, reproducible builds signed with M-of-N ML-DSA-87 release manifests (Canary Wave 0 -> Rolling Waves 1..3), while preserving validator sovereignty (`PQPAY_VISOR_AUTO_UPGRADE=false` opt-out).
- Reporters receive public credit (pseudonymous or named, per reporter preference) upon coordinated publication.

---

## Public Research Testnet Bug Bounty Program (Phase 1 Closed — $3,700 Paid)

> **Status (2026-12-15)**: **Phase 1 is now closed / pool exhausted.** The original `$3,000 USD` equivalent pool was expanded to **`$3,700 USD`** to fairly reward all qualifying first-reporter findings patched in `v0.23.7-testnet` and `v0.23.8-testnet`.
>
> We continue to welcome responsible private disclosures via GitHub **Private Vulnerability Reporting** for public **GHSA credit / Security Hall of Fame recognition**. Paid **Phase 2** bounty rounds (e.g., ahead of Mainnet code freeze) will be announced separately with dedicated scope and caps.

For reference, the Phase 1 severity tiers were:

| Severity | Reward | Qualifying Scope Examples |
| :--- | :---: | :--- |
| **Critical** | **`$1,500`** | `pkg/stark` soundness breaks (forged proof / inflation / `21M` cap bypass / double-spend), BFT safety breaks (fork or equivocation bypass), `contracts/evm` atomic swap escrow fund theft or permanent lock |
| **High** | **`$400`** | Locally reproducible remote node crash or unbounded memory/CPU DoS, spend-key leak, `ViewTag` / `ML-KEM` / stealth privacy break, slashing bypass |
| **Medium** | **`$150`** | Reproducible sync/snapshot stall, atomic swap state mismatch, Web Wallet strict CSP bypass or high-severity signing UX flaw |

- **Zero-KYC Payouts**: Paid in **Monero (`XMR`)** or **`USDC`** (Base / Arbitrum / Ethereum) after reproducible confirmation and coordinated patch verification. Optionally, reporters may also elect post-Mainnet `QTP` recognition from the constitutional **10% Founder & Core Development stream** (no pre-mine).
- **Rules of Engagement**:
  - **First Valid Report Wins**: Only the first reporter for a given root cause is eligible (duplicates are ineligible).
  - **Local Reproduction Required — No Live Attacks**: Do not run volumetric DDoS, faucet spam, or destructive infrastructure attacks against live public testnet nodes; reproduce DoS and consensus exploits locally via `go test` or `pqpay devnet`.
  - **Private Disclosure**: Submit privately via GitHub **Private Vulnerability Reporting** with a reproducible PoC or failing `go test -race` / Python test; premature public disclosure disqualifies eligibility.
  - **Mandatory Reproducible PoC / Zero Tolerance for AI Spam**: Reports must pinpoint real file paths, symbols, and a working local reproduction (`go test`, Python PoC, or Foundry/Solidity test). Generic LLM-generated essays ("AI slop"), hallucinated functions/packages, theoretical claims without exploit impact, and automated scanner noise are strictly ineligible and will be closed immediately without payout.
  - **Out of Scope**: Third-party hosting/DNS/CDN issues, volumetric DDoS against live testnet nodes, and known pre-Mainnet gaps already listed in [`audit/SECURITY_AUDIT_SCOPE.md`](audit/SECURITY_AUDIT_SCOPE.md).

---

## Large-Holder & Cold-Storage Operational Security

Browser-based Web Wallets (`wallet.quantapay.org`) run 100% client-side Go-WASM with zero server key custody, strict Content-Security-Policy (CSP), and Multi-Sentry `StateRoot` verification. However, **any live HTTPS web origin carries residual server-compromise / JavaScript supply-chain risk** for high-value holdings.

For meaningful value (especially on Mainnet):
1. **Air-Gapped Offline HTML Wallet**: Download `quantapay-wallet-offline.html` from a signed GitHub Release, verify its SHA-256 checksum against `SHA256SUMS.txt`, and run it on an offline device.
2. **Standalone Cold CLI (`pqpay wallet`)**: Build deterministically from source (`CGO_ENABLED=0 go build -trimpath -buildvcs=false`) or verify the signed release binary, and store keys offline with `2-of-3` GF(256) Shamir recovery shares (`pqpay wallet split`).
3. **Validator Hot/Cold Key Separation**: Always supply an offline cold `--reward-addr qtpzk1...` to `pqpay init-validator` so 80% block rewards stream directly to cold storage while hot `node.key` holds zero spendable treasury.

---

## Node & Sentry Hardening Defaults

- **Loopback Admin RPC**: `pqpayd` binds HTTP JSON-RPC to `127.0.0.1:8080` by default; expose public traffic only through TLS-terminating Caddy (`deploy/hardened/Caddyfile.sentry`) with read-only static assets.
- **Built-In L7 HTTP RPC Rate Limiter**: `pqpayd` enforces a bounded-memory per-IP token bucket (`20 req/s`, burst `60`, configurable via `--rpc-rate-limit` / `--rpc-rate-burst`) with loopback & `/healthz` exemptions to shield single-Sentry VPS deployments from L7 floods.
- **Cross-Network Isolation (`ChainID`)**: Strict Mainnet (`quantapay-mainnet-1`) enforces cryptographic `ChainID` binding across P2P handshakes (`pqpay.peer.auth.v2`), `ZKTransaction.SigHash`, `ZKBlock.HeaderDigest`, and `genesis.json` SHA3-256 verification (`pqpay genesis verify`).
- **Bearer Auth**: `/api/wallet` and all mutating admin endpoints require a constant-time verified Bearer `PQPAY_API_TOKEN`.
- **Tor-Only Validators**: Validators can run with `--tor` (`0` inbound clearnet TCP ports, Tor v3 `.onion` peering) behind separate VMs from public Sentries.
- **Zero Secrets in Git**: Never commit `node.key`, `state.json`, `pqpayd.env`, `visor.env`, or wallet `Master Seed` hex strings.

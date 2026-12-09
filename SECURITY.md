# Security Policy & Coordinated Vulnerability Disclosure (CVD)

## Pre-Mainnet Research Status

QuantaPay (`QTP`) is currently an open-source research testnet. Independent third-party cryptographic and security audits have **not yet been completed** (see [`audit/SECURITY_AUDIT_SCOPE.md`](audit/SECURITY_AUDIT_SCOPE.md)). Do not use testnet keys or binaries to protect real financial value.

---

## Reporting a Vulnerability

If you discover a security vulnerability — including zk-STARK soundness bugs, AIR constraint under-constraining, post-quantum signature/KEM misuse, BFT consensus/slashing bypasses, monetary supply-cap violations, ChainID/replay bugs, or P2P/RPC memory/CPU DoS vectors — please report it privately rather than opening a public issue:

- **Preferred**: GitHub **Private Vulnerability Reporting** ("Security" tab -> "Report a vulnerability").
- **Email**: `security@quantapay.org`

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

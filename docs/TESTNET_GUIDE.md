# QuantaPay (`QTP`) Public Research Testnet Guide & Test Cases

**Active Release:** `v0.23.22-testnet` · **Chain ID:** `quantapay-testnet-1` · **Consensus:** HotStuff Linear O(N) ML-DSA-65 BFT (4 Sovereign Validators · 3/4 QC) · **ZK:** Goldilocks STARK v6 (`F_{p^4}`, `ρ = 1/16`, `138-bit` PQ Johnson soundness)

> **Important Notice:** QuantaPay is an open research testnet. Testnet `QTP` tokens carry **zero monetary value**, are not offered for sale, and ledger state may be reset prior to mainnet launch. Never reuse mainnet or real-money passphrases or seeds.

---

## Live Public Endpoints & Seeds

| Resource | URL / Endpoint | Purpose |
| :--- | :--- | :--- |
| Website & Docs | `https://quantapay.org` | Overview, Technical Whitepaper, Blueprint, Wallet & Testnet Guides |
| Web Wallet (WASM) | `https://wallet.quantapay.org` | Zero-custody client-side Goldilocks zk-STARK v4 wallet + Swap Orderbook UI |
| Live Explorer & RPC | `https://explorer.quantapay.org` | Block explorer, live telemetry (`/api/status`), validators (`/api/validators`), and faucet |
| Seed 1 (Northern Europe · Sweden) | `seed1.quantapay.org:9000` | Rotating BFT Validator · PQ TLS 1.3 (`X25519MLKEM768`) |
| Seed 2 (Eastern Europe · Romania) | `seed2.quantapay.org:9000` | Rotating BFT Validator · PQ TLS 1.3 (`X25519MLKEM768`) |
| Seed 3 (Southeast Asia · Singapore) | `seed3.quantapay.org:9000` | Cross-Region Rotating BFT Validator · PQ TLS 1.3 (`X25519MLKEM768`) |
| Seed 4 (Tor Hidden Service) | `.onion` (`PQPAY_TOR_ALL=true`) | Zero-inbound-port 4th BFT Validator |

---

## Track 1 — Zero-Custody Wallet & Privacy UX (2–5 min)

Designed for general testers and wallet users. Requires only a modern browser.

### TC-1.1 Create & Unlock Zero-Custody WASM Wallet
1. Open [https://wallet.quantapay.org](https://wallet.quantapay.org) and confirm the status indicator reaches **`PQ-WASM Ready`**.
2. Create a new wallet (optionally protected by AES-256-GCM with 310,000 PBKDF2 iterations + 15-minute auto-lock, or leave passphrase blank for RAM-only ephemeral testing).
3. Copy your `qtpzk1...` stealth address and 24-word mnemonic phrase.

### TC-1.2 Faucet Claim & Local Shielded Note Sync
1. Claim testnet funds via the Web Wallet faucet button or CLI:
   ```bash
   pqpay faucet --address=qtpzk1... --rpc=https://explorer.quantapay.org
   ```
   *(Testnet faucet grants `10 QTP` per request with a 1-hour cooldown.)*
2. Click **Sync Shielded Notes** in the Web Wallet (or run `pqpay wallet balance --file=my-wallet.json --rpc=https://explorer.quantapay.org`).
3. Confirm the local `ML-KEM-1024` + 1-byte `ViewTag` scan decrypts the incoming `10 QTP` note and updates your shielded balance.

### TC-1.3 Private Shielded Transfer (Browser WASM zk-STARK v4) & Selective Receipt
1. Create a second wallet (or use a peer's `qtpzk1...` address).
2. Send a private shielded transaction (e.g., `1.5 QTP` + encrypted memo). Confirm the Goldilocks zk-STARK v4 proof generates client-side in WebAssembly (~1s) and finalizes on-chain in ~3s.
3. Verify that Explorer public blocks show only Poseidon commitments and nullifiers (zero plaintext sender, receiver, or amount).
4. Export and verify a selective payment receipt:
   ```bash
   pqpay proof verify --proof=qtppayproof1... --to=qtpzk1... --rpc=https://explorer.quantapay.org
   ```

### TC-1.4 Quantum-Safe `2-of-3` GF(256) Shamir Backup & Recovery
1. Open **Un-losable Recovery (Shamir)** → **Generate Quantum-Safe Recovery Shares** (`2-of-3`) → click **Self-Test Recovery Math**.
2. Confirm cross-compatibility between browser and CLI:
   ```bash
   pqpay wallet split --file=my-wallet.json --threshold=2 --shares=3
   pqpay wallet recover --file=restored.json "qtpshare1-..." "qtpshare1-..."
   pqpay wallet address --file=restored.json
   ```
3. Verify any 2 shares restore the exact same `qtpzk1...` address, while 1 share reveals 0 bits.

### TC-1.5 Air-Gapped Offline HTML Wallet
1. Download `quantapay-wallet-offline.html` and `SHA256SUMS.txt` from [GitHub Releases (`v0.23.22-testnet`)](https://github.com/quantapay/quantapay/releases/tag/v0.23.22-testnet).
2. Verify SHA-256 checksum locally, disconnect network/Wi-Fi, open the HTML file locally, and verify keygen, Shamir split/recover, and note inspection work 100% offline.

### TC-1.6 Installable Mobile PWA, QR Image Fallback & High-Value Send Guard
1. Open [https://wallet.quantapay.org](https://wallet.quantapay.org) on desktop or mobile and click **Install App** (or *Add to Home Screen*) to install the zero-custody Progressive Web App (`manifest.webmanifest` + WASM-hashed deterministic `sw.js` app shell).
2. Open **Send Private QTP** -> **Scan QR** and verify live camera scanning, **Upload QR Image** screenshot decoding, and quick-paste parsing for `pay@domain.com`, `@handle`, `quantapay:`, and `qtpinv1...` payloads.
3. Confirm the local **High-Value Cooldown Guard** (default `>= 100 QTP`, configurable via *Set Threshold*) prompts a 5-second safety review modal before generating an irreversible zk-STARK transaction.

---

## Track 2 — Commerce, Recovery Vaults, Subscriptions & Atomic Swaps (5–10 min)

Build `pqpay` from source or download the verified `v0.23.22-testnet` CLI binary to test Layer-1 application primitives against `https://explorer.quantapay.org`:

### TC-2.1 Email-Style Addresses (`pay@yourdomain.com`), `@handles` & Short Pointers
Instead of sharing a 3,000+ character post-quantum `qtpzk1...` stealth address, recipients can accept private payments just like an email address (`pay@yourdomain.com` — **free, zero L1 bloat** via signed `/.well-known/quantapay.json` or DNS TXT), via an on-chain `@handle`, or via a deterministic 69-char `qtp1s...` short pointer:
```bash
# 1) Email-style self-hosted payment address (FREE, 0 L1 bloat):
pqpay directory domain-init --key=my-wallet.json --id=pay@yourdomain.com

# 2) On-chain @handle & 69-char SHA3-verified qtp1s... pointer:
pqpay directory pointer --key=my-wallet.json
pqpay directory register --key=my-wallet.json --handle=@alice --label="Testnet Alice" --rpc=https://explorer.quantapay.org
pqpay directory resolve --query=@alice --rpc=https://explorer.quantapay.org
```
Confirm `pay@yourdomain.com` generation (HTTPS `.well-known` + DNS TXT format), `@handle`, and `qtp1s...` pointer resolution work seamlessly.

### TC-2.2 Stateless Invoices & Read-Only Viewing Key Scan Server
```bash
pqpay wallet viewkey --file=my-wallet.json
pqpay invoice create --to=qtpzk1... --amount=2.5 --memo="order-101"
pqpay scan-server --rpc=https://explorer.quantapay.org --listen=127.0.0.1:8090 --view-key=qtpvk1...
```
Confirm `pqpay scan-server` syncs incoming shielded outputs using only the read-only `qtpvk1...` viewing key (zero spend keys on server).

### TC-2.3 Timelocked `M-of-N` Dead-Man's Switch Inheritance, Cooldown & Social Vaults (`ML-DSA-87`)
Test one-click **Family Inheritance (Dead-Man's Switch: 1 Year / 90 Days)** and **High-Value Cooldown (24 Hours)** presets with live block-to-time countdowns in the Web Wallet (`Social Vault` tab) or via CLI:
```bash
pqpay vault create --file=owner.json --label="Cold-Vault" --guardians=<pk1>,<pk2>,<pk3> --threshold=2 --delay=6 --rpc=https://explorer.quantapay.org
pqpay vault approve --file=guardian1.json --vault=<id> --new-owner-pk=<hex> --new-owner-addr=qtpzk1... --rpc=https://explorer.quantapay.org
pqpay vault cancel --file=owner.json --vault=<id> --initiated-height=<h> --rpc=https://explorer.quantapay.org
```
Test both happy-path threshold execution after `--delay` blocks and the Owner Veto path (`cancel`) halting a recovery attempt before timelock expiry.

### TC-2.4 Native Zero-Custody L1 Subscriptions
```bash
pqpay sub list --rpc=https://explorer.quantapay.org
```
Test creating, pulling, topping up, and 1-click canceling an L1 subscription (`pqpay sub create|pull|topup|cancel`), verifying zero-debt grace periods when balance is insufficient.

### TC-2.5 Cross-Chain HTLC Swaps, Auto-Hedge Split POS (Slippage Guard) & Maker Bot
```bash
pqpay swap secret
pqpay swap offers --rpc=https://explorer.quantapay.org
pqpay swap maker --file=maker.json --side=BOTH --asset=USDC --price=1.00 --spread-bps=50 --renew-margin=60 --min=10 --max=500 --available=1000 --once --rpc=https://explorer.quantapay.org
```
Test **Merchant POS** (`0/50/80/100%` Auto-Hedge split + **1.5% Max Slippage Guard** blocking rogue thin-book bids + **Export Shift CSV**), one-tap **Quick Swap** asset/amount chips (`wallet.quantapay.org`), two-sided auto-renewing maker quoting with clean `SIGINT`/`SIGTERM` offer cancellation ([MAKER_AND_POS_GUIDE.md](MAKER_AND_POS_GUIDE.md)), plus Monero 2-of-2 split-key and Bitcoin/Zcash P2WSH/P2SH HTLC scripts.

### TC-2.6 Multi-Currency Selective Tax Compliance Export (`qtpvk1...`)
Export RFC-4180 CSV cost-basis records (`USD, EUR, GBP, CHF, JPY`) using **only** a read-only viewing key (zero spend keys on disk/memory; use `--from-leaf=<idx>` to skip blocks prior to wallet birthday):
```bash
pqpay wallet tax-export --view-key=qtpvk1... --currency=USD,EUR --from-leaf=0 --rpc=https://explorer.quantapay.org --out=qtp-tax.csv
```
Verify each incoming note records block height, UTC receipt timestamp, net QTP amount, encrypted memo classification, and SHA-256 checksum.

---

## Track 3 — Node & Validator Operators (10–15 min)

Requirements: Linux `amd64` or `arm64`, ~2 GB RAM recommended (or `GOMEMLIMIT=1050MiB GOGC=50` on compact 1.5 GB VMs), TCP `9000` outbound (and inbound `9000` for public peers, or `--tor` for Tor-only zero-inbound validators).

### TC-3.1 Verify Release Checksums (Zero `curl | bash`)
Download `pqpay-linux-amd64` (or `arm64`), `pqpayd-linux-amd64`, `pqpay-visor-linux-amd64`, and `SHA256SUMS.txt` from [v0.23.22-testnet](https://github.com/quantapay/quantapay/releases/tag/v0.23.22-testnet):
```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
```

### TC-3.2 Safe Zero-Touch Bootstrap (Sync-Only & Tor-Only Modes)
```bash
# Clearnet / standard node:
sudo pqpay init-validator --network testnet --moniker my-validator --reward-addr qtpzk1... --apply

# OR Tor-only hidden validator (zero inbound ports, requires local Tor SOCKS5 127.0.0.1:9050):
sudo pqpay init-validator --network testnet --moniker my-tor-val --reward-addr qtpzk1... --tor --apply
```
Note: If running a Tor-only validator (`PQPAY_TOR_ALL=true`), configure `SocksPort 127.0.0.1:9050 IsolateDestAddr IsolateDestPort` in `/etc/tor/torrc` so P2P streams do not share a single stalled circuit.

### TC-3.3 Verify P2P Keepalive, Bitmap Resumable Snapshot Fast-Sync & Security Posture
```bash
pqpay init-validator --check --rpc http://127.0.0.1:8080
curl -s http://127.0.0.1:8080/api/status | grep -E '"(height|node_version|state_root|active_validators)"'
```
Confirm `Overall Healthy: true`, `MsgPing`/`MsgPong` idle circuit keepalive + **per-chunk Merkle-authenticated bitmap resumable snapshot fast-sync** (with automatic TTL memory eviction), `stark_version: 6`, `node_version` matching `v0.23.22-testnet`, and `height` + `state_root` matching [https://explorer.quantapay.org/api/status](https://explorer.quantapay.org/api/status).

### TC-3.4 Permissionless On-Chain Staking Lifecycle
Once synced and funded with >= `100 QTP` (testnet bond minimum):
```bash
pqpay validator list --rpc=https://explorer.quantapay.org
pqpay validator register --key=/var/lib/pqpay/node.key --moniker=my-validator --stake=100 --reward=qtpzk1... --rpc=https://explorer.quantapay.org
# Later, to exit cleanly before stopping your node:
pqpay validator unbond --key=/var/lib/pqpay/node.key --rpc=https://explorer.quantapay.org
```
Confirm validator transition (`PENDING` -> `ACTIVE` at epoch boundary -> `UNBONDING` on exit) without interrupting network liveness.

---

## Track 4 — Cryptographers & Red-Team Security Testing (15–30 min)

Independent verification and adversarial testing are strongly encouraged. See [SECURITY_AUDIT_SCOPE.md](../audit/SECURITY_AUDIT_SCOPE.md) for full threat model details.

### TC-4.1 Independent Pure-Python STARK v4 & 21M Supply Audit
```bash
git clone https://github.com/quantapay/quantapay.git && cd quantapay
make audit-verify
```
Verifies the Go Goldilocks zk-STARK v4 proofs and 21,000,000 QTP monetary invariants using the independent pure-Python verifier (`audit/verifier_py/verify_stark.py`, Barycentric Lagrange / zero shared code with Go) plus the Go `-race` test suite.

### TC-4.2 Reproducible Build Parity
```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o pqpayd-local ./cmd/pqpayd
sha256sum pqpayd-local
```
Compare your locally built binary's SHA-256 against `SHA256SUMS.txt` on the GitHub Release.

### TC-4.3 Local Benchmarks & Adversarial Devnet
```bash
GOMAXPROCS=2 go test -race -count=1 ./...
go run ./cmd/pqpay zkbench --txs=8
go run ./cmd/pqpay gov
go run ./cmd/pqpay devnet --validators=5 --txs=15
```

### Explicit Red-Team Attack Targets
| Target Area | What to Attempt to Break |
| :--- | :--- |
| **Shielded Conservation & Replay** | Double-spending a nullifier, overflowing uint64 amounts, or spending uncommitted notes |
| **Goldilocks STARK v6 / `BlockAggAIR` / `VoteAIR`** | Submitting forged/truncated FRI proofs, low-query proofs, or out-of-field witnesses |
| **Constitutional & Epoch Monetary Locks** | Exceeding `21,000,000 QTP` cap, tampering with validator/founder epoch payout amounts, or passing inflation governance proposals |
| **BFT Consensus & P2P DoS Guard** | Double-voting (`SlashEquivocation` 50% slash), forged `PQ TLS 1.3` / `ML-DSA-87` handshakes, snapshot corruption, or P2P flood attacks |
| **Web Wallet CSP & Client Isolation** | Bypassing strict `Content-Security-Policy` headers on `wallet.quantapay.org` or leaking spend keys over RPC |

### Public Research Testnet Bug Bounty (Phase 1 Closed — $3,700 Paid)
> **Status (2026-12-15):** Phase 1 is now closed / pool exhausted. The original `$3,000 USD` pool was expanded to **`$3,700 USD`** to reward all qualifying first-reporter findings patched in `v0.23.7-testnet` and `v0.23.8-testnet` (see the [Phase 1 Security Postmortem](POSTMORTEM_PHASE1_STARK_V6.md)). Private disclosures via GitHub Private Security Advisories remain open for **GHSA credit / Security Hall of Fame recognition**; paid Phase 2 bounty rounds will be announced separately ahead of Mainnet code freeze.

For reference, the Phase 1 zero-KYC severity tiers (`XMR` / `USDC`) were:

| Severity | Reward | Qualifying Examples |
| :--- | :---: | :--- |
| **Critical** | **`$1,500`** | `pkg/stark` soundness break (`21M` cap / forged proof / double-spend), BFT fork / equivocation bypass, `contracts/evm` escrow theft or permanent lock |
| **High** | **`$400`** | Reproducible remote crash / DoS, spend-key or stealth/ViewTag privacy leak, slashing bypass |
| **Medium** | **`$150`** | Reproducible sync/snapshot stall, swap state mismatch, Web Wallet strict CSP bypass |

- **Rules**: Reproduce DoS/consensus bugs locally via `go test` / `pqpay devnet` (no destructive attacks on live public testnet servers). See full disclosure policy in [SECURITY.md](../SECURITY.md).

---

## Where to Report Results & Findings

| Category | Channel | Notes |
| :--- | :--- | :--- |
| **Critical Security / Consensus / Crypto Bugs** | **[GitHub Private Security Advisory](https://github.com/quantapay/quantapay/security/advisories/new)** | **Do not open public issues** for exploitable bugs; see [SECURITY.md](../SECURITY.md). |
| **Reproducible Software Bugs / UI Issues** | **[GitHub Issues](https://github.com/quantapay/quantapay/issues)** | Include release version, commit/OS, reproduction steps, and `/api/status` height. |
| **Test Reports, Validator Setup & Ideas** | **[GitHub Discussions](https://github.com/quantapay/quantapay/discussions)** | Share which Track/Test Cases passed, WASM proving times, or sync feedback. |

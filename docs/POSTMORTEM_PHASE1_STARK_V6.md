# Six Bugs That Broke Our Pure-Go zk-STARK Testnet — and Moving FRI from $`\mathbb{F}_{p^2}`$ to Johnson-Bound $`\mathbb{F}_{p^4}`$

*Published: December 2026 · Scope: `v0.23.7-testnet` → `v0.23.11-testnet` (`commit da5d2b6`)*  
*Web edition: [https://quantapay.org/postmortem-phase1.html](https://quantapay.org/postmortem-phase1.html)*

When you write a post-quantum shielded Layer-1 from scratch in pure Go 1.27 with zero external Go module dependencies (`go list -m all` outputs only `pqpay`), you eliminate transitive supply-chain risk — and take full ownership of every cryptographic and state-machine edge case yourself.

To uncover real bugs before any external third-party audit or Mainnet launch, we ran a self-funded Phase 1 bug bounty on our public research testnet (where testnet `QTP` carries zero monetary value). We originally budgeted \$3,000, expanded it to **\$3,700** to reward all qualifying first-reporter findings fairly, patched all six findings across `v0.23.7-testnet` through `v0.23.11-testnet`, and published every GitHub Security Advisory openly.

This postmortem documents what actually broke, how one of our own hardening fixes briefly introduced a cold-start bootstrap deadlock, and why we used the same cycle to migrate our zk-STARK prover/verifier off conjectured $`\mathbb{F}_{p^2}`$ FRI bounds onto proven Johnson-bound $`\mathbb{F}_{p^4}`$ (`STARK v6`).

---

## 1. The 6 Published GitHub Security Advisories (Phase 1)

All six advisories are publicly archived in [GitHub Security Advisories](https://github.com/quantapay/quantapay/security/advisories):

### 1) [GHSA-8w74-9p2w-735x](https://github.com/quantapay/quantapay/security/advisories/GHSA-8w74-9p2w-735x) (Critical) — Shielded balance wrap allows unlimited inflation via 256 outputs
- **Root cause:** Over the 64-bit Goldilocks prime $`p = 2^{64} - 2^{32} + 1`$, each individual shielded output was range-checked in `[0, 2^56)`, but `pkg/stark/shielded.go` had no output-count bound preventing the sum of up to 256 outputs from wrapping modulo `ModP`. Choosing 256 outputs summing to `ModP + 999000` passed individual range checks and satisfied `sum(inputs) == sum(outputs) + fee` in $`\mathbb{F}_p`$, minting ~184 billion QTP in a single transaction.
- **Fix (`v0.23.7` / `v0.23.8`, commits `05476ad`, `0793e7a`):** Enforced strict aggregate `ModP` wraparound bounds in both the STARK AIR constraints and transaction validation so summed values can never approach `ModP`.

### 2) [GHSA-3wjx-7q6x-h57r](https://github.com/quantapay/quantapay/security/advisories/GHSA-3wjx-7q6x-h57r) (Critical) — Self-signed Mainnet snapshots replace pool state and the active bonded-validator roster
- **Root cause:** Remote snapshot verification checked that `tip.ProposerSig` verified against `tip.ProposerPKHash` carried inside the same untrusted tip, without anchoring trust to an authenticated validator roster. An attacker could self-sign a snapshot tip and overwrite both shielded pool state and the active bonded-validator set.
- **Fix (`v0.23.7` + `v0.23.11`, commits `05476ad`, `b209237`):** Bound snapshot acceptance to authenticated validator quorum verification and added pre-bitmap SHA3-256 Merkle chunk verification before allocating snapshot sync bitmaps.

### 3) [GHSA-366f-2wcp-278v](https://github.com/quantapay/quantapay/security/advisories/GHSA-366f-2wcp-278v) (Critical) — Catch-up sync commits non-validator Mainnet blocks without a quorum certificate
- **Root cause:** Classic live-path vs. sync-path divergence. `handleRemoteBlock` verified a stake-weighted ML-DSA-65 `QuorumCert` via `zkpool.VerifyWeightedQuorumCert`, while `handleRemoteSyncBatch` skipped that verification and committed non-quorum blocks from keys outside the active validator roster, causing affected nodes to persist the injected block and reject the honest block at the same height.
- **Fix (`v0.23.7` + `v0.23.10`, commits `05476ad`, `118d075`):** Enforced uniform stake-weighted ML-DSA-65 quorum verification across live and catch-up paths, and tightened Mainnet quorum math to strict `> 2/3` (`floor(2S/3) + 1`).

### 4) [GHSA-96xr-cr7f-4mj7](https://github.com/quantapay/quantapay/security/advisories/GHSA-96xr-cr7f-4mj7) (High) — Nil transaction in a peer-supplied `ZKBlock` panics `HeaderDigest` before validation
- **Root cause:** A peer-supplied block whose JSON `txs` array contained a single `null` decoded into a `nil` `*ZKTransaction` pointer, which `HeaderDigest` in `pkg/zkpool` dereferenced before structural validation ran — crashing the node process remotely.
- **Fix (`v0.23.7` + `v0.23.10`, commits `05476ad`, `118d075`):** Added pre-hash nil/structural checks on untrusted wire inputs and migrated consensus state hashing to deterministic binary `AppStateRoot v2` (eliminating JSON from consensus state hashing).

### 5) [GHSA-w724-mmcx-95fc](https://github.com/quantapay/quantapay/security/advisories/GHSA-w724-mmcx-95fc) (Medium) — QTP swap metadata reaches `LOCKED` and `CLAIMED` without escrow or QTP transfer
- **Root cause:** The native swap registry transitioned a caller-selected `QTPAmountAtomic` into `StatusLocked` and `StatusClaimed` after validating only request fields and the caller's own signature, without verifying an on-chain escrow lock or QTP transfer.
- **Fix (`v0.23.7` + `v0.23.10`, commits `05476ad`, `118d075`):** Replaced metadata-driven transitions with Split-Boundary Native L1 Shielded Atomic Swap Escrows (Go SHA-256 / Ed25519 VM + EIP-1167 `CREATE2` EVM escrows + BTC BIP-199 P2WSH) with Mode C ML-KEM implicit-rejection deterministic release recovery.

### 6) [GHSA-3wqj-79w3-g7q5](https://github.com/quantapay/quantapay/security/advisories/GHSA-3wqj-79w3-g7q5) (Medium) — Bootstrap deadlock caused by our own `v0.23.7` hardening
- **Root cause:** A textbook security-vs-liveness regression. Commit `05476ad` both capped the in-memory block ring at `MaxInMemoryBlocks = 512` (so peers served a snapshot instead of blocks to nodes > 512 blocks behind) and made `handleRemoteSnapshot` reject snapshots whenever `d.bft.enabled()` was false. A fresh node starting without a pre-configured validator roster hit a self-latching deadlock: `no roster -> no snapshot -> no staking state -> no roster`.
- **Fix (`v0.23.8` + `v0.23.11`, commits `0793e7a`, `b209237`, `7a9d71e`, `da5d2b6`):** Fixed epoch-boundary roster-sync bootstrap, widened lookahead-gated BFT proposer/vote/QC handling to 64 rounds without false peer bans, and added pipelined `MsgZKSyncReq` accounting.

> **Engineering takeaway:** Every time you tighten a P2P sync or snapshot security invariant, immediately test a cold-start node syncing from height `#0` against a chain well past its in-memory block ring (our live testnet is past height `#135,680`).

---

## 2. Moving FRI from Conjectured $`\mathbb{F}_{p^2}`$ to Proven Johnson-Bound $`\mathbb{F}_{p^4}`$ (`STARK v6`)

Previously (`STARK v4`), our Goldilocks zk-STARK ran DEEP-ALI and FRI over the quadratic extension $`\mathbb{F}_{p^2}`$ (~128 bits) at FRI rate $`\rho = 1/4`$ with 56 queries + 16-bit PoW — relying on **conjectured** capacity-regime proximity bounds (`128-bit conjectured`).

In `v0.23.11-testnet` (`commit b209237`), we shipped **STARK v6 (`"STK\x06"`)** to move onto proven Johnson-bound soundness without sacrificing base-field NTT trace speed:

| Parameter | Previous (`STARK v4`) | Current (`STARK v6`, `v0.23.11-testnet`) |
| :--- | :--- | :--- |
| **Base Trace Field** | Goldilocks $`\mathbb{F}_p`$ ($`p = 2^{64} - 2^{32} + 1`$) | Goldilocks $`\mathbb{F}_p`$ ($`p = 2^{64} - 2^{32} + 1`$) |
| **DEEP-ALI / FRI Extension** | $`\mathbb{F}_{p^2} = \mathbb{F}_p[u]/(u^2 - 7)`$ (~128 bits) | $`\mathbb{F}_{p^4} = \mathbb{F}_{p^2}[w]/(w^2 - u)`$ (~256 bits) |
| **FRI Rate & Blowup** | $`\rho = 1/4`$ | $`\rho = 1/16`$ (`64×` LDE blowup on degree `< 4N` quotient) |
| **Queries + Grinding** | `56` queries + `16`-bit PoW | `68` deduplicated queries + `16`-bit SHA3-256 PoW |
| **Soundness Regime** | 128-bit conjectured | **~146-bit proven classical Johnson (~73-bit unconditional QROM query-grinding; 128b preimage / 85.3b BHT SHA3-256; >160b DEEP-ALI)** |
| **1-in/2-out Proof Size** | ~82.6 KB | `~146.0 KB` (`BlockAggAIR`: `~183 KB` for 256 txs) |
| **Native Prove / Verify** | — | `~289.1 ms` prove (`~280.9 ms` warm) / `~7.5 ms` verify (`5,588 TPS` on 16 cores; `BlockAggAIR` `~16.9 ms`) |

### Independent Second-Implementation Verification
Writing both prover and verifier in the same language makes shared-assumption bugs easy to miss. On every CI push (`make audit-verify`), our zero-dependency pure-Python stdlib verifier ([`audit/verifier_py/verify_stark.py`](../audit/verifier_py/verify_stark.py)) independently verifies real Go `"STK\x06"` proofs (both `ShieldedAIR` and `BlockAggAIR`) via Barycentric Lagrange interpolation over $`\mathbb{F}_{p^4}`$, alongside the 21M supply schedule.

---

## 3. Current Status & Next Steps

- **Live Testnet Mesh (`v0.23.11-testnet`):** 4 HotStuff ML-DSA-65 BFT validators (Sweden, Romania, Singapore, plus 1 `--tor` hidden validator with zero open inbound ports) and 1 web sentry running at **~48–108 MiB RSS** per node ([explorer.quantapay.org](https://explorer.quantapay.org)).
- **Bug Bounty & CVD Status:** Phase 1 (\$3,700 paid) is closed as of 2026-12-15. Private reports via [GitHub Private Security Advisories](https://github.com/quantapay/quantapay/security/advisories/new) remain open for **GHSA credit / Security Hall of Fame recognition** until paid Phase 2 opens ahead of Mainnet code freeze ([SECURITY.md](../SECURITY.md)).
- **External Review & Testnet Validators:** Mainnet will remain on hold until independent third-party audits complete and real external validators stress-test upgrades, catch-up sync, and `--tor` peering alongside us. If you want to inspect `pkg/stark` or test a low-memory testnet node (SHA-256 verified binaries, no `curl | bash`), see [Discussion #2](https://github.com/quantapay/quantapay/discussions/2).

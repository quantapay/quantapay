# QuantaPay (`QTP`) — External Security Audit Scope & Verification Guide (Phase 11.3)

This document defines the cryptographic, consensus, monetary, and operational invariants for independent third-party auditors evaluating QuantaPay prior to **Mainnet Genesis Block `#0`**.

---

## 1. Security Properties & Hard Invariants Under Audit

| # | Invariant | Primary Implementation | Independent Verification |
|---|---|---|---|
| **I-1** | **Zero Hidden Inflation / Exact Value Conservation**: Every shielded transaction proves `sum(inputs) == sum(outputs) + fee` with every hidden value strictly in `[0, 2^56)` (`MaxShieldedValue << ModP`). | `pkg/stark/shielded.go`, `pkg/stark/air.go`, `pkg/stark/fri_v4.go` | `audit/verifier_py/verify_stark.py --mode shielded` + `TestIndependentPythonSecondImplementationVerifier` |
| **I-2** | **128-Bit Post-Quantum Soundness**: Goldilocks $F_p$ ($p = 2^{64} - 2^{32} + 1$) + $F_{p^2} = F_p[u]/(u^2 - 7)$ OOD/DEEP-ALI + 56 FRI queries at $\rho = 1/4$ (112 bits) + 16-bit SHA3-256 Fiat-Shamir PoW = **128-bit conjectured PQ soundness**. | `pkg/stark/{field.go,transcript.go,air.go,fri_v4.go,codec.go}` | `audit/verifier_py/verify_stark.py` + `FuzzUnmarshalAndVerifySTARKProof` |
| **I-3** | **21,000,000 QTP Hard Cap, 3s Mainnet Schedule & Constitution Lock**: Canonical 3s mainnet policy (`0.24971460 QTP/blk`, `42,048,000` blks/4yr, 25 halvings ~100y) + Day-0→90 progressive `MinStake` (`250 → 10,000 QTP`); cumulative minting never exceeds `21,000,000 QTP` (`0%` pre-mine); Epoch-0 Founder stream strictly `<= 10%` (`2,100,000 QTP`); `Constitution.LockMonetarySchedule` rejects any governance upgrade mutating cap/halving/founder bounds or downgrading `ActiveSTARKVersion`. | `pkg/monetary/policy.go`, `pkg/staking/staking.go`, `pkg/runtime/host.go`, `pkg/zkpool/epoch_rewards.go` | `audit/verifier_py/verify_stark.py --mode supply` + `TestMainnetProgressiveMinStakeRampAndGenesisWeight` |
| **I-4** | **BFT Safety Under Partition & Equivocation**: HotStuff-style O(N) leader-aggregated BFT with ML-DSA-65 `QuorumCert` (`>= 2/3` stake weight) never finalizes conflicting blocks across a 2-vs-2 network partition, slashes equivocators (`50%`), and converges identically once healed. | `pkg/node/{bft.go,daemon.go}`, `pkg/zkpool/qc.go`, `pkg/staking/` | `pkg/node/chaos_test.go` (`TestBFTNetworkPartitionSafetyPacketLossAndCrashRecovery`) |
| **I-5** | **Zero-Trust Light Client & Read-Only Viewing Key Isolation**: `qtpvk1...` Viewing Keys contain zero SpendKey material; Light Scan Server (`pqpay scan-server`) cannot spend, forge balances, or observe spends; short pointers (`qtp1s...`) are locally SHA3-256 verified against full `qtpzk1...` addresses. | `pkg/zkpool/disclosure.go`, `pkg/scanserver/`, `pkg/directory/` | `pkg/scanserver/*_test.go`, `pkg/directory/fuzz_test.go`, `pkg/zkpool/fuzz_test.go` |
| **I-6** | **BFT 2/3 TWAP Oracle & Zero-Custody L1 Subscriptions**: Oracle accepts votes strictly from active BFT validators (`±25%` circuit breaker, stale-feed freeze, 128-bit overflow-free auto-`MinTxFee`); L1 subscriptions enforce ML-DSA-87 pull caps, `YIELD_FIRST_FALLBACK` isolation, zero-debt grace periods, and unconditional 1-click subscriber cancel. | `pkg/oracle/`, `pkg/qusd/`, `pkg/subscription/` | `pkg/node/{oracle_test.go,subscription_test.go}`, `pkg/subscription/fuzz_test.go` |
| **I-7** | **Autonomous Rollout & Safe Zero-Touch Bootstrap**: `node.key.lock` (`flock`) prevents dual-instance slashing; `pqpay-visor` verifies M-of-N ML-DSA-87 release manifests + `ConstitutionHash` + 60s health auto-rollback; `pqpay init-validator` eliminates `curl | bash` and forces local-only `0600` keys + cold `--reward-addr` + sync-only boot until on-chain `BondTx`. | `pkg/storage/lock_unix.go`, `pkg/visor/`, `pkg/bootstrap/` | `pkg/visor/visor_test.go`, `pkg/bootstrap/bootstrap_test.go` |

---

## 2. Critical Attack-Surface File Map

1. **ZK-STARK & Cryptography (Highest Priority)**:
   - `pkg/stark/{field.go,poseidon.go,ntt.go,transcript.go,air.go,fri.go,fri_v4.go,codec.go,shielded.go,block_agg.go,vote_air.go}`
   - `pkg/pqcrypto/pqcrypto.go` (FIPS 202/203/204 ML-DSA-87/65, ML-KEM-1024, SHA-3, memory zeroization)
2. **Shielded Pool, Consensus & State Transitions**:
   - `pkg/zkpool/{pool.go,epoch_rewards.go,witness.go,qc.go,checkpoint.go,state_ops.go,disk_store.go,disclosure.go}`
   - `pkg/node/{bft.go,daemon.go,fee_market.go,rpc.go,oracle_rpc.go,subscription_rpc.go}`
3. **P2P Wire, Anti-DoS & Dandelion++**:
   - `pkg/p2p/{transport.go,wire.go,compact_block.go,ratelimit.go}`
4. **Economic & Commerce Engines**:
   - `pkg/monetary/policy.go`, `pkg/staking/`, `pkg/oracle/`, `pkg/qusd/`, `pkg/subscription/`, `pkg/directory/`, `pkg/swap/`
5. **Client WASM, Bootstrap & Rollout**:
   - `cmd/pqpay-wasm/main.go`, `wallet-web/{index.html,wallet-worker.js,qr.js,quantapay-checkout.js}`
   - `pkg/visor/`, `pkg/bootstrap/`, `pkg/scanserver/`

---

## 3. Reproducible Audit Verification Commands

```bash
# 1. Run complete 26-package race-detector test suite (includes Go<->Python STARK v4 cross-check + BFT chaos)
GOMAXPROCS=2 go test -race -count=1 ./...

# 2. Run independent zero-dependency Python 21M supply & STARK v4 verifier directly
python3 audit/verifier_py/verify_stark.py --mode supply
go test -v ./pkg/stark -run TestIndependentPythonSecondImplementationVerifier

# 3. Run native Go fuzzers across all 5 untrusted-input parsers (increase -fuzztime for deep runs)
go test -fuzz=FuzzUnmarshalAndVerifySTARKProof -fuzztime=30s ./pkg/stark
go test -fuzz=FuzzVerifyBlockAggProof -fuzztime=30s ./pkg/stark
go test -fuzz=FuzzDecodeEnvelopePayload -fuzztime=30s ./pkg/p2p
go test -fuzz=FuzzParseInvoicePointerAndRefundMemo -fuzztime=30s ./pkg/directory
go test -fuzz=FuzzSubscriptionStateOpValidation -fuzztime=30s ./pkg/subscription
go test -fuzz=FuzzParseDisclosureAndAddresses -fuzztime=30s ./pkg/zkpool

# 4. Run 4-validator BFT network partition, 20% packet loss & crash-recovery Chaos test
go test -race -v ./pkg/node -run TestBFTNetworkPartitionSafetyPacketLossAndCrashRecovery

# 5. Verify bit-for-bit deterministic release reproducibility
TZ=UTC VERSION=v0.21.0-testnet make clean release
```

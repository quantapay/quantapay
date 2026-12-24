# QuantaPay (`QTP`) — External Security Audit Scope & Verification Guide (`v0.23.22-testnet`)

This document defines the cryptographic, consensus, monetary, and operational invariants for independent third-party auditors evaluating QuantaPay prior to **Mainnet Genesis Block `#0`**.

---

## 1. Security Properties & Hard Invariants Under Audit

| # | Invariant | Primary Implementation | Independent Verification |
|---|---|---|---|
| **I-1** | **Zero Hidden Inflation / Exact Value Conservation**: Every shielded transaction proves `sum(inputs) == sum(outputs) + fee` with every hidden value strictly in `[0, 2^56)` and strict aggregate `ModP` wraparound bounds enforced (patched after `GHSA-8w74-9p2w-735x`). | `pkg/stark/{shielded.go,air.go,air_v6.go,fri_v6.go}` | `audit/verifier_py/verify_stark.py --mode shielded` + `TestIndependentPythonSecondImplementationVerifier` |
| **I-2** | **138-Bit Proven Johnson-Bound Post-Quantum Soundness (146-Bit Classical)**: Goldilocks $`\mathbb{F}_p`$ ($`p = 2^{64} - 2^{32} + 1`$) base traces + quartic extension tower $`\mathbb{F}_{p^4} = \mathbb{F}_{p^2}[w]/(w^2 - u)`$ OOD/DEEP-ALI + `68` deduplicated FRI queries at $`\rho = 1/16`$ (`64×` blowup) + `16`-bit SHA3-256 Fiat-Shamir PoW (`"STK\x06"`). | `pkg/stark/{field.go,field_ext4.go,transcript.go,air_v6.go,fri_v6.go,codec.go}` | `audit/verifier_py/verify_stark.py` + `TestExt4TowerIrreducibilityAndFieldAxioms` + `FuzzUnmarshalAndVerifySTARKProof` |
| **I-3** | **21,000,000 QTP Hard Cap, 3s Mainnet Schedule & Constitution Lock**: Canonical 3s mainnet policy (`0.24971460 QTP/blk`, `42,048,000` blks/4yr, 25 halvings ~100y) + Day-0→90 progressive `MinStake` (`250 → 10,000 QTP`) with 75%/25% Genesis auto-bonding; cumulative minting never exceeds `21,000,000 QTP` (`0%` pre-mine); Epoch-0 Founder stream strictly `<= 10%` (`2,100,000 QTP`); `Constitution.LockMonetarySchedule` rejects any governance upgrade mutating cap/halving/founder bounds or downgrading `ActiveSTARKVersion`. | `pkg/monetary/policy.go`, `pkg/staking/staking.go`, `pkg/runtime/host.go`, `pkg/zkpool/epoch_rewards.go` | `audit/verifier_py/verify_stark.py --mode supply` + `TestMainnetProgressiveMinStakeRampAndGenesisWeight` |
| **I-4** | **BFT Safety Under Partition, Catch-Up Sync & Equivocation**: HotStuff-style O(N) leader-aggregated BFT with ML-DSA-65 `QuorumCert` (strict `> 2/3` Mainnet quorum `floor(2S/3) + 1` enforced uniformly across live blocks, catch-up sync, and Merkle-verified snapshots), never finalizes conflicting blocks across a 2-vs-2 network partition, slashes equivocators (`50%`), and converges identically once healed. | `pkg/node/{bft.go,daemon.go}`, `pkg/zkpool/qc.go`, `pkg/staking/` | `pkg/node/chaos_test.go` (`TestBFTNetworkPartitionSafetyPacketLossAndCrashRecovery`) |
| **I-5** | **Zero-Trust Light Client & Read-Only Viewing Key Isolation**: `qtpvk1...` Viewing Keys contain zero SpendKey material; Light Scan Server (`pqpay scan-server`) cannot spend, forge balances, or observe spends; short pointers (`qtp1s...`) are locally SHA3-256 verified against full `qtpzk1...` addresses. | `pkg/zkpool/disclosure.go`, `pkg/scanserver/`, `pkg/directory/` | `pkg/scanserver/*_test.go`, `pkg/directory/fuzz_test.go`, `pkg/zkpool/fuzz_test.go` |
| **I-6** | **BFT 2/3 TWAP Oracle & Zero-Custody L1 Subscriptions**: Oracle accepts votes strictly from active BFT validators (`±25%` circuit breaker, stale-feed freeze, 128-bit overflow-free auto-`MinTxFee`); L1 subscriptions enforce ML-DSA-87 pull caps, `YIELD_FIRST_FALLBACK` isolation, zero-debt grace periods, and unconditional 1-click subscriber cancel. | `pkg/oracle/`, `pkg/qusd/`, `pkg/subscription/` | `pkg/node/{oracle_test.go,subscription_test.go}`, `pkg/subscription/fuzz_test.go` |
| **I-7** | **Autonomous Rollout & Safe Zero-Touch Bootstrap**: `node.key.lock` (`flock`) prevents dual-instance slashing; `pqpay-visor` verifies M-of-N ML-DSA-87 release manifests + `ConstitutionHash` + 60s health auto-rollback; `pqpay init-validator` eliminates `curl | bash` and forces local-only `0600` keys + cold `--reward-addr` + sync-only boot until on-chain `BondTx`. | `pkg/storage/lock_unix.go`, `pkg/visor/`, `pkg/bootstrap/` | `pkg/visor/visor_test.go`, `pkg/bootstrap/bootstrap_test.go` |

---

## 2. Critical Attack-Surface File Map

1. **ZK-STARK & Cryptography (Highest Priority)**:
   - `pkg/stark/{field.go,field_ext4.go,poseidon.go,ntt.go,transcript.go,air.go,air_v6.go,fri.go,fri_v4.go,fri_v6.go,codec.go,shielded.go,block_agg.go,vote_air.go}`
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
# 1. Run complete race-detector test suite (includes Go<->Python STARK v4/v5/v6 cross-check + BFT chaos)
GOMAXPROCS=2 go test -race -count=1 ./...

# 2. Run independent zero-dependency Python 21M supply & STARK v4/v5/v6 verifier directly
python3 audit/verifier_py/verify_stark.py --mode supply
go test -v ./pkg/stark -run TestIndependentPythonSecondImplementationVerifier

# 3. Run native Go fuzzers across untrusted-input parsers (all 16 targets across 9 packages; or `make fuzz-smoke`)
go test -run='^$' -fuzz='^FuzzUnmarshalAndVerifySTARKProof$' -fuzztime=30s ./pkg/stark
go test -run='^$' -fuzz='^FuzzVerifyBlockAggProof$' -fuzztime=30s ./pkg/stark
go test -run='^$' -fuzz='^FuzzDecodeEnvelopePayload$' -fuzztime=30s ./pkg/p2p
go test -run='^$' -fuzz='^FuzzReadEnvelopeMax$' -fuzztime=30s ./pkg/p2p
go test -run='^$' -fuzz='^FuzzSnapshotChunkMerkleAndDecode$' -fuzztime=30s ./pkg/p2p
go test -run='^$' -fuzz='^FuzzCompactBlockWireValidation$' -fuzztime=30s ./pkg/p2p
go test -run='^$' -fuzz='^FuzzParseDisclosureAndAddresses$' -fuzztime=30s ./pkg/zkpool
go test -run='^$' -fuzz='^FuzzVerifyZKQuorumCertStrict$' -fuzztime=30s ./pkg/zkpool
go test -run='^$' -fuzz='^FuzzStateOpValidateBasic$' -fuzztime=30s ./pkg/zkpool
go test -run='^$' -fuzz='^FuzzParseInvoicePointerAndRefundMemo$' -fuzztime=30s ./pkg/directory
go test -run='^$' -fuzz='^FuzzSubscriptionStateOpValidation$' -fuzztime=30s ./pkg/subscription
go test -run='^$' -fuzz='^FuzzOrderbookCeilAndHTLCScripts$' -fuzztime=30s ./pkg/swap
go test -run='^$' -fuzz='^FuzzXMRSplitKeyAndSharedAddress$' -fuzztime=30s ./pkg/swap
go test -run='^$' -fuzz='^FuzzQUSDLiquidationAndRedemptionInvariants$' -fuzztime=30s ./pkg/qusd
go test -run='^$' -fuzz='^FuzzWALAndCheckpointRecovery$' -fuzztime=30s ./pkg/storage
go test -run='^$' -fuzz='^FuzzFeeMarketObserveBlock$' -fuzztime=30s ./pkg/node

# 4. Run 4-validator BFT chaos & cross-component E2E concurrent -race stress tests
go test -race -v ./pkg/node -run 'TestBFTNetworkPartitionSafetyPacketLossAndCrashRecovery|TestE2EOrderbookHTLCFullLifecycleCompletion|TestE2EOrderbookXMRSplitKeyFullLifecycle|TestE2EStrictEpochSnapshotFastSyncAndRestartConvergence'
go test -race -v ./pkg/scanserver -run TestE2EScanServerConcurrentRegisterSSEEscrowAndRestart
go test -race -v ./pkg/wallet -run TestE2EWalletConcurrentSpendsAndScansRace

# 5. Verify bit-for-bit deterministic release reproducibility
TZ=UTC VERSION=v0.23.22-testnet make clean release
```

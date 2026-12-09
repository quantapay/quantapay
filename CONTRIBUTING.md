# Contributing to QuantaPay (`QTP`)

QuantaPay is an open-source, zero-dependency Go 1.27 post-quantum, zero-knowledge L1 cryptocurrency. All engineering collaboration happens **asynchronously in public text** (GitHub Issues, Discussions, and Pull Requests) so anyone worldwide can audit, verify, and contribute without identity barriers.

## Communication Channels

- **Bug Reports & Feature Proposals**: Open a structured [GitHub Issue](https://github.com/quantapay/quantapay/issues/new/choose).
- **Questions, Node Ops & Design Discussions**: Use [GitHub Discussions](https://github.com/quantapay/quantapay/discussions).
- **Security Vulnerabilities (Private)**: **Never** open a public issue. Use [GitHub Private Vulnerability Reporting](https://github.com/quantapay/quantapay/security/advisories/new) or follow [SECURITY.md](SECURITY.md).

## Core Engineering Rules

1. **Zero Third-Party Go Dependencies**: Keep `go.mod` strictly on the Go standard library (`1.27+`) so any auditor can review the entire cryptographic and consensus stack end-to-end.
2. **Constitutional Invariants Are Non-Negotiable**: No PR may weaken the `21,000,000 QTP` hard cap, `0%` Genesis pre-mine, Epoch-0 `10%` founder cap, mandatory 128-bit post-quantum zk-STARK privacy, or timelocked governance rules.
3. **Deterministic & Reproducible**: Builds must preserve bit-for-bit reproducibility (`-trimpath -buildvcs=false -ldflags="-s -w -buildid="`) and zero workstation metadata.

## Local Verification Before Opening a PR

```bash
# 1. Vet native + WebAssembly targets
go vet ./...
GOOS=js GOARCH=wasm go vet ./cmd/pqpay-wasm

# 2. Run full 26-package race-checked test suite
GOMAXPROCS=2 go test -race -count=1 ./...

# 3. Run independent Python STARK v4 & 21M supply verifier + BFT chaos test
make audit-verify
```

## Joining the Public Testnet as an Independent Validator

Download the SHA-256 verified release binary from [GitHub Releases](https://github.com/quantapay/quantapay/releases), then bootstrap cleanly without `curl | bash`:

```bash
sudo pqpay init-validator --network testnet --moniker my-validator \
  --reward-addr qtpzk1... --tor --apply
pqpay init-validator --check --rpc http://127.0.0.1:8080
```

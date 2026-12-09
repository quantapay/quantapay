## Summary
<!-- Concise explanation of what changed and why. -->

## Verification Checklist
- [ ] **Zero external dependencies**: `go.mod` introduces no third-party Go modules.
- [ ] **Constitutional invariants preserved**: Hard 21M cap, 0% pre-mine, Epoch-0 10% founder cap, mandatory 128-bit PQ STARKs, and timelock guardrails remain intact.
- [ ] **Full race-checked suite passes**: `GOMAXPROCS=2 go test -race -count=1 ./...`
- [ ] **WASM & vet clean**: `go vet ./...` and `GOOS=js GOARCH=wasm go vet ./cmd/pqpay-wasm`
- [ ] **Independent verifier (if touching `pkg/stark`, `pkg/monetary`, or `pkg/zkpool`)**: `make audit-verify` passes cleanly.
- [ ] **Deterministic & OPSEC-clean**: No hardcoded secrets, personal emails, local paths, or non-deterministic build artifacts.

# Security Policy

## Pre-Mainnet Research Status

QuantaPay (`QTP`) is currently an open-source research testnet. Independent third-party cryptographic and security audits have **not yet been completed**. Do not use testnet keys or binaries to protect real financial value.

## Reporting a Vulnerability

If you discover a security vulnerability — including zk-STARK soundness bugs, constraint under-constraining, post-quantum signature/KEM misuse, consensus/slashing bypasses, monetary supply cap violations, or P2P memory/CPU DoS vectors — please report it privately rather than opening a public issue:

- **Preferred**: Use GitHub's **Private Vulnerability Reporting** ("Security" tab → "Report a vulnerability").
- **Email**: `security@quantapay.org`

Please include:
1. A clear description of the affected package and impact.
2. Minimal reproduction steps or a failing Go test case (`go test -race`).
3. Any suggested mitigation or patch (optional).

We aim to acknowledge all reports within 72 hours and coordinate a fix before public disclosure.

## Hardening Defaults

- `pqpayd` binds its HTTP JSON-RPC/Web Explorer interface to `127.0.0.1:8080` by default; place it behind an encrypted reverse proxy (Cloudflare Tunnel or Caddy TLS) or SSH tunnel rather than exposing plaintext HTTP directly.
- `/api/wallet` and all mutating endpoints require a constant-time verified Bearer `PQPAY_API_TOKEN`.
- Never commit `node.key`, `state.json`, `pqpayd.env`, or wallet `Master Seed` hex strings to version control.

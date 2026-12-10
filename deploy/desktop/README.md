# QuantaPay Desktop Wallet (`pqpay-desktop`)

Zero-dependency standalone desktop wallet binary for **Windows (`amd64`)**, **macOS (`arm64` Apple Silicon & `amd64` Intel)**, and **Linux (`amd64` & `arm64`)**.

## Security Architecture

- **Eliminates Web/DNS Hijack Risk:** All wallet HTML, strict-CSP JavaScript (`app.js`), and Goldilocks zk-STARK WASM assets are embedded directly inside the SHA-256 and ML-DSA-87 signed binary via `//go:embed`.
- **Strict Loopback Isolation:** Listens exclusively on `127.0.0.1:<ephemeral_port>` with Host-header pinning (DNS-rebinding defense), a 256-bit ephemeral launch token exchanged for an `HttpOnly; SameSite=Strict` session cookie, Origin + custom-header CSRF protection, and strict `script-src 'self' 'wasm-unsafe-eval'` CSP.
- **OS-Level Encrypted Vault:** Stores only the AES-256-GCM + 310,000-PBKDF2 encrypted `quantapay-vault-v1` payload inside OS config storage (`0700` dir / `0600` file via atomic write-and-rename) so browser cache/profile clears never lose your encrypted vault. Zero plaintext seeds ever leave WASM.
- **Optional Tor SOCKS5 Proxy:** Pass `--tor-proxy=127.0.0.1:9050` (or `PQPAY_TOR_PROXY`) to route `.onion` / sentry RPC traffic through RFC 1928 `ATYP=0x03` remote DNS resolution.

## Verify Before Running

1. Download the binary for your OS and `SHA256SUMS.txt` (plus `RELEASE_MANIFEST.json` when available) from GitHub Releases.
2. Verify SHA-256 parity:
   - **Windows PowerShell:** `Get-FileHash .\pqpay-desktop-windows-amd64.exe -Algorithm SHA256`
   - **macOS / Linux:** `sha256sum -c SHA256SUMS.txt --ignore-missing`

## Quick Launch

```bash
# Windows
.\pqpay-desktop-windows-amd64.exe

# macOS / Linux
chmod +x ./pqpay-desktop-darwin-arm64
./pqpay-desktop-darwin-arm64

# Optional Tor SOCKS5 proxy mode
./pqpay-desktop-linux-amd64 --tor-proxy=127.0.0.1:9050
```

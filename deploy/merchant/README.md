# QuantaPay 1-Command Turnkey Merchant Integration Kit

Accept private, post-quantum **QTP** payments and zero-custody **USD-mapped / Yield-First L1 Subscriptions** on any e-commerce store or SaaS backend — with **zero spend keys** on your web server and **Stripe-compatible HMAC-SHA3-256 webhooks**.

## Security Guarantee: Zero Spend-Key Custody

Your merchant backend only holds a **read-only Viewing Key (`qtpvk1...`)**:
- It can detect and verify incoming shielded payments in `< 50 ms` and trigger order fulfillment via webhooks.
- It **cannot** generate zk-STARK spend proofs or move a single atomic unit of QTP, even if the server is fully compromised.

---

## 1. Export Your Read-Only Viewing Key (Offline)

On your cold wallet machine (or from `wallet.quantapay.org` -> *Viewing Key*):

```bash
pqpay wallet viewkey --file=merchant-cold-wallet.json
# Outputs: qtpvk1...
```

## 2. Launch the Merchant Scan & Webhook Container

Create `deploy/merchant/.env`:

```env
PQPAY_VERSION=v0.22.0-testnet
PQPAY_SCAN_RPC=https://explorer.quantapay.org
PQPAY_SCAN_VIEW_KEYS=qtpvk1...your_readonly_viewing_key...
PQPAY_SCAN_API_TOKEN=replace_with_64_char_random_hex
PQPAY_SCAN_WEBHOOK_URL=https://api.yourshop.example/webhooks/quantapay
PQPAY_SCAN_WEBHOOK_SECRET=whsec_replace_with_random_secret
```

Start the hardened non-root `FROM scratch` container:

```bash
docker compose -f deploy/merchant/docker-compose.yml --env-file deploy/merchant/.env up -d --build
curl -s http://127.0.0.1:8090/api/scan/status
```

## 3. Generate Stateless Checkout Invoices & QR Codes

Create an order invoice (`qtpinv1...`) with an embedded `order_id` memo (no merchant database lock-in):

```bash
pqpay invoice create \
  --to=qtp1s...or_@yourshop \
  --amount=12.50 \
  --memo="order:ORD-2026-0042" \
  --expires=15m
```

## 4. Verify Stripe-Compatible HMAC-SHA3-256 Webhooks

When the customer's zk-STARK payment finalizes (~3s BFT finality), `pqpay-scan-server` delivers a signed HTTP POST to `PQPAY_SCAN_WEBHOOK_URL`:

- **Header**: `X-QuantaPay-Signature: t=<unix_timestamp>,v1=<hex_hmac_sha3_256>`
- **Signed payload**: `<t>.<raw_request_body>`
- **Replay window**: Reject events older than `300s` (5 minutes).

Example Python 3 stdlib verification handler:

```python
import hashlib, hmac, time

def verify_quantapay_webhook(raw_body: bytes, sig_header: str, secret: str) -> bool:
    parts = dict(kv.split("=", 1) for kv in sig_header.split(",") if "=" in kv)
    ts = int(parts.get("t", "0"))
    got_sig = parts.get("v1", "")
    if abs(int(time.time()) - ts) > 300:
        return False  # Replay protection
    expected = hmac.new(
        secret.encode("utf-8"),
        f"{ts}.".encode("utf-8") + raw_body,
        hashlib.sha3_256,
    ).hexdigest()
    return hmac.compare_digest(expected, got_sig)
```

## 5. Recurring Billing (Zero-Custody USD & Yield-First L1 Subscriptions)

For SaaS / memberships, customers authorize a native L1 Subscription Vault (`pqpay sub create`) capped per billing cycle with optional `YIELD_FIRST_FALLBACK` (pays from staking yield first, falls back to principal buffer, zero-debt grace period, unconditional 1-click user cancel).

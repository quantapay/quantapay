# QuantaPay Merchant Auto-Hedge POS & Peer-to-Peer Maker Guide

Zero-custody 3-second retail payments for merchants, paired with 24/7 peer-to-peer cross-chain liquidity makers (`USDC`, `EURC`, `USDT`, `LUSD`, `DAI`, `XMR`, `BTC`, `ZEC`, `ETH`).

> **Native L1 Escrow vs. Legacy Unescrowed Mode (`GHSA-w724-mmcx-95fc` Resolved in `v0.23.10`):**
> - **Escrow-Backed Native L1 Swaps (`FundingTx != nil`) — Enabled by Default on Mainnet & Testnet:** `POST /api/swaps/create` carrying a real zk-STARK `FundingTx` into `SwapEscrowAddress()` locks shielded QTP on-chain (`Status = "LOCKED"`, `escrow_backed: true`) via Split-Boundary `8×32-bit` Poseidon commitment binding and native Go `OpSHA256` / `OpEd25519PubCheck` settlement (`ZKBlock.EscrowReleases`, zero inflation) with directed asymmetric timelocks (`>= 400` blocks on Mainnet).
> - **Legacy Unescrowed Coordination (`FundingTx == nil`):** Disabled by default (`501 Not Implemented`) and always blocked on Mainnet; only enabled on non-mainnet nodes with `--enable-experimental-swaps`, returning `UNESCROWED_INTENT` / `escrow_backed: false`.

---

## Part 1: Merchants — 3-Second Checkout & Auto-Hedge Split POS

QuantaPay POS gives brick-and-mortar and online merchants **3-second BFT finality with zero chargeback risk** and zero central processor fees, while protecting against price volatility via non-custodial HTLC atomic settlement.

### 1.1 Quick Setup (Zero Server Required)
1. Open `https://wallet.quantapay.org` (or install it as a Mobile PWA via **Install App**).
2. Create or unlock your encrypted local vault (`AES-256-GCM`), open **Overview**, and optionally register:
   - An on-chain **69-char Short Pointer (`qtp1s...`)** / **`@handle`**, OR
   - A free **Email-Style Address (`pay@yourdomain.com`)** hosted under `/.well-known/quantapay.json` or DNS TXT (`pqpay directory domain-init`).
3. Open **Merchant POS** (`POS` tab).

### 1.2 Exact-Out Invoicing & Auto-Hedge Split Ratio
1. Choose your preferred settlement stablecoin (`USDC`, EU MiCA `EURC`, `USDT`, `LUSD`, or `DAI`) and enter your fiat price (`USD / EUR`).
2. Click **Exact-Out 60s Quote** to lock a ceiling-rounded `QTP` charge amount with zero short-change risk.
3. Choose your **Auto-Hedge Split Policy** (`0% Keep QTP`, `50/50`, `80% Hedge / 20% Keep QTP` default, or `100% Stable`):
   - **Auto-reserve enabled**: As soon as the customer's zk-STARK payment achieves 3s BFT finality, the POS automatically reserves the hedge portion against the best live `BUY_QTP` peer-to-peer maker (encrypted swap secret stored locally in your vault), protected by a configurable **1.50% Max Slippage Guard** (*Set Limit*) that blocks rogue thin-book bids or unquoted blind reservations.
   - **Manual 1-click settle**: Or click **Settle X QTP (80%) to USDC ->** right after checkout.
4. Save your receiving `0x...` / `bc1q...` / `4...` / `t3...` addresses in **My External Receiving Addresses** (top of the **Atomic Swap** tab) so Quick Swap, Auto-Hedge, and Maker forms auto-fill cleanly without ever mixing external private keys into your PQ vault.
5. For cross-border customers, the **Send** tab supports selecting **I Pay With → QTP ~3s Rail → Recipient Receives** (e.g., `USDC → QTP → EURC`) to bridge local currencies seamlessly.
6. At shift close, click **Export Shift CSV** in **Shift POS Sales History** to download a clean CSV (`time, order_ref, received_qtp, hedge_pct, hedge_qtp, keep_qtp, hedge_asset, hedge_status, block_height, finality`) for bookkeeping, and pair it with `pqpay wallet tax-export --from-leaf=0` using your read-only `qtpvk1...` viewing key.

---

## Part 2: Independent P2P Liquidity Makers (`pqpay swap maker`)

Anyone with a wallet and liquidity can earn bid/ask spreads 24/7 by running `pqpay swap maker` from a home machine or VPS — with zero centralized exchange API keys and zero custodial pooling.

### 2.1 One-Command Two-Sided Auto-Renewing Maker
```bash
# Quote BOTH SELL_QTP (+0.50% ask) and BUY_QTP (-0.50% bid) around $1.00 USDC,
# auto-renewing offers 60 blocks before expiry and canceling cleanly on Ctrl-C:
pqpay swap maker \
  --file=maker.json \
  --side=BOTH \
  --asset=USDC \
  --price=1.00 \
  --spread-bps=50 \
  --renew-margin=60 \
  --min=10 \
  --max=500 \
  --available=5000 \
  --counter-addr=0xYourReceivingEVMAddress \
  --label="Community-USDC-Maker" \
  --rpc=https://explorer.quantapay.org
```

- **Oracle-Anchored Quoting (`--price=oracle`)**: On networks with an active BFT 2/3 TWAP USD price, pass `--price=oracle --spread-bps=50` to re-center both ask and bid spreads automatically on every renewal cycle.
- **24/7 Stability**: Every RPC poll uses a bounded `15s` HTTP timeout, processed fills are tracked in `10,000`-entry FIFO-bounded sets (`BoundedHashSet`) for constant RAM over multi-year uptime, and `SIGINT`/`SIGTERM` cleanly cancels open offers on exit.
- **One-Shot Smoke Test (`--once`)**: Pass `--once` to post and check one poll cycle cleanly before running continuously.
- **Tor Privacy**: Route RPC traffic through a local Tor SOCKS5 proxy via `HTTP_PROXY=socks5h://127.0.0.1:9050 HTTPS_PROXY=socks5h://127.0.0.1:9050 pqpay swap maker ...`.

### 2.2 How Each Side Executes (Experimental Coordination Notice)
1. **`SELL_QTP` Fills (On-Ramp Buyers)**: When a buyer reserves your `SELL_QTP` offer, `pqpay swap maker` constructs and signs (`ML-DSA-87`) a swap coordination intent (`POST /api/swaps/create`, requires non-mainnet opt-in `--enable-experimental-swaps`) and links the `SwapID` back onto the orderbook fill (`SWAP_INTENT_LINKED`). Because `/api/swaps/create` records coordination state **without locking shielded QTP on-chain (`escrow_backed: false`)**, verify real L1 QTP settlement directly before releasing external assets.
2. **`BUY_QTP` Fills (POS Auto-Hedgers / Sellers)**: When a merchant or seller reserves your `BUY_QTP` bid, the bot prints the incoming fill (`INCOMING BUY_QTP POS/Taker Fill <id>`) with the counterparty address, amount, and SHA-256 `HashLock` for external-chain escrow (`QuantaPayEphemeralEscrow` `CREATE2` proxy / XMR split-key / BTC P2WSH) alongside explicit experimental QTP leg verification.

### 2.3 Minimal `systemd` Service Template
```ini
[Unit]
Description=QuantaPay Zero-Custody P2P Swap Maker
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=qtp
Group=qtp
WorkingDirectory=/home/qtp
ExecStart=/usr/local/bin/pqpay swap maker \
  --file=/home/qtp/maker.json \
  --side=BOTH \
  --asset=USDC \
  --price=1.00 \
  --spread-bps=50 \
  --renew-margin=60 \
  --min=10 \
  --max=500 \
  --available=2500 \
  --counter-addr=0xYourAddress \
  --rpc=https://explorer.quantapay.org
Restart=always
RestartSec=5
KillSignal=SIGTERM
TimeoutStopSec=15

[Install]
WantedBy=multi-user.target
```

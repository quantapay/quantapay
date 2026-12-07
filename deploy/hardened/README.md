# QuantaPay Hardened Zero-KYC Deployment Kit (`deploy/hardened/`)

Designed for independent Mainnet validators, Tor-only hidden validators, and zero-Cloudflare public web/explorer sentries.

## 1. Hardened Validator with Tor v3 Onion-Only SSH & Onion P2P

On a fresh Ubuntu 24.04 VPS (provisioned via any privacy-respecting host):

```bash
# Download the official reproducible release binary + verify SHA-256
# Step 1: Bootstrap Tor v3 Onion SSH + pqpayd (keeps port 22 open until you test .onion)
sudo bash setup-hardened-validator.sh ./pqpayd-linux-amd64

# Step 2: From your local machine (with Tor running on 127.0.0.1:9050), test Onion SSH:
ssh -i ~/.ssh/qtp_mainnet_ed25519 -o IdentitiesOnly=yes \
  -o 'ProxyCommand=nc -X 5 -x 127.0.0.1:9050 %h %p' \
  ubuntu@<printed-ssh-onion-address>.onion

# Step 3: Once logged in over .onion, close public TCP port 22 permanently:
sudo bash setup-hardened-validator.sh ./pqpayd-linux-amd64 --lock-ssh
```

### Pure Tor `.onion` Validator Mode (Zero Clearnet IP Exposure)
To hide your validator's clearnet IP completely, edit `/etc/pqpay/pqpayd.env`:
```ini
PQPAY_P2P_LISTEN=127.0.0.1:9000
PQPAY_TOR_PROXY=127.0.0.1:9050
PQPAY_TOR_ALL=true
PQPAY_PEERS=<peer1>.onion:9000,<peer2>.onion:9000
```
Then `sudo ufw delete allow 9000/tcp && sudo systemctl restart pqpayd`. Your node will peer strictly over **PQ TLS 1.3 (`X25519MLKEM768` / `SecP384r1MLKEM1024`) + ML-DSA-87 inside Tor v3**, with **zero open public TCP ports**!

## 2. Zero-Cloudflare Public Web / Wallet / Explorer Sentry (`Caddyfile.sentry`)

Run a separate non-validating full node (never expose your validator's RPC directly!) with Caddy automatic HTTPS:

```bash
sudo apt-get install -y caddy
sudo mkdir -p /var/www/quantapay-site /var/www/wallet-quantapay
# Copy site/* to /var/www/quantapay-site and wallet-web/* to /var/www/wallet-quantapay
sudo cp Caddyfile.sentry /etc/caddy/Caddyfile
sudo ufw allow 80/tcp && sudo ufw allow 443/tcp
sudo systemctl reload caddy
```

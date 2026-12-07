#!/usr/bin/env bash
# Automated setup script for Oracle Cloud (OCI Always Free Ubuntu 22.04/24.04 ARM64 or AMD64).
# Run as root (sudo bash setup-oci.sh) after copying pqpayd binary to /tmp/pqpayd.
set -euo pipefail

BIN_SRC="${1:-/tmp/pqpayd}"
if [[ ! -x "$BIN_SRC" ]]; then
  echo "Usage: sudo bash setup-oci.sh /path/to/pqpayd-linux-arm64"
  echo "Error: executable binary not found at $BIN_SRC"
  exit 1
fi

echo "==> Creating dedicated pqpay system user & data directory..."
id -u pqpay >/dev/null 2>&1 || useradd --system --home-dir /var/lib/pqpay --shell /usr/sbin/nologin pqpay
install -d -m 0700 -o pqpay -g pqpay /var/lib/pqpay
install -d -m 0750 -o root -g pqpay /etc/pqpay

echo "==> Installing pqpayd binary to /usr/local/bin/pqpayd..."
install -m 0755 "$BIN_SRC" /usr/local/bin/pqpayd

ENV_FILE="/etc/pqpay/pqpayd.env"
if [[ ! -f "$ENV_FILE" ]]; then
  RAND_TOKEN="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  cat > "$ENV_FILE" <<EOF
# pqpayd runtime configuration (OCI)
PQPAY_API_TOKEN=${RAND_TOKEN}
# Bind RPC/Explorer to loopback only; access via SSH tunnel or HTTPS reverse proxy (Caddy/Cloudflare)
PQPAY_RPC_LISTEN=127.0.0.1:8080
PQPAY_PEERS=
# Optional comma-separated 64-char hex ML-DSA-65 ValidatorIDs for multi-validator BFT
PQPAY_VALIDATORS=
PQPAY_BLOCK_INTERVAL=5s
PQPAY_FOUNDER_ADDR=
# Optional cold qtpzk1... payout address for this validator's 80% block rewards (keeps cloud VM hot wallet empty)
PQPAY_REWARD_ADDR=
# Remove --validator on follower nodes that only sync & serve Explorer/RPC
PQPAY_EXTRA_FLAGS=--validator
EOF
  chown root:pqpay "$ENV_FILE"
  chmod 0640 "$ENV_FILE"
  echo "==> Generated API Bearer Token in $ENV_FILE: ${RAND_TOKEN}"
fi

echo "==> Installing systemd unit..."
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
install -m 0644 "${SCRIPT_DIR}/pqpayd.service" /etc/systemd/system/pqpayd.service
systemctl daemon-reload
systemctl enable pqpayd

echo "==> Opening TCP port 9000 (PQ TLS P2P) in OCI Ubuntu iptables (port 8080 stays loopback-only)..."
if ! iptables -C INPUT -p tcp --dport 9000 -j ACCEPT 2>/dev/null; then
  iptables -I INPUT 1 -p tcp --dport 9000 -j ACCEPT
fi
# Remove any legacy public TCP 8080 ACCEPT rule so plaintext HTTP is never exposed directly.
while iptables -C INPUT -p tcp --dport 8080 -j ACCEPT 2>/dev/null; do
  iptables -D INPUT -p tcp --dport 8080 -j ACCEPT
done
if command -v netfilter-persistent >/dev/null 2>&1; then
  netfilter-persistent save
fi

echo "==> Starting pqpayd..."
systemctl restart pqpayd
sleep 1
systemctl --no-pager status pqpayd || true

echo ""
echo "Setup complete! (Hardened mode: RPC bound to 127.0.0.1:8080, wallet requires Bearer token)"
echo "  1. Access Web Explorer securely via SSH tunnel from your laptop:"
echo "     ssh -i ~/.ssh/<your_ssh_key> -o IdentitiesOnly=yes -N -L 8080:127.0.0.1:8080 ubuntu@<VM_PUBLIC_IP>"
echo "     Then open: http://localhost:8080"
echo "  2. View node logs: sudo journalctl -u pqpayd -f"
echo "  3. View API Token: sudo grep PQPAY_API_TOKEN /etc/pqpay/pqpayd.env"

#!/usr/bin/env bash
# Hardened No-KYC Validator & Tor v3 Onion-SSH Bootstrap Script for QuantaPay (QTP)
#
# What this script configures on a fresh Ubuntu 24.04 VPS:
#   1. Sets timezone to UTC (no regional clock leakage) and installs Tor + UFW.
#   2. Moves SSH strictly to 127.0.0.1:22 exposed ONLY over a Tor v3 .onion hidden service
#      (closes public TCP port 22 completely once you confirm Onion SSH works!).
#   3. Creates an optional Tor v3 .onion P2P hidden service (port 9000 -> 127.0.0.1:9000)
#      so validators can peer over Tor without exposing clearnet IPs.
#   4. Installs pqpayd under an unprivileged `pqpay` system user with PQPAY_TOR_PROXY=127.0.0.1:9050.
#
# Usage:
#   sudo bash setup-hardened-validator.sh ./pqpayd-linux-amd64 [--lock-ssh]
set -euo pipefail

BIN_SRC="${1:-./pqpayd-linux-amd64}"
LOCK_SSH="${2:-}"

if [[ $EUID -ne 0 ]]; then
  echo "Run as root: sudo bash $0 <path-to-pqpayd-binary> [--lock-ssh]" >&2
  exit 1
fi

if [[ ! -f "$BIN_SRC" ]]; then
  echo "Binary not found: $BIN_SRC" >&2
  exit 1
fi

echo "==> 1. Setting UTC clock, safety swap, and installing Tor + UFW..."
timedatectl set-timezone UTC || true
if [[ ! -f /swapfile ]] && [[ "$(swapon --show | wc -l)" -eq 0 ]]; then
  fallocate -l 2G /swapfile && chmod 600 /swapfile && mkswap /swapfile && swapon /swapfile
  echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq tor ufw ca-certificates curl

echo "==> 2. Configuring Tor v3 Hidden Services (SSH + QuantaPay P2P)..."
if ! grep -q "ssh_hidden_service" /etc/tor/torrc; then
  cat <<'EOF' >> /etc/tor/torrc

# QuantaPay Hardened Operator SSH (Tor v3 Onion-Only)
HiddenServiceDir /var/lib/tor/ssh_hidden_service/
HiddenServiceVersion 3
HiddenServicePort 22 127.0.0.1:22

# QuantaPay P2P Onion Listener (PQ TLS 1.3 over Tor v3)
HiddenServiceDir /var/lib/tor/pqpay_p2p_service/
HiddenServiceVersion 3
HiddenServicePort 9000 127.0.0.1:9000
EOF
fi
systemctl enable --now tor
systemctl restart tor
for _ in $(seq 1 20); do
  [[ -f /var/lib/tor/ssh_hidden_service/hostname ]] && [[ -f /var/lib/tor/pqpay_p2p_service/hostname ]] && break
  sleep 1
done

SSH_ONION="$(cat /var/lib/tor/ssh_hidden_service/hostname)"
P2P_ONION="$(cat /var/lib/tor/pqpay_p2p_service/hostname)"

echo "==> 3. Installing pqpayd binary and hardened systemd unit..."
id -u pqpay >/dev/null 2>&1 || useradd --system --home /var/lib/pqpay --shell /usr/sbin/nologin pqpay
install -m 0755 "$BIN_SRC" /usr/local/bin/pqpayd
mkdir -p /var/lib/pqpay /etc/pqpay
chown -R pqpay:pqpay /var/lib/pqpay
chmod 0700 /var/lib/pqpay

if [[ ! -f /etc/pqpay/pqpayd.env ]]; then
  TOKEN="$(openssl rand -hex 24)"
  cat <<EOF > /etc/pqpay/pqpayd.env
PQPAY_DATA_DIR=/var/lib/pqpay
PQPAY_P2P_LISTEN=0.0.0.0:9000
PQPAY_RPC_LISTEN=127.0.0.1:8080
PQPAY_PEERS=seed1.quantapay.org:9000,seed2.quantapay.org:9000,seed3.quantapay.org:9000
PQPAY_VALIDATORS=
PQPAY_VALIDATOR_MODE=false
PQPAY_BLOCK_INTERVAL=5s
PQPAY_FOUNDER_ADDR=
PQPAY_REWARD_ADDR=
PQPAY_API_TOKEN=${TOKEN}
PQPAY_FAUCET_AMOUNT=
PQPAY_FAUCET_COOLDOWN=1h
PQPAY_TOR_PROXY=127.0.0.1:9050
PQPAY_TOR_ALL=false
PQPAY_EXTRA_FLAGS=
EOF
  chmod 0600 /etc/pqpay/pqpayd.env
fi

cat <<'EOF' > /etc/systemd/system/pqpayd.service
[Unit]
Description=QuantaPay (QTP) Hardened Post-Quantum BFT Validator
After=network-online.target tor.service
Wants=network-online.target tor.service

[Service]
Type=simple
User=pqpay
Group=pqpay
EnvironmentFile=/etc/pqpay/pqpayd.env
ExecStart=/usr/local/bin/pqpayd \
  --data-dir=${PQPAY_DATA_DIR} \
  --p2p-listen=${PQPAY_P2P_LISTEN} \
  --rpc-listen=${PQPAY_RPC_LISTEN} \
  --peers=${PQPAY_PEERS} \
  --validators=${PQPAY_VALIDATORS} \
  --validator=${PQPAY_VALIDATOR_MODE} \
  --block-interval=${PQPAY_BLOCK_INTERVAL} \
  --founder-addr=${PQPAY_FOUNDER_ADDR} \
  --reward-addr=${PQPAY_REWARD_ADDR} \
  --api-token=${PQPAY_API_TOKEN} \
  --faucet-amount=${PQPAY_FAUCET_AMOUNT} \
  --faucet-cooldown=${PQPAY_FAUCET_COOLDOWN} \
  --tor-proxy=${PQPAY_TOR_PROXY} \
  --tor-all=${PQPAY_TOR_ALL} \
  ${PQPAY_EXTRA_FLAGS}
Restart=always
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/pqpay

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now pqpayd

echo "==> 4. Configuring firewall..."
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw allow 9000/tcp comment 'QuantaPay PQ TLS 1.3 P2P' >/dev/null

if [[ "$LOCK_SSH" == "--lock-ssh" ]]; then
  echo "==> LOCKING SSH TO TOR ONION ONLY (closing public port 22 & disabling ssh.socket)..."
  mkdir -p /etc/ssh/sshd_config.d
  cat <<'EOF' > /etc/ssh/sshd_config.d/01-qtp-onion-only.conf
ListenAddress 127.0.0.1
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
EOF
  sshd -t
  # Ubuntu 24.04 uses ssh.socket (systemd socket activation) which ignores ListenAddress unless disabled.
  systemctl stop ssh.socket >/dev/null 2>&1 || true
  systemctl disable ssh.socket >/dev/null 2>&1 || true
  systemctl enable --now ssh.service >/dev/null 2>&1 || systemctl enable --now ssh >/dev/null 2>&1
  systemctl restart ssh.service >/dev/null 2>&1 || systemctl restart ssh
  ufw delete allow 22/tcp >/dev/null 2>&1 || true
  ufw --force enable >/dev/null
  ufw reload >/dev/null
else
  echo "==> Leaving public port 22 temporarily open until you TEST Tor Onion SSH!"
  ufw allow 22/tcp comment 'Temporary SSH bootstrap (remove with --lock-ssh)' >/dev/null
  ufw --force enable >/dev/null
fi

LOGIN_USER="${SUDO_USER:-root}"
echo ""
echo "================================================================="
echo "  QuantaPay Hardened Node Ready!"
echo "================================================================="
echo "  SSH Tor v3 Onion : ${SSH_ONION}"
echo "  P2P Tor v3 Onion : ${P2P_ONION}:9000"
echo ""
if [[ "$LOCK_SSH" != "--lock-ssh" ]]; then
  echo "  NEXT STEP (DO NOT SKIP):"
  echo "    1. Test Tor Onion SSH from your local machine first:"
  echo "       ssh -i ~/.ssh/qtp_mainnet_ed25519 -o IdentitiesOnly=yes -o ServerAliveInterval=30 -o 'ProxyCommand=nc -X 5 -x 127.0.0.1:9050 %h %p' ${LOGIN_USER}@${SSH_ONION}"
  echo "    2. Once connected over .onion, re-run with --lock-ssh to close public port 22 forever:"
  echo "       sudo bash $0 $BIN_SRC --lock-ssh"
fi

# QuantaPay Lightweight Fleet Health Monitor

`pqpay-monitor.py` is a zero-dependency pure Python 3 standard-library watchdog for validators, sentries, and home monitoring nodes.

## What It Checks

1. **Chain Liveness / Height Stall**: Alerts if block height fails to advance within `--stall-seconds` (default `45s`).
2. **ML-DSA-65 QuorumCert Participation**: Reads `fleet_upgrade.all_signing_qc` and alerts immediately if any active validator stops signing blocks.
3. **P2P Mesh Health**: Alerts if active PQ TLS 1.3 peers fall below `--min-peers`.
4. **Disk Capacity**: Watches `--disk-path` (e.g. `/var/lib/pqpay`) against `--max-disk-pct` (`85%`).
5. **HTTPS TLS Certificate Expiry**: Probes `--tls-hosts` (e.g. `quantapay.org,wallet.quantapay.org,explorer.quantapay.org`) and alerts `< 14` days before expiry.
6. **Optional Tor SOCKS5 Mode**: Pass `--tor-proxy=127.0.0.1:9050` to monitor `.onion` nodes or query external RPCs without revealing your home IP.

## Quick Setup (Linux / systemd)

```bash
sudo install -m 0755 deploy/monitoring/pqpay-monitor.py /usr/local/bin/pqpay-monitor.py
sudo install -m 0644 deploy/monitoring/pqpay-monitor.service /etc/systemd/system/pqpay-monitor.service

cat <<'EOF' | sudo tee /etc/pqpay/monitor.env >/dev/null
PQPAY_MONITOR_RPC=http://127.0.0.1:8080
PQPAY_MONITOR_TLS_HOSTS=quantapay.org,wallet.quantapay.org,explorer.quantapay.org
PQPAY_MONITOR_DISK_PATH=/var/lib/pqpay
# Optional Discord / Slack / ntfy webhook URL:
PQPAY_MONITOR_WEBHOOK_URL=
# Optional Tor SOCKS5 proxy for anonymous probing:
PQPAY_MONITOR_TOR_PROXY=
EOF
sudo chmod 0600 /etc/pqpay/monitor.env
sudo systemctl daemon-reload
sudo systemctl enable --now pqpay-monitor
```

## One-Shot Verification

```bash
python3 deploy/monitoring/pqpay-monitor.py \
  --rpc-url https://explorer.quantapay.org \
  --tls-hosts quantapay.org,wallet.quantapay.org,explorer.quantapay.org \
  --once
```

#!/usr/bin/env python3
"""QuantaPay Lightweight Fleet Health Monitor & Alerting Daemon (Pure Python 3 stdlib).

Monitors one or more QuantaPay /api/status RPC endpoints (optionally over Tor SOCKS5),
local disk usage, and HTTPS TLS certificate expiry. Dispatches JSON webhook alerts
(Discord / Slack / ntfy / generic webhook) with per-incident cooldown deduplication.

Zero third-party dependencies. Zero secrets logged. Safe for Tor-only & home-PC setups.
"""

import argparse
import datetime
import http.client
import json
import os
import shutil
import socket
import ssl
import struct
import sys
import time
import urllib.parse
import urllib.request


def socks5_connect(proxy_host, proxy_port, target_host, target_port, timeout=15):
    """Minimal RFC 1928 SOCKS5 TCP tunnel supporting domain names (including .onion)."""
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        sock.sendall(b"\x05\x01\x00")
        resp = sock.recv(2)
        if len(resp) != 2 or resp[0] != 5 or resp[1] != 0:
            raise OSError("SOCKS5 greeting rejected")
        host_b = target_host.encode("utf-8")
        if len(host_b) > 255:
            raise OSError("SOCKS5 hostname too long")
        req = b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + struct.pack("!H", target_port)
        sock.sendall(req)
        hdr = sock.recv(4)
        if len(hdr) != 4 or hdr[0] != 5 or hdr[1] != 0:
            code = hdr[1] if len(hdr) >= 2 else -1
            raise OSError(f"SOCKS5 connect failed (reply={code})")
        atyp = hdr[3]
        if atyp == 1:
            sock.recv(4 + 2)
        elif atyp == 3:
            ln = sock.recv(1)[0]
            sock.recv(ln + 2)
        elif atyp == 4:
            sock.recv(16 + 2)
        return sock
    except Exception:
        sock.close()
        raise


def fetch_json(url, tor_proxy="", timeout=15):
    """Fetch JSON over HTTP(S), optionally routed through a local Tor SOCKS5 proxy."""
    parsed = urllib.parse.urlparse(url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    if not tor_proxy:
        req = urllib.request.Request(url, headers={"User-Agent": "pqpay-monitor/1.0"})
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            if resp.status != 200:
                raise OSError(f"HTTP {resp.status}")
            return json.loads(resp.read().decode("utf-8"))

    p_host, p_port_s = tor_proxy.rsplit(":", 1)
    raw_sock = socks5_connect(p_host, int(p_port_s), host, port, timeout=timeout)
    if scheme == "https":
        ctx = ssl.create_default_context()
        raw_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    conn.sock = raw_sock
    try:
        conn.request("GET", path, headers={"Host": host, "User-Agent": "pqpay-monitor/1.0"})
        resp = conn.getresponse()
        body = resp.read()
        if resp.status != 200:
            raise OSError(f"HTTP {resp.status}")
        return json.loads(body.decode("utf-8"))
    finally:
        conn.close()


def check_tls_expiry_days(hostname, port=443, timeout=10):
    """Return days remaining until a host's TLS certificate expires."""
    ctx = ssl.create_default_context()
    with socket.create_connection((hostname, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
            cert = ssock.getpeercert()
    not_after = cert.get("notAfter", "")
    # OpenSSL format: 'May 12 12:00:00 2027 GMT'
    exp_dt = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
        tzinfo=datetime.timezone.utc
    )
    now_dt = datetime.datetime.now(datetime.timezone.utc)
    return (exp_dt - now_dt).total_seconds() / 86400.0


def send_webhook(webhook_url, severity, title, details, tor_proxy=""):
    """Dispatch a generic/Discord/Slack-compatible JSON alert webhook."""
    if not webhook_url:
        return
    msg = f"[QuantaPay Monitor · {severity}] {title}\n{details}"
    payload = json.dumps({"content": msg, "text": msg, "severity": severity, "title": title}).encode("utf-8")
    if not tor_proxy:
        req = urllib.request.Request(
            webhook_url,
            data=payload,
            headers={"Content-Type": "application/json", "User-Agent": "pqpay-monitor/1.0"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=12) as resp:
            resp.read()
        return

    parsed = urllib.parse.urlparse(webhook_url)
    host = parsed.hostname
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    p_host, p_port_s = tor_proxy.rsplit(":", 1)
    raw_sock = socks5_connect(p_host, int(p_port_s), host, port, timeout=15)
    if parsed.scheme == "https":
        ctx = ssl.create_default_context()
        raw_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        conn = http.client.HTTPSConnection(host, port, timeout=15, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=15)
    conn.sock = raw_sock
    try:
        conn.request(
            "POST",
            path,
            body=payload,
            headers={
                "Host": host,
                "Content-Type": "application/json",
                "User-Agent": "pqpay-monitor/1.0",
            },
        )
        resp = conn.getresponse()
        resp.read()
    finally:
        conn.close()


class FleetMonitor:
    def __init__(self, args):
        self.args = args
        self.last_height = None
        self.last_height_change = time.monotonic()
        self.last_alert_sent = {}

    def emit_alert(self, key, severity, title, details):
        now = time.monotonic()
        prev = self.last_alert_sent.get(key, 0.0)
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        print(f"[{ts}] ALERT [{severity}] {title}: {details}", file=sys.stderr, flush=True)
        if self.args.webhook_url and (now - prev >= self.args.cooldown):
            try:
                send_webhook(self.args.webhook_url, severity, title, details, self.args.tor_proxy)
                self.last_alert_sent[key] = now
            except Exception as exc:
                print(f"[{ts}] WARN webhook delivery failed: {exc}", file=sys.stderr, flush=True)

    def run_once(self):
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        healthy = True

        # 1. RPC /api/status liveness, stall detection, QC signing, peer count, L7 rate limit.
        status_url = self.args.rpc_url.rstrip("/") + "/api/status"
        try:
            st = fetch_json(status_url, tor_proxy=self.args.tor_proxy, timeout=self.args.timeout)
            height = int(st.get("height", 0))
            peers = int(st.get("peer_count", 0))
            chain_id = st.get("chain_id", "unknown")
            node_ver = st.get("node_version", "unknown")
            fu = st.get("fleet_upgrade") or {}
            all_qc = fu.get("all_signing_qc", True)
            upgraded = fu.get("upgraded_validators")
            active = fu.get("active_validators")
            rl = st.get("rpc_rate_limit") or {}
            rejected = rl.get("rejected_total", 0)

            now = time.monotonic()
            if self.last_height is None or height > self.last_height:
                self.last_height = height
                self.last_height_change = now
            else:
                stalled_sec = now - self.last_height_change
                if stalled_sec >= self.args.stall_seconds:
                    healthy = False
                    self.emit_alert(
                        "height_stall",
                        "CRITICAL",
                        f"Chain height stalled at #{height}",
                        f"No new block for {int(stalled_sec)}s on {status_url} (chain_id={chain_id})",
                    )

            if peers < self.args.min_peers:
                healthy = False
                self.emit_alert(
                    "low_peers",
                    "WARN",
                    f"Low P2P peer count ({peers} < {self.args.min_peers})",
                    f"Node {status_url} has only {peers} active PQ TLS 1.3 peers",
                )

            if fu and not all_qc:
                healthy = False
                missing = [
                    f"{v.get('moniker')}({v.get('recent_qc_signed')}/{v.get('recent_qc_window')})"
                    for v in fu.get("validators", [])
                    if int(v.get("recent_qc_signed", 0)) == 0
                ]
                self.emit_alert(
                    "qc_degraded",
                    "CRITICAL",
                    "Validator missing ML-DSA-65 QuorumCert signatures",
                    f"all_signing_qc=false | silent={', '.join(missing) or 'unknown'}",
                )

            print(
                f"[{ts}] OK height=#{height} chain={chain_id} ver={node_ver} "
                f"peers={peers} fleet={upgraded}/{active} all_qc={all_qc} rpc_429={rejected}",
                flush=True,
            )
        except Exception as exc:
            healthy = False
            self.emit_alert("rpc_down", "CRITICAL", "RPC /api/status unreachable", f"{status_url}: {exc}")

        # 2. Optional local disk usage check.
        if self.args.disk_path and os.path.exists(self.args.disk_path):
            usage = shutil.disk_usage(self.args.disk_path)
            used_pct = (usage.used / usage.total) * 100.0 if usage.total > 0 else 0.0
            if used_pct >= self.args.max_disk_pct:
                healthy = False
                self.emit_alert(
                    "disk_high",
                    "WARN",
                    f"Disk usage {used_pct:.1f}% >= {self.args.max_disk_pct}%",
                    f"Path {self.args.disk_path} has {usage.free / (1024**3):.2f} GiB free",
                )

        # 3. Optional HTTPS TLS certificate expiry check.
        if self.args.tls_hosts and not self.args.tor_proxy:
            for host in [h.strip() for h in self.args.tls_hosts.split(",") if h.strip()]:
                try:
                    days_left = check_tls_expiry_days(host)
                    if days_left < self.args.min_tls_days:
                        healthy = False
                        self.emit_alert(
                            f"tls_{host}",
                            "WARN",
                            f"TLS cert expiring in {days_left:.1f} days ({host})",
                            f"Renew Caddy/ACME certificate for {host} (threshold={self.args.min_tls_days}d)",
                        )
                except Exception as exc:
                    healthy = False
                    self.emit_alert(f"tls_err_{host}", "WARN", f"TLS probe failed ({host})", str(exc))

        return healthy


def parse_args():
    p = argparse.ArgumentParser(description="QuantaPay Fleet Health Monitor (pure Python 3 stdlib)")
    p.add_argument("--rpc-url", default=os.environ.get("PQPAY_MONITOR_RPC", "http://127.0.0.1:8080"))
    p.add_argument("--tor-proxy", default=os.environ.get("PQPAY_MONITOR_TOR_PROXY", ""))
    p.add_argument("--webhook-url", default=os.environ.get("PQPAY_MONITOR_WEBHOOK_URL", ""))
    p.add_argument("--tls-hosts", default=os.environ.get("PQPAY_MONITOR_TLS_HOSTS", ""))
    p.add_argument("--disk-path", default=os.environ.get("PQPAY_MONITOR_DISK_PATH", "/var/lib/pqpay"))
    p.add_argument("--max-disk-pct", type=float, default=85.0)
    p.add_argument("--min-tls-days", type=float, default=14.0)
    p.add_argument("--min-peers", type=int, default=2)
    p.add_argument("--stall-seconds", type=int, default=45)
    p.add_argument("--interval", type=int, default=30)
    p.add_argument("--cooldown", type=int, default=900, help="seconds between repeated identical alerts")
    p.add_argument("--timeout", type=int, default=15)
    p.add_argument("--once", action="store_true", help="run a single health probe and exit (0=OK, 1=alert)")
    return p.parse_args()


def main():
    args = parse_args()
    mon = FleetMonitor(args)
    if args.once:
        ok = mon.run_once()
        sys.exit(0 if ok else 1)
    while True:
        mon.run_once()
        time.sleep(max(5, args.interval))


if __name__ == "__main__":
    main()

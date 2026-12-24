#!/usr/bin/env python3
"""Zero-dependency headless browser visual layout & wrapping auditor for QuantaPay web & wallet."""

from __future__ import annotations

import argparse
import base64
import functools
import hashlib
import http.server
import json
import os
import pathlib
import platform
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent

DEVICE_PROFILES: list[tuple[str, int, int, float, bool, str]] = [
    ("desktop", 1440, 900, 1.0, False, ""),
    ("macbook", 1280, 800, 2.0, False, ""),
    ("laptop", 1024, 768, 1.0, False, ""),
    (
        "iphone-15",
        390,
        844,
        3.0,
        True,
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
    ),
    (
        "iphone-se",
        375,
        667,
        2.0,
        True,
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1",
    ),
    (
        "android-pixel",
        412,
        915,
        2.625,
        True,
        "Mozilla/5.0 (Linux; Android 15; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
    ),
    (
        "android-compact",
        360,
        800,
        3.0,
        True,
        "Mozilla/5.0 (Linux; Android 15; SM-S921B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
    ),
]

WORST_CASE_API = {
    "/api/status": {
        "height": 9999999,
        "active_validators": 4,
        "quorum_required": 3,
        "total_minted_qtp": "20999999.99999999 QTP",
        "founder_minted_qtp": "2100000.00000000 QTP",
        "founder_enforced": True,
        "fee_vault_qtp": "1234.56780000 QTP",
        "swap_count": 128,
        "peer_count": 3,
        "runtime_version": 1,
        "min_tx_fee": 10000,
        "node_version": "v0.23.6-testnet",
        "chain_id": "quantapay-testnet-1",
        "state_root": "d3a3845930e38025abcd1234567890abcdef",
        "consensus_mode": "HotStuff Linear O(N) BFT (3/4 ML-DSA-65 QC)",
        "mempool_size": 0,
        "pq_tls_curve": "X25519MLKEM768",
        "auth_required": True,
        "validator_set": ["a", "b", "c", "d"],
        "active_pq_algorithms": [{"name": "ML-DSA-87"}, {"name": "ML-DSA-65"}],
        "offers": [],
    },
    "/api/blocks": {
        "blocks": [
            {
                "height": 9999999 - i,
                "round": 2 if i % 3 == 0 else 0,
                "proposer": "b688103a91b3",
                "quorum_votes": 3,
                "new_root": "d3a3845930e3",
                "tx_count": 0,
                "validator_pay": "40.00000000 QTP",
                "founder_pay": "10.00000000 QTP",
            }
            for i in range(10)
        ]
    },
    "/api/validators": {
        "next_epoch_height": 10000000,
        "min_stake_qtp": "100.00000000 QTP",
        "validators": [
            {"moniker": m, "validator_id": "27bcd5ce3b9bb08ceb56", "stake_qtp": "1000.00000000 QTP", "status": "ACTIVE", "slashed_count": 0}
            for m in ("qtp-se-01", "qtp-ro-01", "Danbo", "qtp-ap-01")
        ],
    },
    "/api/proposals": {"proposals": []},
    "/api/vaults": {"count": 0, "vaults": []},
    "/api/swaps": {"count": 0, "swaps": []},
}

SITE_PAGES = sorted(f"/{p.name}" for p in (ROOT_DIR / "site").glob("*.html"))

WALLET_EXTRA_PAGES = [
    "/checkout-demo.html",
]

WALLET_TABS = [
    "overview",
    "send",
    "pos",
    "audit",
    "stake",
    "swap",
    "recovery",
    "vault",
    "security",
]

JS_AUDIT_EXPR = r"""
(() => {
  const vw = window.innerWidth;
  const docEl = document.documentElement;
  const issues = [];

  const desc = (el) => {
    if (!el || !el.tagName) return 'unknown';
    let s = el.tagName.toLowerCase();
    if (el.id) s += '#' + el.id;
    const cls = (typeof el.className === 'string' ? el.className : '')
      .trim().split(/\s+/).filter(Boolean).slice(0, 3);
    if (cls.length) s += '.' + cls.join('.');
    return s;
  };
  const preview = (el) => (el.innerText || el.textContent || '').replace(/\s+/g, ' ').trim().slice(0, 72);
  const isVisible = (el) => {
    if (!el || el.nodeType !== 1) return false;
    const st = getComputedStyle(el);
    if (st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity) === 0) return false;
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };
  const inIntentionalScroller = (el) => {
    let cur = el;
    while (cur && cur !== document.body && cur !== docEl) {
      const ox = getComputedStyle(cur).overflowX;
      if ((ox === 'auto' || ox === 'scroll') && cur.clientWidth > 0) return true;
      cur = cur.parentElement;
    }
    return false;
  };

  if (docEl.scrollWidth > vw + 1) {
    issues.push({
      rule: 'PAGE_OVERFLOW',
      selector: 'documentElement',
      text: `scrollWidth=${docEl.scrollWidth} > innerWidth=${vw}`,
    });
  }

  for (const el of document.querySelectorAll('body *')) {
    if (!isVisible(el)) continue;
    const tag = el.tagName.toLowerCase();
    const ox = getComputedStyle(el).overflowX;
    const r = el.getBoundingClientRect();
    if (ox !== 'auto' && ox !== 'scroll' && ox !== 'hidden' && !inIntentionalScroller(el)) {
      if (r.right > vw + 2) {
        issues.push({
          rule: 'VIEWPORT_CLIP',
          selector: desc(el),
          text: `right=${Math.round(r.right)} > vw=${vw} :: ${preview(el)}`,
        });
      }
      if (tag !== 'svg' && !(el instanceof SVGElement) && el.scrollWidth > el.clientWidth + 3 && el.clientWidth > 20) {
        issues.push({
          rule: 'ELEMENT_OVERFLOW',
          selector: desc(el),
          text: `scrollWidth=${el.scrollWidth} > clientWidth=${el.clientWidth} :: ${preview(el)}`,
        });
      }
    }
  }

  for (const box of document.querySelectorAll('.card, .step-card, .tel-cell, .callout, .notice')) {
    if (!isVisible(box)) continue;
    const br = box.getBoundingClientRect();
    for (const child of box.querySelectorAll('*')) {
      if (!isVisible(child) || inIntentionalScroller(child)) continue;
      const cr = child.getBoundingClientRect();
      if (cr.right > br.right + 2 && getComputedStyle(box).overflowX !== 'auto') {
        issues.push({
          rule: 'CARD_PROTRUSION',
          selector: `${desc(box)} > ${desc(child)}`,
          text: `child.right=${Math.round(cr.right)} > box.right=${Math.round(br.right)} :: ${preview(child)}`,
        });
        break;
      }
    }
  }

  for (const codeEl of document.querySelectorAll('h1 code, h2 code, h3 code, h1 .mono, h2 .mono, h3 .mono')) {
    if (!isVisible(codeEl)) continue;
    const rects = Array.from(codeEl.getClientRects()).filter(r => r.width > 1 && r.height > 1);
    if (rects.length > 1 && (codeEl.innerText || '').trim().length <= 28) {
      issues.push({
        rule: 'HEADING_CODE_WRAP',
        selector: desc(codeEl),
        text: `rects=${rects.length} :: ${preview(codeEl)}`,
      });
    }
  }

  for (const pill of document.querySelectorAll('.hero-pill, .badge-live, .spec-pill')) {
    if (!isVisible(pill)) continue;
    const st = getComputedStyle(pill);
    const lh = parseFloat(st.lineHeight) || parseFloat(st.fontSize) * 1.4 || 20;
    const h = pill.getBoundingClientRect().height;
    if (vw >= 1024 && h > lh * 2.2) {
      issues.push({
        rule: 'PILL_WRAP',
        selector: desc(pill),
        text: `height=${Math.round(h)} > 2 lines :: ${preview(pill)}`,
      });
    }
  }

  for (const grid of document.querySelectorAll('.grid-2, .grid-3, .sub-grid-4, .sub-grid-3')) {
    if (!isVisible(grid)) continue;
    const ctrls = [];
    for (const row of grid.querySelectorAll(':scope > .form-row')) {
      if (!isVisible(row)) continue;
      const ctrl = row.querySelector('input:not([type="checkbox"]):not([type="radio"]):not([type="file"]), select');
      if (!ctrl || !isVisible(ctrl)) continue;
      const r = ctrl.getBoundingClientRect();
      ctrls.push({ el: ctrl, top: r.top, bottom: r.bottom, height: r.height });
    }
    for (let i = 0; i < ctrls.length; i++) {
      for (let j = i + 1; j < ctrls.length; j++) {
        const a = ctrls[i], b = ctrls[j];
        if (Math.abs(a.top - b.top) < 35) {
          if (Math.abs(a.height - b.height) > 4 || Math.abs(a.bottom - b.bottom) > 6) {
            issues.push({
              rule: 'FORM_GRID_MISALIGN',
              selector: `${desc(a.el)} vs ${desc(b.el)}`,
              text: `heights=${Math.round(a.height)}/${Math.round(b.height)} bottoms=${Math.round(a.bottom)}/${Math.round(b.bottom)}`,
            });
          }
        }
      }
    }
  }

  for (const valEl of document.querySelectorAll('.val, .tel-v, .stat-val')) {
    if (!isVisible(valEl)) continue;
    if (valEl.scrollWidth > valEl.clientWidth + 2) {
      issues.push({
        rule: 'KPI_OVERFLOW',
        selector: desc(valEl),
        text: `scrollWidth=${valEl.scrollWidth} > clientWidth=${valEl.clientWidth} :: ${preview(valEl)}`,
      });
    }
    const cs = getComputedStyle(valEl);
    const fs = parseFloat(cs.fontSize) || 16;
    const lh = parseFloat(cs.lineHeight) || (fs * 1.35);
    const vr = valEl.getBoundingClientRect();
    if (preview(valEl).length > 0 && vr.height > lh * 1.55) {
      issues.push({
        rule: 'KPI_LINE_WRAP',
        selector: desc(valEl),
        text: `height=${Math.round(vr.height)} > 1.55*lineHeight(${Math.round(lh)}) :: ${preview(valEl)}`,
      });
    }
  }

  for (const grid of document.querySelectorAll('.telemetry, .grid, .stat-grid')) {
    if (!isVisible(grid)) continue;
    const cells = Array.from(grid.children).filter(c => isVisible(c) && c.querySelector('.tel-v, .val, .stat-val'));
    if (cells.length < 2) continue;
    const rows = [];
    for (const c of cells) {
      const r = c.getBoundingClientRect();
      const valEl = c.querySelector('.tel-v, .val, .stat-val');
      const vr = valEl.getBoundingClientRect();
      let row = rows.find(rw => Math.abs(rw.top - r.top) <= 12);
      if (!row) {
        row = { top: r.top, items: [] };
        rows.push(row);
      }
      row.items.push({ cell: c, h: r.height, valTop: vr.top });
    }
    for (const rw of rows) {
      if (rw.items.length < 2) continue;
      const minH = Math.min(...rw.items.map(it => it.h));
      const minValTop = Math.min(...rw.items.map(it => it.valTop));
      for (const it of rw.items) {
        if (Math.abs(it.h - minH) > 4 || Math.abs(it.valTop - minValTop) > 4) {
          issues.push({
            rule: 'KPI_ROW_MISALIGN',
            selector: desc(it.cell),
            text: `height=${Math.round(it.h)}(min=${Math.round(minH)}), valTop=${Math.round(it.valTop)}(min=${Math.round(minValTop)}) :: ${preview(it.cell)}`,
          });
        }
      }
    }
  }

  if (vw >= 1024) {
    for (const tw of document.querySelectorAll('.table-scroll, .table-wrap')) {
      if (!isVisible(tw)) continue;
      if (tw.scrollWidth > tw.clientWidth + 2) {
        issues.push({
          rule: 'DESKTOP_TABLE_SCROLL',
          selector: desc(tw),
          text: `scrollWidth=${tw.scrollWidth} > clientWidth=${tw.clientWidth} :: ${preview(tw)}`,
        });
      }
    }
  }

  // USWDS typography guardrails
  const bodyCS = getComputedStyle(document.body);
  if (bodyCS.webkitFontSmoothing === 'antialiased') {
    issues.push({
      rule: 'USWDS_FONT_SMOOTHING',
      selector: 'body',
      text: `webkitFontSmoothing=${bodyCS.webkitFontSmoothing}`,
    });
  }
  const bodyFS = parseFloat(bodyCS.fontSize) || 0;
  if (bodyFS < 15.5) {
    issues.push({
      rule: 'USWDS_BODY_SIZE',
      selector: 'body',
      text: `fontSize=${bodyFS}px < 15.5px`,
    });
  }
  const bodyLH = parseFloat(bodyCS.lineHeight) || 0;
  if (bodyFS > 0 && bodyLH > 0 && (bodyLH / bodyFS) < 1.45) {
    issues.push({
      rule: 'USWDS_BODY_LINE_HEIGHT',
      selector: 'body',
      text: `lineHeight/fontSize=${(bodyLH / bodyFS).toFixed(2)} < 1.45`,
    });
  }

  // Deduplicate identical selector+rule hits
  const seen = new Set();
  return issues.filter(it => {
    const k = it.rule + '|' + it.selector;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
})()
"""


def find_browser_binary(explicit: str | None = None) -> str:
    if explicit:
        return explicit
    env_bin = os.environ.get("VISUAL_AUDIT_BROWSER")
    if env_bin and pathlib.Path(env_bin).exists():
        return env_bin
    candidates = [
        shutil.which("google-chrome"),
        shutil.which("chromium"),
        shutil.which("chromium-browser"),
        shutil.which("chrome"),
        shutil.which("msedge"),
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    ]
    for cand in candidates:
        if cand and pathlib.Path(cand).exists():
            return str(cand)
    raise FileNotFoundError("No headless Chrome/Chromium/Edge binary found; set VISUAL_AUDIT_BROWSER")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class AuditHTTPHandler(http.server.SimpleHTTPRequestHandler):
    """Serves site/ under /site/* and wallet-web/ under /wallet/* with stubbed /api/*."""

    def translate_path(self, path: str) -> str:
        parsed = urllib.parse.urlparse(path).path
        if parsed.startswith("/wallet/"):
            rel = parsed[len("/wallet/"):] or "index.html"
            base = ROOT_DIR / "wallet-web"
        elif parsed.startswith("/explorer/"):
            rel = parsed[len("/explorer/"):] or "index.html"
            base = ROOT_DIR / "pkg" / "node" / "web"
        elif parsed.startswith("/site/"):
            rel = parsed[len("/site/"):] or "index.html"
            base = ROOT_DIR / "site"
        else:
            rel = parsed.lstrip("/") or "index.html"
            base = ROOT_DIR / "site"
        safe_rel = pathlib.PurePosixPath(urllib.parse.unquote(rel))
        parts = [p for p in safe_rel.parts if p not in ("..", "", "/")]
        return str(base.joinpath(*parts))

    def do_GET(self) -> None:
        p = urllib.parse.urlparse(self.path).path
        if p == "/api/wallet":
            payload = json.dumps({"error": "unauthorized"}).encode("utf-8")
            self.send_response(401)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        if p.startswith("/api/"):
            body = WORST_CASE_API.get(p, WORST_CASE_API["/api/status"])
            payload = json.dumps(body).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return
        super().do_GET()

    def log_message(self, fmt: str, *args: object) -> None:
        return


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True

    def handle_error(self, request: object, client_address: object) -> None:
        return


class MinimalCDPClient:
    """Zero-dependency RFC-6455 WebSocket client for Chrome DevTools Protocol."""

    def __init__(self, ws_url: str) -> None:
        parsed = urllib.parse.urlparse(ws_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        resource = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        self.sock = socket.create_connection((host, port), timeout=15)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        handshake = (
            f"GET {resource} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(handshake.encode("ascii"))
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("CDP WebSocket handshake closed early")
            buf += chunk
        header, rest = buf.split(b"\r\n\r\n", 1)
        if b" 101 " not in header.splitlines()[0]:
            raise ConnectionError(f"Unexpected WS handshake: {header.splitlines()[0]!r}")
        self._buf = bytearray(rest)
        self._next_id = 1

    def _read_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise ConnectionError("CDP socket EOF")
            self._buf.extend(chunk)
        out = bytes(self._buf[:n])
        del self._buf[:n]
        return out

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        mask = os.urandom(4)
        length = len(payload)
        header = bytearray([0x80 | opcode])
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def _recv_message(self) -> str:
        fragments = bytearray()
        while True:
            b0, b1 = self._read_exact(2)
            fin = (b0 & 0x80) != 0
            opcode = b0 & 0x0F
            masked = (b1 & 0x80) != 0
            length = b1 & 0x7F
            if length == 126:
                (length,) = struct.unpack("!H", self._read_exact(2))
            elif length == 127:
                (length,) = struct.unpack("!Q", self._read_exact(8))
            mask = self._read_exact(4) if masked else b""
            payload = self._read_exact(length)
            if masked:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            if opcode == 0x8:  # close
                raise ConnectionError("CDP closed connection")
            if opcode == 0x9:  # ping -> pong
                self._send_frame(0xA, payload)
                continue
            if opcode in (0x1, 0x0):
                fragments.extend(payload)
                if fin:
                    return fragments.decode("utf-8", errors="replace")

    def call(self, method: str, params: dict[str, object] | None = None) -> dict[str, object]:
        msg_id = self._next_id
        self._next_id += 1
        req = {"id": msg_id, "method": method, "params": params or {}}
        self._send_frame(0x1, json.dumps(req).encode("utf-8"))
        while True:
            msg = json.loads(self._recv_message())
            if msg.get("id") == msg_id:
                if "error" in msg:
                    raise RuntimeError(f"CDP {method} error: {msg['error']}")
                return msg.get("result") or {}

    def eval_js(self, expr: str) -> object:
        res = self.call(
            "Runtime.evaluate",
            {"expression": expr, "returnByValue": True, "awaitPromise": True},
        )
        if "exceptionDetails" in res:
            raise RuntimeError(f"JS exception: {res['exceptionDetails']}")
        return (res.get("result") or {}).get("value")

    def set_viewport(
        self,
        width: int,
        height: int,
        dpr: float = 1.0,
        mobile: bool = False,
        user_agent: str = "",
    ) -> None:
        self.call(
            "Emulation.setDeviceMetricsOverride",
            {
                "width": width,
                "height": height,
                "deviceScaleFactor": dpr,
                "mobile": mobile,
                "screenWidth": width,
                "screenHeight": height,
            },
        )
        self.call("Emulation.setTouchEmulationEnabled", {"enabled": mobile})
        if user_agent:
            self.call("Emulation.setUserAgentOverride", {"userAgent": user_agent})

    def navigate_and_wait(self, url: str) -> None:
        self.call("Page.navigate", {"url": url})
        deadline = time.time() + 10
        while time.time() < deadline:
            ready = self.eval_js("document.readyState")
            if ready == "complete":
                time.sleep(0.15)
                return
            time.sleep(0.05)

    def screenshot(self, path: pathlib.Path) -> None:
        res = self.call("Page.captureScreenshot", {"format": "png"})
        path.write_bytes(base64.b64decode(res["data"]))

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def launch_browser(browser_bin: str, dbg_port: int, user_data_dir: str) -> subprocess.Popen[str]:
    args = [
        browser_bin,
        "--headless=new",
        "--disable-gpu",
        "--no-sandbox",
        "--disable-dev-shm-usage",
        "--disable-extensions",
        "--no-first-run",
        "--no-default-browser-check",
        f"--remote-debugging-port={dbg_port}",
        f"--user-data-dir={user_data_dir}",
        "--window-size=1440,900",
        "about:blank",
    ]
    return subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True)


def connect_cdp(dbg_port: int) -> MinimalCDPClient:
    deadline = time.time() + 30
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{dbg_port}/json/list", timeout=2) as r:
                targets = json.loads(r.read().decode("utf-8"))
            for t in targets:
                if t.get("type") == "page" and t.get("webSocketDebuggerUrl"):
                    return MinimalCDPClient(t["webSocketDebuggerUrl"])
        except Exception:
            time.sleep(0.1)
    raise RuntimeError(f"Timed out connecting to browser CDP on port {dbg_port}")


FETCH_MOCK_SCRIPT = """
(() => {
  const mocks = %s;
  const origFetch = window.fetch.bind(window);
  window.fetch = async (input, init) => {
    try {
      const raw = typeof input === 'string' ? input : (input && input.url) || '';
      const u = new URL(raw, window.location.href);
      const isTarget = u.origin === window.location.origin || u.hostname === 'explorer.quantapay.org';
      if (isTarget && u.pathname.startsWith('/api/')) {
        if (u.pathname === '/api/wallet') {
          return new Response(JSON.stringify({error: 'unauthorized'}), {
            status: 401,
            headers: {'Content-Type': 'application/json'},
          });
        }
        const body = mocks[u.pathname] || mocks['/api/status'];
        return new Response(JSON.stringify(body), {
          status: 200,
          headers: {'Content-Type': 'application/json'},
        });
      }
    } catch (_) {}
    return origFetch(input, init);
  };
})();
""" % json.dumps(WORST_CASE_API)

MAC_SIM_CSS = (
    ".mono, code, .tel-v, .val, .stat-val, .spec-pill, .hero-pill, .badge "
    "{ letter-spacing: 0.05em !important; }"
)


def inject_mac_sim(cdp: MinimalCDPClient) -> None:
    cdp.eval_js(
        f"(() => {{"
        f"if (!document.getElementById('__qtp_mac_sim')) {{"
        f"  const st = document.createElement('style');"
        f"  st.id = '__qtp_mac_sim';"
        f"  st.textContent = {json.dumps(MAC_SIM_CSS)};"
        f"  document.head.appendChild(st);"
        f"}}"
        f"}})()"
    )


def run_audit(browser_bin: str, screenshots_dir: pathlib.Path | None, mac_sim: bool = True) -> int:
    http_port = free_port()
    server = ThreadedHTTPServer(("127.0.0.1", http_port), AuditHTTPHandler)
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    all_findings: list[dict[str, object]] = []
    passes: list[tuple[str, int, int, float, bool, str, bool]] = [
        (n, w, h, dpr, mob, ua, False) for n, w, h, dpr, mob, ua in DEVICE_PROFILES
    ]
    if mac_sim and sys.platform != "darwin":
        passes.extend([
            ("macbook-macsim", 1280, 800, 2.0, False, "", True),
            ("laptop-macsim", 1024, 768, 1.0, False, "", True),
        ])

    tmp_ctx = (
        tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        if "ignore_cleanup_errors" in tempfile.TemporaryDirectory.__init__.__code__.co_varnames
        else tempfile.TemporaryDirectory()
    )
    with tmp_ctx as tmp_profile:
        proc = None
        cdp = None
        for attempt in range(2):
            dbg_port = free_port()
            proc = launch_browser(browser_bin, dbg_port, tmp_profile)
            try:
                cdp = connect_cdp(dbg_port)
                break
            except RuntimeError:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        pass
                proc = None
                if attempt == 1:
                    raise
        try:
            assert cdp is not None
            cdp.call("Page.enable")
            cdp.call("Runtime.enable")
            default_ua = str(cdp.eval_js("navigator.userAgent") or "")
            cdp.call("Page.addScriptToEvaluateOnNewDocument", {"source": FETCH_MOCK_SCRIPT})

            for vp_name, w, h, dpr, mob, ua, use_mac_sim in passes:
                cdp.set_viewport(w, h, dpr=dpr, mobile=mob, user_agent=ua or default_ua)

                for page in SITE_PAGES:
                    url = f"http://127.0.0.1:{http_port}/site{page}"
                    cdp.navigate_and_wait(url)
                    time.sleep(0.08)
                    if use_mac_sim:
                        inject_mac_sim(cdp)
                    issues = cdp.eval_js(JS_AUDIT_EXPR) or []
                    if isinstance(issues, list) and issues:
                        all_findings.append({
                            "target": f"site{page}",
                            "viewport": f"{vp_name} ({w}x{h})",
                            "issues": issues,
                        })
                        if screenshots_dir:
                            screenshots_dir.mkdir(parents=True, exist_ok=True)
                            slug = page.strip("/").replace(".", "_")
                            cdp.screenshot(screenshots_dir / f"site_{slug}_{vp_name}.png")

                # Explorer UI audit (with worst-case live telemetry & blocks/validators mock)
                explorer_url = f"http://127.0.0.1:{http_port}/explorer/index.html"
                cdp.navigate_and_wait(explorer_url)
                time.sleep(0.15)
                if use_mac_sim:
                    inject_mac_sim(cdp)
                issues = cdp.eval_js(JS_AUDIT_EXPR) or []
                if isinstance(issues, list) and issues:
                    all_findings.append({
                        "target": "explorer/index.html",
                        "viewport": f"{vp_name} ({w}x{h})",
                        "issues": issues,
                    })
                    if screenshots_dir:
                        screenshots_dir.mkdir(parents=True, exist_ok=True)
                        cdp.screenshot(screenshots_dir / f"explorer_{vp_name}.png")

                # Wallet web audit: onboarding (#view-setup), unlock (#view-unlock), and all tabs
                wallet_url = f"http://127.0.0.1:{http_port}/wallet/index.html"
                cdp.navigate_and_wait(wallet_url)
                if use_mac_sim:
                    inject_mac_sim(cdp)
                for view_state in ("setup", "unlock"):
                    cdp.eval_js(
                        f"(() => {{"
                        f"for (const id of ['view-setup', 'view-unlock', 'view-wallet']) {{"
                        f"  const el = document.getElementById(id);"
                        f"  if (el) el.classList.toggle('hidden', id !== 'view-{view_state}');"
                        f"}}"
                        f"}})()"
                    )
                    time.sleep(0.05)
                    issues = cdp.eval_js(JS_AUDIT_EXPR) or []
                    if isinstance(issues, list) and issues:
                        all_findings.append({
                            "target": f"wallet#view-{view_state}",
                            "viewport": f"{vp_name} ({w}x{h})",
                            "issues": issues,
                        })
                        if screenshots_dir:
                            screenshots_dir.mkdir(parents=True, exist_ok=True)
                            cdp.screenshot(screenshots_dir / f"wallet_view_{view_state}_{vp_name}.png")

                cdp.eval_js(
                    "(() => {"
                    "const s = document.getElementById('view-setup'); if (s) s.classList.add('hidden');"
                    "const u = document.getElementById('view-unlock'); if (u) u.classList.add('hidden');"
                    "const w = document.getElementById('view-wallet'); if (w) w.classList.remove('hidden');"
                    "const kv = {'stat-bal':'123,456.78 QTP','stat-notes':'128','stat-height':'#9,999,999','stat-fee':'0.0001 QTP'};"
                    "for (const [id, val] of Object.entries(kv)) { const el = document.getElementById(id); if (el) el.textContent = val; }"
                    "})()"
                )
                for tab in WALLET_TABS:
                    cdp.eval_js(
                        f"(() => {{"
                        f"if (typeof switchTab === 'function') {{ switchTab('{tab}'); }}"
                        f"else {{"
                        f"  for (const el of document.querySelectorAll('section[id^=\"tab-\"]')) el.classList.add('hidden');"
                        f"  const target = document.getElementById('tab-{tab}'); if (target) target.classList.remove('hidden');"
                        f"}}"
                        f"}})()"
                    )
                    time.sleep(0.05)
                    issues = cdp.eval_js(JS_AUDIT_EXPR) or []
                    if isinstance(issues, list) and issues:
                        all_findings.append({
                            "target": f"wallet#tab-{tab}",
                            "viewport": f"{vp_name} ({w}x{h})",
                            "issues": issues,
                        })
                        if screenshots_dir:
                            screenshots_dir.mkdir(parents=True, exist_ok=True)
                            cdp.screenshot(screenshots_dir / f"wallet_{tab}_{vp_name}.png")

                for extra in WALLET_EXTRA_PAGES:
                    extra_url = f"http://127.0.0.1:{http_port}/wallet{extra}"
                    cdp.navigate_and_wait(extra_url)
                    time.sleep(0.05)
                    if use_mac_sim:
                        inject_mac_sim(cdp)
                    issues = cdp.eval_js(JS_AUDIT_EXPR) or []
                    if isinstance(issues, list) and issues:
                        all_findings.append({
                            "target": f"wallet{extra}",
                            "viewport": f"{vp_name} ({w}x{h})",
                            "issues": issues,
                        })
                        if screenshots_dir:
                            screenshots_dir.mkdir(parents=True, exist_ok=True)
                            slug = extra.strip("/").replace(".", "_")
                            cdp.screenshot(screenshots_dir / f"wallet_{slug}_{vp_name}.png")
        finally:
            if cdp:
                cdp.close()
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    pass
            server.shutdown()
            server.server_close()

    host_tag = f"{platform.system()}/{pathlib.Path(browser_bin).name}"
    total_checks = len(passes) * (len(SITE_PAGES) + 1 + 2 + len(WALLET_TABS) + len(WALLET_EXTRA_PAGES))
    if not all_findings:
        print(f"VISUAL_AUDIT_OK [{host_tag}]: {total_checks}/{total_checks} page/tab viewports passed with 0 layout violations.")
        return 0

    total_issues = sum(len(f["issues"]) for f in all_findings)
    print(f"VISUAL_AUDIT_FAILED [{host_tag}]: {total_issues} layout issue(s) across {len(all_findings)}/{total_checks} views:\n")
    for group in all_findings:
        print(f"[{group['viewport']}] {group['target']}")
        for it in group["issues"]:
            print(f"  - {it['rule']}: {it['selector']} -> {it['text']}")
    return 1


def main() -> int:
    parser = argparse.ArgumentParser(description="Headless visual & wrapping audit for QuantaPay web & wallet")
    parser.add_argument("--browser", help="Explicit Chrome/Edge binary path")
    parser.add_argument("--screenshots", help="Directory to save PNGs of failing viewports")
    parser.add_argument("--no-mac-sim", action="store_true", help="Skip macOS wide-font simulation passes")
    args = parser.parse_args()

    browser_bin = find_browser_binary(args.browser)
    ss_dir = pathlib.Path(args.screenshots) if args.screenshots else None
    return run_audit(browser_bin, ss_dir, mac_sim=not args.no_mac_sim)


if __name__ == "__main__":
    raise SystemExit(main())

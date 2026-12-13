#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

mkdir -p wallet-web

echo "==> Building QuantaPay Go-WebAssembly client wallet (deterministic reproducible build)..."
CGO_ENABLED=0 GOOS=js GOARCH=wasm go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o wallet-web/quantapay-wallet.wasm ./cmd/pqpay-wasm

GOROOT="$(go env GOROOT)"
if [[ -f "$GOROOT/lib/wasm/wasm_exec.js" ]]; then
  cp "$GOROOT/lib/wasm/wasm_exec.js" wallet-web/wasm_exec.js
elif [[ -f "$GOROOT/misc/wasm/wasm_exec.js" ]]; then
  cp "$GOROOT/misc/wasm/wasm_exec.js" wallet-web/wasm_exec.js
else
  echo "ERROR: wasm_exec.js not found in $GOROOT" >&2
  exit 1
fi
cp site/favicon.svg wallet-web/favicon.svg

echo "==> Building single-file offline air-gapped HTML wallet..."
python3 - << 'EOF'
import base64, gzip, hashlib, io, pathlib, re

root = pathlib.Path("wallet-web")
html = (root / "index.html").read_text(encoding="utf-8")
wasm_exec = (root / "wasm_exec.js").read_text(encoding="utf-8")
wasm_raw = (root / "quantapay-wallet.wasm").read_bytes()

# Pin deterministic PWA SW cache generation to exact WASM + index.html + app.js digest.
sw_path = root / "sw.js"
if sw_path.exists():
    h = hashlib.sha256()
    h.update(wasm_raw)
    h.update(html.encode("utf-8"))
    h.update((root / "app.js").read_bytes())
    wasm_tag = h.hexdigest()[:8]
    sw_txt = sw_path.read_text(encoding="utf-8")
    sw_next = re.sub(
        r"const CACHE_NAME = 'quantapay-vault-[^']*';",
        f"const CACHE_NAME = 'quantapay-vault-{wasm_tag}';",
        sw_txt,
        count=1,
    )
    if sw_next != sw_txt:
        sw_path.write_text(sw_next, encoding="utf-8")
        print(f"Pinned wallet-web/sw.js CACHE_NAME=quantapay-vault-{wasm_tag}")

# Pin gzip mtime=0 for bit-for-bit reproducible offline HTML builds.
gz_buf = io.BytesIO()
with gzip.GzipFile(filename="", mode="wb", fileobj=gz_buf, compresslevel=9, mtime=0) as gz:
    gz.write(wasm_raw)
wasm_gz_b64 = base64.b64encode(gz_buf.getvalue()).decode("ascii")

# Inline wasm_exec.js and gzipped WASM payload so the file opens directly from disk (file://) with zero network.
inline_block = (
    "<script>\n"
    f"window.__EMBEDDED_WASM_GZIP_B64__ = \"{wasm_gz_b64}\";\n"
    "</script>\n"
    "<script>\n"
    f"{wasm_exec}\n"
    "</script>"
)
target = '<script src="./wasm_exec.js"></script>'
assert target in html, "wasm_exec.js script tag not found in wallet-web/index.html"
offline_html = html.replace(target, inline_block, 1)

qr_tag = '<script src="./qr.js"></script>'
if qr_tag in offline_html and (root / "qr.js").exists():
    qr_js = (root / "qr.js").read_text(encoding="utf-8")
    offline_html = offline_html.replace(qr_tag, f"<script>\n{qr_js}\n</script>", 1)

app_tag = '<script src="./app.js"></script>'
assert app_tag in offline_html and (root / "app.js").exists(), "app.js script tag not found in wallet-web/index.html"
app_js = (root / "app.js").read_text(encoding="utf-8")
offline_html = offline_html.replace(app_tag, f"<script>\n{app_js}\n</script>", 1)

# Strip manifest link in offline single-file HTML so file:// opens cleanly without manifest warnings.
offline_html = offline_html.replace('  <link rel="manifest" href="./manifest.webmanifest" />\n', '', 1)
offline_html = offline_html.replace('<link rel="manifest" href="./manifest.webmanifest" />', '', 1)

# Inline SVG favicon as data URI so offline tab icon works too.
svg = (root / "favicon.svg").read_bytes()
svg_b64 = base64.b64encode(svg).decode("ascii")
offline_html = offline_html.replace(
    'href="./favicon.svg"',
    f'href="data:image/svg+xml;base64,{svg_b64}"',
    1,
)

(root / "quantapay-wallet-offline.html").write_text(offline_html, encoding="utf-8")
print(f"Wrote wallet-web/quantapay-wallet-offline.html ({len(offline_html)/1048576:.2f} MB)")
EOF

(cd wallet-web && sha256sum quantapay-wallet.wasm wasm_exec.js wallet-worker.js qr.js app.js quantapay-checkout.js checkout-demo.html index.html manifest.webmanifest sw.js quantapay-wallet-offline.html > SHA256SUMS.txt)
cat wallet-web/SHA256SUMS.txt

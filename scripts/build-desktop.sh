#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

VERSION="${VERSION:-$(git describe --tags --exact-match 2>/dev/null || echo dev)}"
DIST_DIR="${DIST_DIR:-dist}"
STAGE_DIR="pkg/desktop/webassets"
GOFLAGS="-trimpath -buildvcs=false"
LDFLAGS="-s -w -buildid= -X pqpay/pkg/buildinfo.Version=${VERSION}"

if [[ ! -f "wallet-web/quantapay-wallet.wasm" || ! -f "wallet-web/wasm_exec.js" ]]; then
  ./scripts/build-wallet-web.sh
fi

cleanup_stage() {
  find "$STAGE_DIR" -mindepth 1 ! -name '.gitkeep' -delete 2>/dev/null || true
}
trap cleanup_stage EXIT

cleanup_stage
mkdir -p "$DIST_DIR" "$STAGE_DIR"

cp wallet-web/index.html \
   wallet-web/app.js \
   wallet-web/qr.js \
   wallet-web/wallet-worker.js \
   wallet-web/favicon.svg \
   wallet-web/wasm_exec.js \
   wallet-web/quantapay-wallet.wasm \
   "$STAGE_DIR/"

echo "==> Building QuantaPay Desktop Wallet (${VERSION}) for Windows, macOS, and Linux..."
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build $GOFLAGS -ldflags="$LDFLAGS" -o "$DIST_DIR/pqpay-desktop-windows-amd64.exe" ./cmd/pqpay-desktop
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build $GOFLAGS -ldflags="$LDFLAGS" -o "$DIST_DIR/pqpay-desktop-darwin-arm64"      ./cmd/pqpay-desktop
CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build $GOFLAGS -ldflags="$LDFLAGS" -o "$DIST_DIR/pqpay-desktop-darwin-amd64"      ./cmd/pqpay-desktop
CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build $GOFLAGS -ldflags="$LDFLAGS" -o "$DIST_DIR/pqpay-desktop-linux-amd64"       ./cmd/pqpay-desktop
CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build $GOFLAGS -ldflags="$LDFLAGS" -o "$DIST_DIR/pqpay-desktop-linux-arm64"       ./cmd/pqpay-desktop

ls -lh "$DIST_DIR"/pqpay-desktop-*

#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ASSETS_DIR="$ROOT_DIR/android/app/src/main/assets"
mkdir -p "$ASSETS_DIR"

echo "=== Building Linux amd64 tgcall-server asset (stripped + gzipped) ==="
TMP_BIN="/tmp/tgcall-server-amd64-asset"
(
  cd "$ROOT_DIR"
  env GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
    go build -p 1 -gcflags="github.com/gotd/td/tg=-N -l" -ldflags="-s -w" \
    -o "$TMP_BIN" ./cmd/server
)
rm -f "$ASSETS_DIR/tgcall-server-amd64.gz" "$ASSETS_DIR/tgcall-src.tar.gz"
gzip -9 -c "$TMP_BIN" > "$ASSETS_DIR/tgcall-server-amd64.gz.bin"
rm -f "$TMP_BIN"

echo "=== Packing compact Go source tarball for arm64 VPS auto-build fallback ==="
tar -C "$ROOT_DIR" -czf "$ASSETS_DIR/tgcall-src.tar.gz.bin" \
  go.mod go.sum cmd pkg

ls -lh "$ASSETS_DIR/"

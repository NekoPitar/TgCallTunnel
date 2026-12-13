#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ABI="${1:-arm64-v8a}"
API_LEVEL="${ANDROID_NATIVE_API_LEVEL:-24}"
NDK_DIR="${ANDROID_NDK_HOME:-${ANDROID_NDK_ROOT:-}}"

case "$ABI" in
  arm64-v8a)
    GOARCH="arm64"
    GOARM=""
    CLANG_PREFIX="aarch64-linux-android"
    ;;
  armeabi-v7a)
    GOARCH="arm"
    GOARM="7"
    CLANG_PREFIX="armv7a-linux-androideabi"
    ;;
  x86_64)
    GOARCH="amd64"
    GOARM=""
    CLANG_PREFIX="x86_64-linux-android"
    ;;
  *)
    echo "Unsupported ABI: $ABI" >&2
    exit 1
    ;;
esac

if [[ -z "$NDK_DIR" && -f "$ROOT_DIR/android/local.properties" ]]; then
  SDK_DIR="$(grep -E '^sdk\.dir=' "$ROOT_DIR/android/local.properties" | head -n1 | cut -d= -f2- || true)"
  if [[ -n "$SDK_DIR" ]]; then
    NDK_DIR="$(find "$SDK_DIR/ndk" -maxdepth 1 -mindepth 1 -type d 2>/dev/null | sort -V | tail -n1 || true)"
  fi
fi

if [[ -z "$NDK_DIR" && -n "${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}" ]]; then
  BASE_SDK="${ANDROID_SDK_ROOT:-$ANDROID_HOME}"
  NDK_DIR="$(find "$BASE_SDK/ndk" -maxdepth 1 -mindepth 1 -type d 2>/dev/null | sort -V | tail -n1 || true)"
fi

if [[ -z "$NDK_DIR" ]]; then
  echo "Android NDK not found. Set ANDROID_NDK_HOME." >&2
  exit 1
fi

CC="$NDK_DIR/toolchains/llvm/prebuilt/linux-x86_64/bin/${CLANG_PREFIX}${API_LEVEL}-clang"
if [[ ! -x "$CC" ]]; then
  echo "NDK Clang compiler not found: $CC" >&2
  exit 1
fi

OUT_DIR="$ROOT_DIR/android/app/src/main/jniLibs/$ABI"
mkdir -p "$OUT_DIR"

echo "=== Building Go core for $ABI (GOARCH=$GOARCH) -> $OUT_DIR/libtgcallclient.so ==="
(
  cd "$ROOT_DIR"
  env GOOS=android GOARCH="$GOARCH" GOARM="$GOARM" CGO_ENABLED=1 CC="$CC" \
    go build -p 1 -trimpath \
    -gcflags="github.com/gotd/td/tg=-N -l" \
    -ldflags="-s -w -checklinkname=0" \
    -o "$OUT_DIR/libtgcallclient.so" \
    ./cmd/client
)
chmod 755 "$OUT_DIR/libtgcallclient.so"
ls -lh "$OUT_DIR/libtgcallclient.so"

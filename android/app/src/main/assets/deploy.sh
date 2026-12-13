#!/usr/bin/env bash
# ==============================================================================
#  TgCallTunnel VPS Auto-Installer & Updater (invoked via Android SSH Deploy)
#  Supports: Ubuntu / Debian / CentOS / Rocky / AlmaLinux / Fedora / Arch
#  Architectures: x86_64 (amd64 instant binary) & aarch64 (arm64 auto-build)
# ==============================================================================
set -euo pipefail

prog() {
  echo "TGCALL_PROGRESS|$1|$2"
}

die() {
  echo "TGCALL_ERROR|$*" >&2
  exit 1
}

if [ "$(id -u)" -ne 0 ]; then
  die "Требуются права root (или пользователь с sudo)."
fi

prog "0.08" "Проверка ОС и архитектуры VPS..."
ARCH_RAW="$(uname -m)"
case "$ARCH_RAW" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *) die "Неподдерживаемая архитектура процессора: $ARCH_RAW" ;;
esac

OS_NAME="Linux"
if [ -f /etc/os-release ]; then
  . /etc/os-release
  OS_NAME="${PRETTY_NAME:-${ID:-Linux}}"
fi
echo "[✓] VPS: $OS_NAME ($ARCH)"

command -v systemctl >/dev/null 2>&1 || die "На VPS отсутствует systemd (systemctl)."

prog "0.18" "Подготовка директорий /opt/tgcalltunnel и /etc/tgcalltunnel..."
mkdir -p /opt/tgcalltunnel/bin /etc/tgcalltunnel/sessions /etc/tgcalltunnel/client_sessions
chmod 700 /etc/tgcalltunnel /etc/tgcalltunnel/sessions /etc/tgcalltunnel/client_sessions

install_pkgs() {
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq >/dev/null 2>&1 || true
    apt-get install -y -qq "$@" >/dev/null 2>&1 || true
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y "$@" >/dev/null 2>&1 || true
  elif command -v yum >/dev/null 2>&1; then
    yum install -y "$@" >/dev/null 2>&1 || true
  elif command -v pacman >/dev/null 2>&1; then
    pacman -Sy --noconfirm --needed "$@" >/dev/null 2>&1 || true
  fi
}

if ! command -v gzip >/dev/null 2>&1 || ! command -v tar >/dev/null 2>&1 || [ ! -d /etc/ssl/certs ]; then
  prog "0.25" "Установка базовых системных пакетов (ca-certificates, gzip, tar)..."
  install_pkgs ca-certificates gzip tar curl jq
fi

BIN_DST="/opt/tgcalltunnel/bin/tgcall-server"

if [ "$ARCH" = "amd64" ] && [ -f /tmp/tgcall-server-amd64.gz ]; then
  prog "0.42" "Распаковка готового серверного бинарника (linux/amd64)..."
  systemctl stop tgcall-server 2>/dev/null || true
  if gzip -t /tmp/tgcall-server-amd64.gz >/dev/null 2>&1; then
    gzip -dc /tmp/tgcall-server-amd64.gz > "${BIN_DST}.new"
  else
    cp -f /tmp/tgcall-server-amd64.gz "${BIN_DST}.new"
  fi
  chmod 755 "${BIN_DST}.new"
  mv -f "${BIN_DST}.new" "$BIN_DST"
  rm -f /tmp/tgcall-server-amd64.gz
elif [ -f /tmp/tgcall-src.tar.gz ]; then
  prog "0.32" "Архитектура arm64: подготовка сборки из исходников..."
  install_pkgs ca-certificates curl tar gzip git gcc libc6-dev

  # Ensure sufficient swap/zram if RAM < 2.8 GB
  MEM_MB=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 2048)
  SWAP_MB=$(awk '/SwapTotal/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 0)
  if [ $((MEM_MB + SWAP_MB)) -lt 4500 ]; then
    prog "0.36" "Настройка swap-файла для компиляции на малой RAM..."
    if [ ! -f /swapfile_tgcall ]; then
      (fallocate -l 3G /swapfile_tgcall || dd if=/dev/zero of=/swapfile_tgcall bs=1M count=3072) >/dev/null 2>&1
      chmod 600 /swapfile_tgcall
      mkswap /swapfile_tgcall >/dev/null 2>&1
      swapon /swapfile_tgcall || true
    fi
  fi

  if ! command -v /usr/local/go/bin/go >/dev/null 2>&1; then
    prog "0.44" "Установка компилятора Go (arm64)..."
    GO_VER="go1.24.2.linux-arm64.tar.gz"
    curl -fsSL "https://go.dev/dl/${GO_VER}" -o "/tmp/${GO_VER}"
    rm -rf /usr/local/go
    tar -C /usr/local -xzf "/tmp/${GO_VER}"
    rm -f "/tmp/${GO_VER}"
  fi
  export PATH="/usr/local/go/bin:$PATH"

  prog "0.55" "Компиляция tgcall-server под arm64..."
  mkdir -p /opt/tgcalltunnel/src
  tar -C /opt/tgcalltunnel/src -xf /tmp/tgcall-src.tar.gz
  rm -f /tmp/tgcall-src.tar.gz
  (
    cd /opt/tgcalltunnel/src
    go build -p 1 -trimpath -gcflags="github.com/gotd/td/tg=-N -l" -ldflags="-s -w" -o "${BIN_DST}.new" ./cmd/server
  )
  systemctl stop tgcall-server 2>/dev/null || true
  chmod 755 "${BIN_DST}.new"
  mv -f "${BIN_DST}.new" "$BIN_DST"
elif [ ! -x "$BIN_DST" ]; then
  die "Бинарник сервера не найден в /tmp и отсутствует в $BIN_DST"
fi

prog "0.70" "Настройка симлинков tgcall-server и tgcall-auth..."
ln -sf "$BIN_DST" /usr/local/bin/tgcall-server
ln -sf "$BIN_DST" /usr/local/bin/tgcall-auth

prog "0.78" "Инициализация /etc/tgcalltunnel/server.json..."
/usr/local/bin/tgcall-server init-config -config /etc/tgcalltunnel/server.json

prog "0.86" "Настройка и запуск systemd-сервиса tgcall-server..."
cat >/etc/systemd/system/tgcall-server.service << 'SVCEOF'
[Unit]
Description=TgCallTunnel MTProto VoIP Signaling VPN Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
WorkingDirectory=/opt/tgcalltunnel
ExecStart=/usr/local/bin/tgcall-server run -config /etc/tgcalltunnel/server.json
Restart=always
RestartSec=3
LimitNOFILE=65535
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
SVCEOF

systemctl daemon-reload
systemctl enable tgcall-server >/dev/null 2>&1 || true
systemctl restart tgcall-server
sleep 2

if ! systemctl is-active --quiet tgcall-server; then
  journalctl -u tgcall-server -n 30 --no-pager >&2 || true
  die "Сервис tgcall-server не перешёл в состояние active"
fi

prog "0.96" "Синхронизация PSK и списка серверных аккаунтов..."
/usr/local/bin/tgcall-server status-json -config /etc/tgcalltunnel/server.json
prog "1.0" "Сервер успешно установлен и запущен!"
echo "TGCALL_DEPLOY_OK"

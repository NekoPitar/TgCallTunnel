# TgCallTunnel

> **🇷🇺 [Русская версия](#-русский)** | **🇬🇧 [English version](#-english)**

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](./LICENSE)
[![Platform: Android + Linux](https://img.shields.io/badge/Platform-Android%208%2B%20%7C%20Linux%20VPS-blue.svg)](#)
[![Core: Go + Kotlin Compose](https://img.shields.io/badge/Stack-Go%20%7C%20Kotlin%20Jetpack%20Compose-00ADD8.svg)](#)

**TgCallTunnel** — открытая клиент-серверная L4 VPN-система для **обхода белых и чёрных списков** через инфраструктуру Telegram.  
**TgCallTunnel** is an open source-available client-server L4 VPN system designed to **bypass network whitelists and blacklists** over Telegram infrastructure.

---

## 🇷🇺 Русский

### Назначение проекта
В условиях жёсткой сетевой фильтрации («белые списки» и «чёрные списки») прямой доступ с телефона к личному VPS, UDP-рефлекторам, WireGuard и TURN-серверам часто полностью заблокирован, но остаётся доступным **MTProto Fake-TLS прокси** (`tg://proxy?server=...&secret=ee...`).

**TgCallTunnel** создаёт полноценный зашифрованный L4 VPN-туннель (и локальный SOCKS5) между Android-смартфоном и вашим Linux VPS **исключительно поверх TCP через MTProto Fake-TLS прокси** — без прямого подключения к VPS, без WebRTC и без UDP-медиапотоков.

### Как это работает (архитектура)

```mermaid
flowchart LR
    A["Android Apps"] --> B["Android VpnService (TUN fd)"]
    B -->|"Unix Socket SCM_RIGHTS"| C["libtgcallclient.so (Go + gVisor L4 tun2socks)"]
    C -->|"ChaCha20-Poly1305 (HKDF-PSK) + Batching + PoolManager"| D["MTProto Fake-TLS Proxy (TCP 443)"]
    D -->|"phone.sendSignalingData / upload.getFile"| E["Telegram DC1–DC5"]
    E -->|"updatePhoneCallSignalingData"| F["tgcall-server (Linux VPS)"]
    F --> G["Internet (TCP / UDP / DNS)"]
```

1. **Только TCP поверх MTProto (`github.com/gotd/td`):**
   - Поддержка Fake-TLS (`ee...`), Secured (`dd...`) и стандартного MTProto-прокси (`t.me/proxy`, `telegram.dog/proxy`, `tg://proxy`).
   - Весь полезный трафик инкапсулируется в `phone.sendSignalingData` ↔ `updatePhoneCallSignalingData` внутри корректных 1-на-1 звонков (`messages.getDhConfig` → `phone.requestCall` → `phone.receivedCall` + `phone.acceptCall` → `phone.confirmCall`, при остановке — `phone.discardCall`) **без поднятия UDP/WebRTC медиа**.
   - Опциональный ускоритель скачивания **`hybrid_file_downlink`**: крупные потоки ответа с VPS шифруются и передаются через `upload.saveFilePart` / `messages.sendMedia` → `upload.getFile` сквозь тот же MTProxy с автоудалением временных сообщений.
2. **L4 Stream-туннелирование (без TCP-over-TCP meltdown):**
   - Встроенный userspace TCP/IP стек `gvisor.dev/gvisor/pkg/tcpip` (`tun2socks`) + опциональный локальный `SOCKS5` (`127.0.0.1:1080`).
   - Собственный мультиплексор потоков (`OPEN`, `OPEN_ACK`, `DATA`, `FIN`, `RST`, `WIN_ACK`, `UDP_DGRAM`) с шифрованием каждого батча `ChaCha20-Poly1305` (ключ через `HKDF-SHA256` из 256-битного PSK сервера).
   - Настраиваемый батчинг (`15–35 мс`), `max_chunk_bytes` и per-account token-bucket rate limiter для защиты от `FLOOD_WAIT`.
3. **Ферма аккаунтов и отказоустойчивость (`PoolManager`):**
   - Неограниченное число пар аккаунтов `(клиент ↔ сервер)` с приоритетным подбором внутри одного дата-центра (`DC1–DC5`).
   - Sticky-привязка TCP-потоков, автоматический `COOLDOWN` при `FLOOD_WAIT_X`, исключение `DEAD`-аккаунтов и бесшовный перенос на резервную пару без разрыва VPN.
4. **Всё управление внутри Android-приложения (без SSH-терминала):**
   - **Главная:** подключение/отключение (VPN L4 TUN или SOCKS5), скорость RX/TX, пинг, статус `PoolManager`, защита от Doze-mode.
   - **Прокси:** добавление ссылкой/списком или вручную (`Сервер`, `Порт`, `Секрет`), выбор основного прокси тапом, проверка пинга и DC.
   - **Серверы:** зашифрованное хранилище VPS (`AndroidKeyStore AES-256-GCM`), автоустановка/обновление `tgcall-server` в 1 клик по SSH/SFTP (`amd64` и `arm64`), автосинхронизация `PSK` и `server_peers`, интерактивный вход в серверные аккаунты Telegram прямо с телефона, рестарт и просмотр `journalctl`.
   - **Аккаунты:** глобальные `API ID` / `API Hash`, интерактивный вход в клиентские аккаунты **прямо через активный белосписочный MTProxy**, проверка сессий, импорт `JSON / ZIP / Telethon StringSession`, split-tunneling приложений и тонкие настройки транспорта.

### Быстрый старт с нуля (прямо с телефона)
1. Скачайте готовый подписанный `.apk` из раздела **[Releases](../../releases)** и установите его на Android (8.0+).
2. На вкладке **«Главная»** разрешите отключение экономии заряда (защита от Doze-mode).
3. **Вкладка «Прокси»:** добавьте ваш MTProto Fake-TLS прокси (ссылкой `t.me/proxy?...` или вручную), выберите его **основным** и нажмите **«Проверить»**.
4. **Вкладка «Серверы»:**
   - Нажмите **«Добавить VPS»** и укажите IP/домен, SSH-порт (`22`), логин (`root`) и пароль/SSH-ключ.
   - Нажмите **«Установить / Обновить сервер»** — приложение само развернёт `tgcall-server` на VPS, сгенерирует `PSK`, запустит `systemd`-сервис и синхронизирует настройки.
   - Нажмите **«+ Войти в серверный аккаунт»**, введите `API ID` / `API Hash` (получаются один раз на [my.telegram.org](https://my.telegram.org)), номер телефона и код из Telegram/SMS (серверному аккаунту рекомендуется иметь `@username` — приложение может создать его автоматически).
5. **Вкладка «Аккаунты»:** нажмите **«+ Войти по номеру телефона»** (вход идёт прямо через выбранный MTProxy — работает даже под белым списком) и авторизуйте клиентский аккаунт (или импортируйте пачку `JSON / ZIP / Telethon`). Нажмите **«Подружить все аккаунты (взаимные контакты)»**, чтобы все серверные и клиентские аккаунты автоматически добавили друг друга в контакты (помогает избежать `PEER_FLOOD` и ограничений приватности звонков).
6. **Вкладка «Главная»:** нажмите **«Подключить»**.

### Сборка из исходников
Требуются: Go 1.24+, OpenJDK 17, Android SDK (`platforms;android-35`, `build-tools;35.0.0`), Android NDK (`r27+` для сборки `libtgcallclient.so` под `arm64-v8a` и `armeabi-v7a`).

```bash
# 1. Прогнать unit-тесты Go-ядра
go test -v ./pkg/...

# 2. Собрать встроенные серверные ассеты для 1-click SSH деплоя
./scripts/build-server-assets.sh

# 3. Собрать нативное Go-ядро клиента под Android (arm64-v8a и armeabi-v7a)
TARGET_ABIS="arm64-v8a armeabi-v7a" ./scripts/build-native-libs.sh

# 4. Собрать Android APK
cd android && ./gradlew :app:assembleRelease
```
Для подписи релиза создайте `android/local.properties` с путём к вашему keystore (`KEYSTORE_FILE`, `KEYSTORE_PASSWORD`, `KEY_ALIAS`, `KEY_PASSWORD`) или используйте `./gradlew :app:assembleDebug`.

### Лицензия
Проект распространяется под свободной копилефт-лицензией **[GNU General Public License v3.0 (GPL-3.0)](./LICENSE)**:
- ✅ Разрешено свободное использование, изучение, модификация и распространение.
- ❌ **Запрещено закрывать исходный код** и включать проект (целиком или частично) в проприетарные / закрытые коммерческие продукты.
- 📌 Любые производные модификации и распространяемые сборки (включая APK) обязаны сохранять лицензию **GNU GPL v3.0** и предоставлять полный открытый исходный код.

---

## 🇬🇧 English

### Purpose
Under strict network censorship (**whitelists** and **blacklists**), direct mobile connections to a personal VPS, WireGuard, UDP reflectors, or TURN servers are often completely blocked, while a whitelisted **MTProto Fake-TLS proxy** (`tg://proxy?server=...&secret=ee...`) remains reachable.

**TgCallTunnel** builds a full encrypted L4 VPN tunnel (plus optional local SOCKS5) between your Android device and your Linux VPS **exclusively over TCP via an MTProto Fake-TLS proxy** — no direct VPS reachability, no WebRTC, and no UDP media streams required.

### Architecture Overview

```mermaid
flowchart LR
    A["Android Apps"] --> B["Android VpnService (TUN fd)"]
    B -->|"Unix Socket SCM_RIGHTS"| C["libtgcallclient.so (Go + gVisor L4 tun2socks)"]
    C -->|"ChaCha20-Poly1305 (HKDF-PSK) + Batching + PoolManager"| D["MTProto Fake-TLS Proxy (TCP 443)"]
    D -->|"phone.sendSignalingData / upload.getFile"| E["Telegram DC1–DC5"]
    E -->|"updatePhoneCallSignalingData"| F["tgcall-server (Linux VPS)"]
    F --> G["Internet (TCP / UDP / DNS)"]
```

1. **TCP-Only MTProto Transport (`github.com/gotd/td`):**
   - Full support for Fake-TLS (`ee...`), Secured (`dd...`), and plain MTProto proxies (`t.me/proxy`, `telegram.dog/proxy`, `tg://proxy`).
   - Encapsulates multiplexed traffic inside genuine 1-on-1 Telegram call signaling (`messages.getDhConfig` → `phone.requestCall` → `phone.receivedCall` + `phone.acceptCall` → `phone.confirmCall`, clean `phone.discardCall` on hangup) with **zero UDP/WebRTC media**.
   - Optional **`hybrid_file_downlink`** accelerator: large server-to-client bursts are encrypted and transferred via `upload.saveFilePart` / `messages.sendMedia` → `upload.getFile` through the same MTProxy with automatic message cleanup.
2. **L4 Stream Tunneling (No TCP-over-TCP Meltdown):**
   - Built-in `gvisor.dev/gvisor/pkg/tcpip` userspace TCP/IP stack (`tun2socks`) + optional local `SOCKS5` (`127.0.0.1:1080`).
   - Custom binary stream multiplexer (`OPEN`, `OPEN_ACK`, `DATA`, `FIN`, `RST`, `WIN_ACK`, `UDP_DGRAM`) with `ChaCha20-Poly1305` per-batch AEAD encryption (`HKDF-SHA256` derived from the server's 256-bit PSK).
   - Configurable batching window (`15–35 ms`), `max_chunk_bytes`, per-stream flow control, and per-account token-bucket rate limiting against `FLOOD_WAIT`.
3. **Fault-Tolerant Account Farm (`PoolManager`):**
   - Supports an unlimited pool of `(client ↔ server)` Telegram account pairs, automatically matching accounts on the same DC (`DC1–DC5`).
   - Sticky per-stream routing, automatic `COOLDOWN` on `FLOOD_WAIT_X`, `DEAD` isolation on banned/revoked accounts, and seamless failover to standby pairs without dropping the VPN interface.
4. **Zero-Terminal Android UX (Kotlin + Jetpack Compose, Material 3):**
   - **Home:** 1-tap Connect/Disconnect (VPN L4 TUN or SOCKS5), live RX/TX speed, signaling RTT, `PoolManager` pair telemetry, Doze-mode exemption helper.
   - **Proxies:** Add/edit proxies via links/multi-line lists or manual fields (`Host`, `Port`, `Secret`), tap-to-select primary proxy, single & batch ping/DC probe.
   - **Servers:** Encrypted VPS manager (`AndroidKeyStore AES-256-GCM`), 1-click SSH/SFTP auto-deploy & update (`amd64` instant binary + `arm64` auto-build), automatic `PSK` + `server_peers` sync, interactive server Telegram login over SSH, daemon restart, and remote `journalctl` viewer.
   - **Accounts:** Saved encrypted `API ID` / `API Hash`, interactive client Telegram login **routed directly through the active MTProxy** (works even inside whitelisted networks), live session health checks, `JSON / ZIP / Telethon StringSession` batch import, per-app split tunneling, and transport tuning.

### Quick Start (100% Inside the Android App)
1. Download the signed `.apk` from **[Releases](../../releases)** and install it on Android 8.0+.
2. Open the **Home** tab and grant battery optimization (Doze) exemption.
3. **Proxies tab:** Add your MTProto Fake-TLS proxy (link or manual fields), select it as primary, and tap **Check**.
4. **Servers tab:**
   - Tap **Add VPS** and enter your Linux VPS IP/host, SSH port (`22`), user (`root`), and password or SSH private key.
   - Tap **Install / Update Server** — the app deploys `tgcall-server` via SSH/SFTP, generates a 256-bit PSK, starts the `systemd` service, and auto-syncs `PSK` and `server_peers`.
   - Tap **+ Sign in to Server Account**, enter your Telegram `API ID` / `API Hash` (obtain once at [my.telegram.org](https://my.telegram.org)), phone number, and verification code (setting a `@username` is recommended and can be auto-generated).
5. **Accounts tab:** Tap **+ Sign in by Phone Number** (uses your selected MTProxy automatically) to add a client Telegram account, or batch-import `JSON / ZIP / Telethon StringSession` files. Tap **Sync Mutual Contacts** so all server and client accounts automatically add each other to contacts (prevents `PEER_FLOOD` and call privacy blocks).
6. **Home tab:** Tap **Connect**.

### Building from Source
Requirements: Go 1.24+, OpenJDK 17, Android SDK (`platforms;android-35`, `build-tools;35.0.0`), Android NDK (`r27+` for building `libtgcallclient.so` for `arm64-v8a` and `armeabi-v7a`).

```bash
# 1. Run Go unit tests
go test -v ./pkg/...

# 2. Build embedded server deploy payloads
./scripts/build-server-assets.sh

# 3. Build Android native Go binaries (arm64-v8a & armeabi-v7a)
TARGET_ABIS="arm64-v8a armeabi-v7a" ./scripts/build-native-libs.sh

# 4. Build Android APK
cd android && ./gradlew :app:assembleRelease
```
Configure `KEYSTORE_FILE`, `KEYSTORE_PASSWORD`, `KEY_ALIAS`, and `KEY_PASSWORD` in `android/local.properties` for release signing (never commit `local.properties` or `.jks` files), or run `./gradlew :app:assembleDebug`.

### License
This project is licensed under the **[GNU General Public License v3.0 (GPL-3.0)](./LICENSE)**:
- ✅ Free to use, study, modify, and redistribute.
- ❌ **Closed-source / proprietary redistribution is strictly prohibited** — this software (in whole or in part) cannot be incorporated into proprietary closed products.
- 📌 Any modified versions or redistributed binaries (including APK builds) must preserve **GNU GPL v3.0** and provide full corresponding source code.

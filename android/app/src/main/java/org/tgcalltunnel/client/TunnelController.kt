package org.tgcalltunnel.client

import android.content.Context
import android.content.Intent
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.util.concurrent.TimeUnit

object TunnelController {
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val mutex = Mutex()

    @Volatile
    private var goProcess: Process? = null
    private var readerJob: Job? = null

    internal fun resolveNativeBinary(context: Context): File {
        val dir = context.applicationInfo.nativeLibraryDir
        val bin = File(dir, "libtgcallclient.so")
        if (!bin.exists()) {
            error("Нативное ядро не найдено: ${bin.absolutePath}")
        }
        return bin
    }

    fun startServiceCommand(context: Context) {
        val app = context.applicationContext
        val intent = Intent(app, TunnelForegroundService::class.java).apply {
            action = TunnelForegroundService.ACTION_START
        }
        app.startForegroundService(intent)
    }

    fun stopServiceCommand(context: Context) {
        val app = context.applicationContext
        val intent = Intent(app, TunnelForegroundService::class.java).apply {
            action = TunnelForegroundService.ACTION_STOP
        }
        runCatching { app.startService(intent) }.onFailure { stop(app) }
    }

    fun start(context: Context, clearLogs: Boolean = true) {
        scope.launch {
            startInternal(context.applicationContext, clearLogs = clearLogs)
        }
    }

    fun stop(context: Context) {
        scope.launch {
            stopInternal(context.applicationContext)
        }
    }

    fun restartForNetworkChange(context: Context, reason: String) {
        scope.launch {
            val st = AppRepository.stats.value.status
            if (st == "DISCONNECTED") return@launch
            AppRepository.appendLog("[СЕТЬ] Перезапуск транспорта ($reason)...")
            stopInternal(context.applicationContext, keepConnectingState = true)
            delay(600)
            startInternal(context.applicationContext, clearLogs = false)
        }
    }

    /**
     * Switches between "audio" and "video" call modes.
     * If the tunnel is currently active, seamlessly reconnects in the newly selected call mode.
     */
    fun switchCallMode(context: Context, targetMode: String) {
        val normalized = if (targetMode == "video") "video" else "audio"
        val app = context.applicationContext
        AppRepository.ensureLoaded(app)
        val prevMode = AppRepository.config.value.callMode
        if (prevMode == normalized) return

        AppRepository.updateConfig(app) { cur ->
            val nextInf = when {
                normalized == "video" && cur.maxInflight < 5 -> 5
                normalized == "audio" && cur.maxInflight == 5 -> 4
                else -> cur.maxInflight
            }
            cur.copy(callMode = normalized, maxInflight = nextInf)
        }

        val st = AppRepository.stats.value.status
        if (st == "CONNECTED" || st == "CONNECTING") {
            val label = if (normalized == "video") "Видеозвонок" else "Аудиозвонок"
            restartForNetworkChange(app, "переключение режима -> $label")
        }
    }

    private suspend fun startInternal(app: Context, clearLogs: Boolean = true) = mutex.withLock {
        if (goProcess?.isAlive == true) return@withLock

        if (clearLogs) {
            AppRepository.clearLogs()
            AppRepository.appendLog("[СЕССИЯ] Новое подключение (v${BuildConfig.VERSION_NAME}): старые логи очищены")
        }

        AppRepository.ensureLoaded(app)
        val cfg = AppRepository.config.value

        if (cfg.psk.isBlank()) {
            AppRepository.appendLog("[ОШИБКА] Не задан PSK сервера! Установите или синхронизируйте VPS во вкладке «Серверы».")
            AppRepository.updateStats { LiveTunnelStats(status = "DISCONNECTED") }
            return@withLock
        }
        if (cfg.serverPeers.isEmpty()) {
            AppRepository.appendLog("[ОШИБКА] Список серверных аккаунтов пуст! Войдите в серверный аккаунт во вкладке «Серверы».")
            AppRepository.updateStats { LiveTunnelStats(status = "DISCONNECTED") }
            return@withLock
        }
        if (cfg.clientSessions.isEmpty()) {
            AppRepository.appendLog("[ОШИБКА] Нет клиентских Telegram-сессий! Войдите по номеру телефона во вкладке «Аккаунты».")
            AppRepository.updateStats { LiveTunnelStats(status = "DISCONNECTED") }
            return@withLock
        }

        AppRepository.updateStats {
            LiveTunnelStats(
                status = "CONNECTING",
                callMode = cfg.callMode,
                totalPairs = minOf(cfg.clientSessions.size, cfg.serverPeers.size)
            )
        }

        val isVpnMode = cfg.connectionMode != "socks"
        val sockName = if (isVpnMode) TunFdBridge.newSocketName() else null
        val goSockPath = sockName?.let { TunFdBridge.goSockPath(it) }

        if (isVpnMode) {
            app.startService(Intent(app, TgCallVpnService::class.java))
        }

        val rtFile = try {
            AppRepository.writeRuntimeConfigFile(app, goSockPath)
        } catch (e: Exception) {
            AppRepository.appendLog("[ОШИБКА] Не удалось записать runtime_config.json: ${e.message}")
            AppRepository.updateStats { LiveTunnelStats(status = "DISCONNECTED") }
            return@withLock
        }

        val bin = try {
            resolveNativeBinary(app)
        } catch (e: Exception) {
            AppRepository.appendLog("[ОШИБКА] ${e.message}")
            AppRepository.updateStats { LiveTunnelStats(status = "DISCONNECTED") }
            return@withLock
        }

        val callModeLabel = if (cfg.callMode == "video") "Видеозвонок" else "Аудиозвонок"
        AppRepository.appendLog(
            "[ЯДРО] Запуск ${bin.name} (режим=${if (isVpnMode) "VPN TUN" else "SOCKS5 127.0.0.1:${cfg.localSocksPort}"}, " +
                "звонок=$callModeLabel, batch=${cfg.batchIntervalMs}ms, chunk=${cfg.maxChunkBytes}B, pps=${cfg.maxPps}, inflight=${cfg.maxInflight}, hybrid=${cfg.hybridFileDownlink})..."
        )
        val proc = try {
            ProcessBuilder(bin.absolutePath, "-config", rtFile.absolutePath)
                .directory(app.filesDir)
                .redirectErrorStream(true)
                .start()
        } catch (e: Exception) {
            AppRepository.appendLog("[ОШИБКА] Не удалось запустить Go-процесс: ${e.message}")
            AppRepository.updateStats { LiveTunnelStats(status = "DISCONNECTED") }
            return@withLock
        }

        goProcess = proc
        readerJob?.cancel()
        readerJob = scope.launch {
            pumpProcessOutput(app, proc, sockName)
        }
    }

    private suspend fun pumpProcessOutput(app: Context, proc: Process, sockName: String?) {
        try {
            BufferedReader(InputStreamReader(proc.inputStream, Charsets.UTF_8)).use { reader ->
                var line = reader.readLine()
                while (line != null) {
                    handleProcessLine(app, proc, line, sockName)
                    line = reader.readLine()
                }
            }
        } catch (e: Exception) {
            AppRepository.appendLog("[ЯДРО] Поток чтения завершён: ${e.message}")
        } finally {
            val code = runCatching { proc.waitFor() }.getOrDefault(-1)
            if (goProcess === proc) {
                goProcess = null
                TgCallVpnService.instance?.closeTun()
                AppRepository.appendLog("[ЯДРО] Go-клиент остановлен (код=$code)")
                AppRepository.updateStats { LiveTunnelStats(status = "DISCONNECTED") }
            }
        }
    }

    private fun handleProcessLine(app: Context, proc: Process, rawLine: String, sockName: String?) {
        val line = rawLine.trim()
        if (line.isEmpty()) return

        if (line.startsWith("EVENT|")) {
            val parts = line.split("|", limit = 3)
            if (parts.size == 3) {
                when (parts[1]) {
                    "TUN_READY" -> if (sockName != null) {
                        scope.launch { establishAndSendTun(app, proc, sockName, parts[2]) }
                    }
                    "STATS" -> parseStatsEvent(parts[2])
                    "PROXY_RESULT" -> parseProxyResultEvent(parts[2])
                }
            }
            return
        }

        AppRepository.appendLog(line)
    }

    private suspend fun establishAndSendTun(app: Context, proc: Process, sockName: String, jsonPayload: String) {
        try {
            if (goProcess !== proc || !proc.isAlive) return
            val obj = JSONObject(jsonPayload)
            val ip = obj.optString("ip", "10.255.0.2")
            val prefix = obj.optInt("prefix", 32)
            val mtu = obj.optInt("mtu", 1500)

            val cfg = AppRepository.config.value
            val userDns = cfg.dnsCsv.split(',').map { it.trim() }.filter { it.isNotEmpty() }
            val dnsList = userDns.ifEmpty { listOf("1.1.1.1", "8.8.8.8") }

            val vpn = withTimeoutOrNull(6_000L) {
                while (TgCallVpnService.instance == null) {
                    if (goProcess !== proc || !proc.isAlive) return@withTimeoutOrNull null
                    delay(50)
                }
                TgCallVpnService.instance
            } ?: run {
                if (goProcess !== proc || !proc.isAlive) return
                error("TgCallVpnService не успел инициализироваться")
            }

            if (goProcess !== proc || !proc.isAlive) return
            val pfd = vpn.establishTun(
                ip = ip,
                prefix = prefix,
                dnsServers = dnsList,
                mtu = mtu,
                excludedApps = cfg.excludedPackages,
                whitelistMode = cfg.whitelistMode
            )
            val sent = TunFdBridge.sendOnce(sockName, pfd) { goProcess === proc && proc.isAlive }
            if (!sent && goProcess !== proc) {
                // Process was stopped/restarted while transferring TUN fd; avoid closing a newer process's TUN.
                return
            }
        } catch (e: Exception) {
            if (goProcess !== proc || !proc.isAlive) return
            AppRepository.appendLog("[ОШИБКА TUN] ${e.message}")
            stop(app)
        }
    }

    private fun parseStatsEvent(jsonStr: String) {
        runCatching {
            val obj = JSONObject(jsonStr)
            val active = obj.optInt("active", 0)
            val pairList = mutableListOf<PairTelemetry>()
            obj.optJSONArray("pairs")?.let { arr ->
                for (i in 0 until arr.length()) {
                    arr.optJSONObject(i)?.let { p ->
                        pairList.add(
                            PairTelemetry(
                                id = p.optString("id", ""),
                                clientUserId = p.optLong("client_user_id", 0L),
                                serverUserId = p.optLong("server_user_id", 0L),
                                dcId = p.optInt("dc_id", 0),
                                state = p.optString("state", "INIT"),
                                cooldownSec = p.optInt("cooldown_remaining_sec", 0),
                                activeStreams = p.optInt("active_streams", 0),
                                lastError = p.optString("last_error", "")
                            )
                        )
                    }
                }
            }
            AppRepository.updateStats { prev ->
                prev.copy(
                    status = if (active > 0) "CONNECTED" else "CONNECTING",
                    callMode = obj.optString("call_mode", prev.callMode).ifBlank { prev.callMode },
                    rxBps = obj.optLong("rx_bps", 0L),
                    txBps = obj.optLong("tx_bps", 0L),
                    bytesRx = obj.optLong("bytes_rx", 0L),
                    bytesTx = obj.optLong("bytes_tx", 0L),
                    pingMs = obj.optLong("ping_ms", 0L),
                    activeProxy = obj.optString("active_proxy", "").ifBlank { "Прямое подключение" },
                    activePairs = active,
                    standbyPairs = obj.optInt("standby", 0),
                    cooldownPairs = obj.optInt("cooldown", 0),
                    deadPairs = obj.optInt("dead", 0),
                    totalPairs = obj.optInt("total", 0),
                    pairs = pairList
                )
            }
        }
    }

    internal fun parseProxyResultEvent(jsonStr: String) {
        runCatching {
            val obj = JSONObject(jsonStr)
            val proxyObj = obj.optJSONObject("proxy") ?: return
            val server = proxyObj.optString("server", "")
            val port = proxyObj.optInt("port", 0)
            val cloak = proxyObj.optString("cloak_host", "")
            val mode = if (cloak.isNotBlank()) "Fake-TLS ($cloak)" else "MTProto"
            val state = ProxyCheckState(
                ok = obj.optBoolean("ok", false),
                rttMs = obj.optLong("rtt_ms", 0L),
                dcId = obj.optInt("this_dc", 0),
                modeLabel = mode,
                error = obj.optString("error", "")
            )
            AppRepository.recordProxyCheck("$server:$port", state)
        }
    }

    private suspend fun stopInternal(app: Context, keepConnectingState: Boolean = false) = mutex.withLock {
        val proc = goProcess
        goProcess = null
        if (proc != null && proc.isAlive) {
            AppRepository.appendLog("[ЯДРО] Отправка команды STOP (phone.discardCall)...")
            runCatching {
                proc.outputStream.write("STOP\n".toByteArray(Charsets.UTF_8))
                proc.outputStream.flush()
            }
            val exited = runCatching { proc.waitFor(3500, TimeUnit.MILLISECONDS) }.getOrDefault(false)
            if (!exited) {
                runCatching { proc.destroyForcibly() }
            }
        }
        TgCallVpnService.instance?.closeTun()
        if (!keepConnectingState) {
            runCatching { app.stopService(Intent(app, TgCallVpnService::class.java)) }
            AppRepository.updateStats { LiveTunnelStats(status = "DISCONNECTED") }
        }
    }

    fun checkAllProxies(context: Context) {
        val app = context.applicationContext
        AppRepository.ensureLoaded(app)
        runProxyProbe(app, AppRepository.config.value.proxies)
    }

    fun checkSingleProxy(context: Context, link: String) {
        val app = context.applicationContext
        runProxyProbe(app, listOf(link))
    }

    private fun runProxyProbe(app: Context, proxies: List<String>) {
        if (AppRepository.checkingProxies.value || proxies.isEmpty()) return
        scope.launch {
            AppRepository.setCheckingProxies(true)
            try {
                val bin = resolveNativeBinary(app)
                val tmp = File(app.cacheDir, "check_proxies_${System.nanoTime()}.txt")
                tmp.writeText(proxies.joinToString("\n"))
                AppRepository.appendLog("[PROXY] Проверка ${proxies.size} MTProto-прокси...")

                val proc = ProcessBuilder(
                    bin.absolutePath,
                    "-check-proxies",
                    "-proxies-file",
                    tmp.absolutePath
                ).directory(app.cacheDir).redirectErrorStream(true).start()

                BufferedReader(InputStreamReader(proc.inputStream, Charsets.UTF_8)).use { reader ->
                    var line = reader.readLine()
                    while (line != null) {
                        if (line.startsWith("EVENT|PROXY_RESULT|")) {
                            parseProxyResultEvent(line.removePrefix("EVENT|PROXY_RESULT|"))
                        } else if (line.isNotBlank()) {
                            AppRepository.appendLog(line)
                        }
                        line = reader.readLine()
                    }
                }
                proc.waitFor(20, TimeUnit.SECONDS)
                tmp.delete()
            } catch (e: Exception) {
                AppRepository.appendLog("[PROXY] Ошибка проверки: ${e.message}")
            } finally {
                AppRepository.setCheckingProxies(false)
            }
        }
    }

    /**
     * Checks all saved client Telegram sessions through the active primary Fake-TLS MTProxy,
     * refreshing user_id/dc_id/@username and call privacy settings.
     */
    fun checkAllClientSessions(context: Context) {
        val app = context.applicationContext
        if (AppRepository.checkingSessions.value) return
        scope.launch {
            AppRepository.ensureLoaded(app)
            val cfg = AppRepository.config.value
            if (cfg.clientSessions.isEmpty()) return@launch

            AppRepository.setCheckingSessions(true)
            val tmpFile = File(app.cacheDir, "verify_sessions_${System.nanoTime()}.json")
            try {
                val arr = JSONArray()
                cfg.clientSessions.forEach { arr.put(JSONObject(it.rawJson)) }
                tmpFile.writeText(arr.toString())

                val bin = resolveNativeBinary(app)
                val cmd = mutableListOf(
                    bin.absolutePath,
                    "-check-sessions",
                    "-sessions",
                    tmpFile.absolutePath
                )
                if (cfg.apiId != 0) {
                    cmd.add("-api-id")
                    cmd.add(cfg.apiId.toString())
                }
                if (cfg.apiHash.isNotBlank()) {
                    cmd.add("-api-hash")
                    cmd.add(cfg.apiHash)
                }
                val activeProxy = cfg.primaryProxyOrEmpty()
                if (activeProxy.isNotBlank()) {
                    cmd.add("-proxy")
                    cmd.add(activeProxy)
                }

                AppRepository.appendLog("[СЕССИИ] Проверка ${cfg.clientSessions.size} клиентских сессий...")
                val proc = ProcessBuilder(cmd)
                    .directory(app.cacheDir)
                    .redirectErrorStream(true)
                    .start()

                BufferedReader(InputStreamReader(proc.inputStream, Charsets.UTF_8)).use { reader ->
                    var line = reader.readLine()
                    while (line != null) {
                        if (line.startsWith("EVENT|SESSION_CHECK|")) {
                            val obj = JSONObject(line.removePrefix("EVENT|SESSION_CHECK|"))
                            val ok = obj.optBoolean("ok", false)
                            val status = obj.optString("status", "error")
                            val waitSec = obj.optInt("flood_wait_sec", 0)
                            val errText = obj.optString("error", "")
                            val sessObj = obj.optJSONObject("session")
                            val idx = obj.optInt("index", -1)

                            if (sessObj != null) {
                                val updatedItem = AppRepository.upsertClientSessionJson(app, sessObj, markHealthy = false)
                                val targetId = updatedItem?.id ?: cfg.clientSessions.getOrNull(idx)?.id
                                if (targetId != null) {
                                    AppRepository.recordSessionCheck(
                                        targetId,
                                        SessionHealthState(ok = ok, status = status, floodWaitSec = waitSec, error = errText)
                                    )
                                }
                            }
                        } else if (line.isNotBlank()) {
                            AppRepository.appendLog(line)
                        }
                        line = reader.readLine()
                    }
                }
                proc.waitFor(40, TimeUnit.SECONDS)
            } catch (e: Exception) {
                AppRepository.appendLog("[СЕССИИ] Ошибка проверки: ${e.message}")
            } finally {
                tmpFile.delete()
                AppRepository.setCheckingSessions(false)
            }
        }
    }

    /**
     * Imports JSON, ZIP, OR Telethon StringSession(s) ("1...") using native Go conversion via active MTProxy.
     */
    suspend fun importClientSessionsSmart(context: Context, rawBytes: ByteArray, sourceName: String = "imported"): Result<Int> =
        withContext(Dispatchers.IO) {
            val app = context.applicationContext
            val direct = AppRepository.importSessionsBytes(app, rawBytes, sourceName)
            if (direct.isSuccess) return@withContext direct

            // Fallback to native Go -import-session (handles Telethon StringSession lines & enriches via MTProxy)
            runCatching {
                val cfg = AppRepository.config.value
                val bin = resolveNativeBinary(app)
                val tmp = File(app.cacheDir, "telethon_import_${System.nanoTime()}.txt")
                tmp.writeBytes(rawBytes)
                try {
                    val cmd = mutableListOf(bin.absolutePath, "-import-session", tmp.absolutePath)
                    if (cfg.apiId != 0) {
                        cmd.add("-api-id")
                        cmd.add(cfg.apiId.toString())
                    }
                    if (cfg.apiHash.isNotBlank()) {
                        cmd.add("-api-hash")
                        cmd.add(cfg.apiHash)
                    }
                    val proxy = cfg.primaryProxyOrEmpty()
                    if (proxy.isNotBlank()) {
                        cmd.add("-proxy")
                        cmd.add(proxy)
                    }
                    val proc = ProcessBuilder(cmd).directory(app.cacheDir).redirectErrorStream(true).start()
                    var count = 0
                    val errors = StringBuilder()
                    BufferedReader(InputStreamReader(proc.inputStream, Charsets.UTF_8)).use { r ->
                        var line = r.readLine()
                        while (line != null) {
                            if (line.startsWith("EVENT|IMPORTED_SESSION|")) {
                                val sObj = JSONObject(line.removePrefix("EVENT|IMPORTED_SESSION|"))
                                if (AppRepository.upsertClientSessionJson(app, sObj, markHealthy = true) != null) {
                                    count++
                                }
                            } else if (line.isNotBlank()) {
                                errors.appendLine(line)
                            }
                            line = r.readLine()
                        }
                    }
                    proc.waitFor(30, TimeUnit.SECONDS)
                    if (count == 0) {
                        error(errors.toString().trim().ifBlank { "Не найдено валидных сессий JSON/ZIP/Telethon" })
                    }
                    AppRepository.appendLog("[ИМПОРТ] Импортировано сессий (через Go-парсер): $count")
                    count
                } finally {
                    tmp.delete()
                }
            }
        }

    /**
     * Runs libtgcallclient.so -sync-contacts over the active MTProxy so every client account adds
     * all server peers and all other client accounts to its Telegram contacts.
     */
    suspend fun syncClientContactsLocal(context: Context): Result<String> = withContext(Dispatchers.IO) {
        val app = context.applicationContext
        AppRepository.ensureLoaded(app)
        val cfg = AppRepository.config.value
        if (cfg.clientSessions.isEmpty()) {
            return@withContext Result.failure(IllegalStateException("Нет клиентских аккаунтов для синхронизации контактов."))
        }
        if (cfg.serverPeers.isEmpty() && cfg.clientSessions.size < 2) {
            return@withContext Result.failure(IllegalStateException("Добавьте хотя бы один серверный аккаунт или второй клиентский аккаунт."))
        }
        if (AppRepository.stats.value.status != "DISCONNECTED") {
            return@withContext Result.failure(IllegalStateException("Сначала отключите VPN-туннель перед синхронизацией контактов."))
        }

        runCatching {
            val rtFile = AppRepository.writeRuntimeConfigFile(app, null)
            val bin = resolveNativeBinary(app)
            val cmd = mutableListOf(
                bin.absolutePath,
                "-sync-contacts",
                "-config",
                rtFile.absolutePath
            )
            if (cfg.apiId != 0) {
                cmd.add("-api-id")
                cmd.add(cfg.apiId.toString())
            }
            if (cfg.apiHash.isNotBlank()) {
                cmd.add("-api-hash")
                cmd.add(cfg.apiHash)
            }

            AppRepository.appendLog("[CONTACTS] Синхронизация контактов с клиентских аккаунтов (${cfg.clientSessions.size})...")
            val proc = ProcessBuilder(cmd)
                .directory(app.cacheDir)
                .redirectErrorStream(true)
                .start()

            var added = 0
            var already = 0
            var errors = 0
            BufferedReader(InputStreamReader(proc.inputStream, Charsets.UTF_8)).use { reader ->
                var line = reader.readLine()
                while (line != null) {
                    if (line.startsWith("EVENT|CONTACT_SYNC_DONE|")) {
                        runCatching {
                            val obj = JSONObject(line.removePrefix("EVENT|CONTACT_SYNC_DONE|"))
                            added = obj.optInt("added", 0)
                            already = obj.optInt("already", 0)
                            errors = obj.optInt("errors", 0)
                        }
                    } else if (!line.startsWith("EVENT|") && line.isNotBlank()) {
                        AppRepository.appendLog(line)
                    }
                    line = reader.readLine()
                }
            }
            proc.waitFor(120, TimeUnit.SECONDS)
            "Клиенты: добавлено=$added, уже в контактах=$already" + if (errors > 0) ", ошибок=$errors" else ""
        }
    }
}

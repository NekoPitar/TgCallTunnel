package org.tgcalltunnel.client

import android.content.Context
import com.jcraft.jsch.ChannelExec
import com.jcraft.jsch.ChannelSftp
import com.jcraft.jsch.JSch
import com.jcraft.jsch.Session
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.Properties

data class SyncedVpsStatus(
    val serviceActive: Boolean,
    val psk: String,
    val apiId: Int,
    val apiHash: String,
    val remoteAccounts: List<RemoteServerAccount>,
    val serverPeers: List<ServerPeerItem>
)

/**
 * Manages SSH/SFTP auto-deployment, systemd daemon control, remote journalctl logs,
 * server Telegram session management, and automatic PSK + server_peers synchronization.
 */
object DeployManager {
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val _isDeploying = MutableStateFlow(false)
    val isDeploying: StateFlow<Boolean> = _isDeploying.asStateFlow()

    private val _progress = MutableStateFlow(0f)
    val progress: StateFlow<Float> = _progress.asStateFlow()

    private val _stepText = MutableStateFlow("")
    val stepText: StateFlow<String> = _stepText.asStateFlow()

    private val _deployLogs = MutableStateFlow<List<String>>(emptyList())
    val deployLogs: StateFlow<List<String>> = _deployLogs.asStateFlow()

    private val _busyAction = MutableStateFlow<String?>(null)
    val busyAction: StateFlow<String?> = _busyAction.asStateFlow()

    private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)

    private fun logDeploy(msg: String) {
        val ts = synchronized(timeFmt) { timeFmt.format(Date()) }
        val line = "$ts $msg"
        _deployLogs.value = (_deployLogs.value + line).takeLast(400)
        AppRepository.appendLog("[ДЕПЛОЙ] $msg")
    }

    fun clearDeployLogs() {
        _deployLogs.value = emptyList()
    }

    /** Formats SSH connection errors clearly, highlighting ISP whitelist restrictions when direct SSH is blocked. */
    fun explainSshException(host: String, port: Int, e: Throwable): String {
        val raw = e.message.orEmpty()
        val lower = raw.lowercase(Locale.US)
        val isNetworkBlocked = lower.contains("timeout") ||
            lower.contains("timed out") ||
            lower.contains("unreachable") ||
            lower.contains("ehostunreach") ||
            lower.contains("enetunreach") ||
            lower.contains("connection reset") ||
            lower.contains("socket is not established")

        return if (isNetworkBlocked) {
            "Не удалось достучаться по SSH до $host:$port ($raw).\n\n" +
                "Если телефон сейчас находится в сети с «белым списком» без включённого VPN, оператор блокирует прямой SSH к VPS. " +
                "Выполните настройку VPS через обычный Wi-Fi (или войдите в аккаунт локально через белосписочный MTProxy и выгрузите его на VPS позже)."
        } else if (lower.contains("auth fail") || lower.contains("authentication")) {
            "Ошибка авторизации SSH на $host:$port — проверьте логин, пароль или приватный ключ."
        } else {
            "Ошибка SSH ($host:$port): $raw"
        }
    }

    fun isLikelyNetworkBlocked(e: Throwable): Boolean {
        val lower = e.message.orEmpty().lowercase(Locale.US)
        return lower.contains("timeout") ||
            lower.contains("timed out") ||
            lower.contains("unreachable") ||
            lower.contains("connection reset") ||
            lower.contains("socket is not established")
    }

    internal fun openSshSession(server: ManagedVpsServer): Session {
        if (server.host.isBlank()) error("Не указан IP / хост VPS")
        val jsch = JSch()
        if (server.usePrivateKey) {
            if (server.sshPrivateKey.isBlank()) error("Не задан приватный SSH-ключ")
            val keyBytes = server.sshPrivateKey.toByteArray(Charsets.UTF_8)
            val passBytes = server.sshKeyPassphrase.takeIf { it.isNotBlank() }?.toByteArray(Charsets.UTF_8)
            jsch.addIdentity("vps-key", keyBytes, null, passBytes)
        }
        val user = server.sshUser.ifBlank { "root" }
        val session = jsch.getSession(user, server.host.trim(), server.sshPort.coerceIn(1, 65535))
        if (!server.usePrivateKey) {
            session.setPassword(server.sshPassword)
        }
        session.setConfig(Properties().apply {
            put("StrictHostKeyChecking", "no")
            put("ServerAliveInterval", "10")
            put("ServerAliveCountMax", "6")
            put("ConnectTimeout", "15000")
            put(
                "PreferredAuthentications",
                if (server.usePrivateKey) "publickey" else "password,keyboard-interactive,publickey"
            )
        })
        session.connect(15000)
        return session
    }

    internal fun shellQuote(value: String): String =
        "'" + value.replace("'", "'\"'\"'") + "'"

    internal fun wrapRootCommand(server: ManagedVpsServer, innerCmd: String): String {
        val q = shellQuote(innerCmd)
        return if (server.sshUser.trim().ifBlank { "root" } == "root") {
            "bash -c $q"
        } else {
            "if [ \"\$(id -u)\" = \"0\" ]; then bash -c $q; " +
                "elif command -v sudo >/dev/null 2>&1; then sudo -S -p '' bash -c $q; " +
                "else echo 'TGCALL_ERROR|Нужен пользователь root или sudo'; exit 1; fi"
        }
    }

    private fun execSshCommand(
        session: Session,
        server: ManagedVpsServer,
        rawCmd: String,
        timeoutMs: Long = 600_000L,
        onLine: ((String) -> Unit)? = null
    ): Pair<Int, String> {
        val wrapped = wrapRootCommand(server, rawCmd)
        val channel = session.openChannel("exec") as ChannelExec
        val output = StringBuilder()
        try {
            channel.setCommand(wrapped)
            val stdin = channel.outputStream
            val stdout = channel.inputStream
            val stderr = channel.errStream
            channel.connect(15000)

            if (wrapped.contains("sudo -S") && server.sshPassword.isNotEmpty()) {
                stdin.write("${server.sshPassword}\n".toByteArray(Charsets.UTF_8))
                stdin.flush()
            }

            val timedOut = java.util.concurrent.atomic.AtomicBoolean(false)
            val watchdog = Thread {
                try {
                    Thread.sleep(timeoutMs)
                    timedOut.set(true)
                    runCatching { channel.disconnect() }
                } catch (_: InterruptedException) {
                }
            }.apply {
                isDaemon = true
                start()
            }

            val errThread = Thread {
                runCatching {
                    stderr.bufferedReader(Charsets.UTF_8).use { er ->
                        var line = er.readLine()
                        while (line != null) {
                            if (line.isNotBlank()) {
                                synchronized(output) { output.appendLine(line) }
                                onLine?.invoke(line)
                            }
                            line = er.readLine()
                        }
                    }
                }
            }.apply {
                isDaemon = true
                start()
            }

            try {
                stdout.bufferedReader(Charsets.UTF_8).use { outReader ->
                    var line = outReader.readLine()
                    while (line != null) {
                        synchronized(output) { output.appendLine(line) }
                        onLine?.invoke(line)
                        line = outReader.readLine()
                    }
                }
            } finally {
                watchdog.interrupt()
            }
            runCatching { errThread.join(2000) }
            if (timedOut.get()) {
                error("Превышен таймаут команды SSH (${timeoutMs / 1000} сек)")
            }
            // Wait briefly for JSch to populate exitStatus after EOF
            val waitEnd = System.currentTimeMillis() + 2000L
            while (!channel.isClosed && System.currentTimeMillis() < waitEnd) {
                Thread.sleep(25)
            }
            return channel.exitStatus to synchronized(output) { output.toString() }
        } finally {
            runCatching { channel.disconnect() }
        }
    }

    private fun uploadSftp(session: Session, localFile: File, remotePath: String) {
        val sftp = session.openChannel("sftp") as ChannelSftp
        try {
            sftp.connect(15000)
            sftp.put(localFile.absolutePath, remotePath)
        } finally {
            runCatching { sftp.disconnect() }
        }
    }

    /**
     * 1-Click Auto-Deploy / Update of tgcall-server & tgcall-auth onto any Linux VPS over SSH + SFTP,
     * followed by automatic PSK & server_peers synchronization into the app.
     */
    suspend fun deployOrUpdateServer(context: Context, server: ManagedVpsServer): Result<SyncedVpsStatus> =
        withContext(Dispatchers.IO) {
            if (_isDeploying.value) {
                return@withContext Result.failure(IllegalStateException("Установка уже выполняется"))
            }
            val app = context.applicationContext
            _isDeploying.value = true
            _progress.value = 0.03f
            _stepText.value = "Подключение к ${server.host}:${server.sshPort}..."
            clearDeployLogs()
            logDeploy("Подключение по SSH к ${server.sshUser}@${server.host}:${server.sshPort}...")

            var session: Session? = null
            val tmpScript = File(app.cacheDir, "deploy_${System.nanoTime()}.sh")
            val tmpPayload = File(app.cacheDir, "payload_${System.nanoTime()}.bin")

            try {
                session = try {
                    openSshSession(server)
                } catch (e: Exception) {
                    val msg = explainSshException(server.host, server.sshPort, e)
                    logDeploy("❌ $msg")
                    return@withContext Result.failure(IllegalStateException(msg, e))
                }
                logDeploy("✅ SSH-соединение установлено")

                _progress.value = 0.10f
                _stepText.value = "Определение архитектуры VPS..."
                val (_, archOut) = execSshCommand(session, server, "uname -m", timeoutMs = 15_000L)
                val arch = archOut.trim()
                logDeploy("Архитектура VPS: $arch")

                val assetName: String
                val remotePayloadPath: String
                if (arch.contains("x86_64") || arch.contains("amd64")) {
                    assetName = "tgcall-server-amd64.gz.bin"
                    remotePayloadPath = "/tmp/tgcall-server-amd64.gz"
                } else if (arch.contains("aarch64") || arch.contains("arm64")) {
                    assetName = "tgcall-src.tar.gz.bin"
                    remotePayloadPath = "/tmp/tgcall-src.tar.gz"
                } else {
                    error("Неподдерживаемая архитектура VPS: $arch")
                }

                _progress.value = 0.15f
                _stepText.value = "Подготовка установочного пакета ($assetName)..."
                app.assets.open("deploy.sh").use { inp -> FileOutputStream(tmpScript).use { inp.copyTo(it) } }
                app.assets.open(assetName).use { inp -> FileOutputStream(tmpPayload).use { inp.copyTo(it) } }

                _progress.value = 0.24f
                _stepText.value = "Загрузка бинарника на VPS по SFTP..."
                logDeploy("Загрузка $assetName (${tmpPayload.length() / 1024} КБ) на VPS...")
                uploadSftp(session, tmpScript, "/tmp/tgcall-deploy.sh")
                uploadSftp(session, tmpPayload, remotePayloadPath)
                logDeploy("✅ Файлы загружены, запуск установки...")

                var syncedJsonLine: String? = null
                val (exitCode, fullOut) = execSshCommand(
                    session = session,
                    server = server,
                    rawCmd = "chmod +x /tmp/tgcall-deploy.sh && bash /tmp/tgcall-deploy.sh; rc=\$?; rm -f /tmp/tgcall-deploy.sh; exit \$rc",
                    timeoutMs = 900_000L
                ) { line ->
                    val trimmed = line.trim()
                    when {
                        trimmed.startsWith("TGCALL_PROGRESS|") -> {
                            val parts = trimmed.split("|", limit = 3)
                            if (parts.size == 3) {
                                parts[1].toFloatOrNull()?.let { _progress.value = it }
                                _stepText.value = parts[2]
                                logDeploy(parts[2])
                            }
                        }
                        trimmed.startsWith("SERVER_STATUS_JSON|") -> {
                            syncedJsonLine = trimmed.removePrefix("SERVER_STATUS_JSON|")
                        }
                        trimmed.startsWith("TGCALL_ERROR|") -> {
                            logDeploy("❌ ${trimmed.removePrefix("TGCALL_ERROR|")}")
                        }
                        trimmed != "TGCALL_DEPLOY_OK" && trimmed.isNotBlank() -> {
                            logDeploy(trimmed)
                        }
                    }
                }

                if (exitCode != 0 || !fullOut.contains("TGCALL_DEPLOY_OK")) {
                    error("Установка завершилась с кодом $exitCode. Проверьте лог деплоя.")
                }

                val status = if (syncedJsonLine != null) {
                    parseAndApplyStatusJson(app, server, isActive = true, jsonStr = syncedJsonLine!!)
                } else {
                    queryAndApplyStatusWithSession(app, session, server)
                }

                ServersStore.selectActiveServer(app, server.id)
                _progress.value = 1.0f
                _stepText.value = "Готово! PSK и пиры синхронизированы (${status.serverPeers.size})"
                logDeploy("✅ Деплой завершён успешно! PSK и пиры (${status.serverPeers.size}) синхронизированы в приложение.")
                Result.success(status)
            } catch (e: Exception) {
                logDeploy("❌ Ошибка деплоя: ${e.message}")
                _stepText.value = "Ошибка: ${e.message?.take(90)}"
                Result.failure(e)
            } finally {
                tmpScript.delete()
                tmpPayload.delete()
                runCatching { session?.disconnect() }
                _isDeploying.value = false
            }
        }

    /** Connects to VPS, checks systemctl status, fetches PSK & server accounts, and syncs into AppRepository. */
    suspend fun refreshAndSyncServer(context: Context, server: ManagedVpsServer): Result<SyncedVpsStatus> =
        withContext(Dispatchers.IO) {
            val app = context.applicationContext
            _busyAction.value = "Синхронизация с ${server.host}..."
            var session: Session? = null
            try {
                session = try {
                    openSshSession(server)
                } catch (e: Exception) {
                    return@withContext Result.failure(IllegalStateException(explainSshException(server.host, server.sshPort, e), e))
                }
                val status = queryAndApplyStatusWithSession(app, session, server)
                ServersStore.selectActiveServer(app, server.id)
                Result.success(status)
            } catch (e: Exception) {
                Result.failure(e)
            } finally {
                runCatching { session?.disconnect() }
                _busyAction.value = null
            }
        }

    suspend fun restartServerDaemon(context: Context, server: ManagedVpsServer): Result<SyncedVpsStatus> =
        withContext(Dispatchers.IO) {
            val app = context.applicationContext
            _busyAction.value = "Перезапуск tgcall-server..."
            var session: Session? = null
            try {
                session = try {
                    openSshSession(server)
                } catch (e: Exception) {
                    return@withContext Result.failure(IllegalStateException(explainSshException(server.host, server.sshPort, e), e))
                }
                execSshCommand(session, server, "systemctl restart tgcall-server && sleep 1", timeoutMs = 25_000L)
                val status = queryAndApplyStatusWithSession(app, session, server)
                AppRepository.appendLog("[СЕРВЕРЫ] tgcall-server перезапущен на ${server.host} (активен=${status.serviceActive})")
                Result.success(status)
            } catch (e: Exception) {
                Result.failure(e)
            } finally {
                runCatching { session?.disconnect() }
                _busyAction.value = null
            }
        }

    suspend fun fetchServerJournalLogs(server: ManagedVpsServer, lines: Int = 100): Result<String> =
        withContext(Dispatchers.IO) {
            var session: Session? = null
            try {
                session = try {
                    openSshSession(server)
                } catch (e: Exception) {
                    return@withContext Result.failure(IllegalStateException(explainSshException(server.host, server.sshPort, e), e))
                }
                val (_, out) = execSshCommand(
                    session,
                    server,
                    "journalctl -u tgcall-server -n $lines --no-pager 2>&1",
                    timeoutMs = 20_000L
                )
                Result.success(out.trim().ifBlank { "(Логи journalctl пусты)" })
            } catch (e: Exception) {
                Result.failure(e)
            } finally {
                runCatching { session?.disconnect() }
            }
        }

    suspend fun deleteServerTelegramAccount(
        context: Context,
        server: ManagedVpsServer,
        account: RemoteServerAccount
    ): Result<SyncedVpsStatus> = withContext(Dispatchers.IO) {
        val app = context.applicationContext
        _busyAction.value = "Удаление серверного аккаунта..."
        var session: Session? = null
        try {
            session = try {
                openSshSession(server)
            } catch (e: Exception) {
                return@withContext Result.failure(IllegalStateException(explainSshException(server.host, server.sshPort, e), e))
            }
            val target = account.fileName.ifBlank { account.userId.toString() }
            val cmd = "/usr/local/bin/tgcall-server delete-session -config /etc/tgcalltunnel/server.json -target ${shellQuote(target)} && systemctl restart tgcall-server && sleep 1"
            val (code, out) = execSshCommand(session, server, cmd, timeoutMs = 30_000L)
            if (code != 0 && !out.contains("DELETED_OK")) {
                error("Не удалось удалить сессию: ${out.trim()}")
            }
            val status = queryAndApplyStatusWithSession(app, session, server)
            Result.success(status)
        } catch (e: Exception) {
            Result.failure(e)
        } finally {
            runCatching { session?.disconnect() }
            _busyAction.value = null
        }
    }

    /**
     * Uploads a .json / .zip / Telethon StringSession file (or single local session JSON) to the VPS via SFTP,
     * imports it into /etc/tgcalltunnel/sessions/, restarts tgcall-server, and syncs PSK + server_peers into the app!
     */
    suspend fun uploadServerSessionsBytes(
        context: Context,
        server: ManagedVpsServer,
        rawBytes: ByteArray,
        extHint: String = ".json"
    ): Result<SyncedVpsStatus> = withContext(Dispatchers.IO) {
        val app = context.applicationContext
        _busyAction.value = "Загрузка сессий на VPS..."
        val cleanExt = if (extHint.startsWith(".")) extHint else ".$extHint"
        val tmpLocal = File(app.cacheDir, "sftp_sess_${System.nanoTime()}$cleanExt")
        val remoteTmp = "/tmp/tgcall_sess_upload_${System.nanoTime()}$cleanExt"
        var session: Session? = null
        try {
            tmpLocal.writeBytes(rawBytes)
            session = try {
                openSshSession(server)
            } catch (e: Exception) {
                return@withContext Result.failure(IllegalStateException(explainSshException(server.host, server.sshPort, e), e))
            }
            uploadSftp(session, tmpLocal, remoteTmp)
            val cmd = "chmod 600 $remoteTmp && " +
                "/usr/local/bin/tgcall-server add-sessions -config /etc/tgcalltunnel/server.json -role server -src $remoteTmp; " +
                "rc=\$?; rm -f $remoteTmp; " +
                "if [ \$rc -eq 0 ]; then systemctl restart tgcall-server && sleep 1; fi; exit \$rc"
            val (code, out) = execSshCommand(session, server, cmd, timeoutMs = 120_000L)
            if (code != 0) {
                error("Ошибка импорта сессий на VPS: ${out.takeLast(300).trim()}")
            }
            val status = queryAndApplyStatusWithSession(app, session, server)
            ServersStore.selectActiveServer(app, server.id)
            Result.success(status)
        } catch (e: Exception) {
            Result.failure(e)
        } finally {
            tmpLocal.delete()
            runCatching { session?.disconnect() }
            _busyAction.value = null
        }
    }

    internal fun queryAndApplyStatusWithSession(
        app: Context,
        session: Session,
        server: ManagedVpsServer
    ): SyncedVpsStatus {
        val (_, out) = execSshCommand(
            session,
            server,
            "if systemctl is-active --quiet tgcall-server; then echo 'SVC_STATE|active'; else echo 'SVC_STATE|inactive'; fi; " +
                "if [ -x /usr/local/bin/tgcall-server ]; then /usr/local/bin/tgcall-server status-json -config /etc/tgcalltunnel/server.json; fi",
            timeoutMs = 25_000L
        )
        val isActive = out.lineSequence().any { it.trim() == "SVC_STATE|active" }
        val statusJson = out.lineSequence()
            .firstOrNull { it.trim().startsWith("SERVER_STATUS_JSON|") }
            ?.trim()
            ?.removePrefix("SERVER_STATUS_JSON|")
            ?: error("На VPS ещё не установлен tgcall-server — нажмите «Установить / Обновить сервер».")

        return parseAndApplyStatusJson(app, server, isActive, statusJson)
    }

    private fun parseAndApplyStatusJson(
        app: Context,
        server: ManagedVpsServer,
        isActive: Boolean,
        jsonStr: String
    ): SyncedVpsStatus {
        val obj = JSONObject(jsonStr)
        val psk = obj.optString("psk", "")
        val apiId = obj.optInt("api_id", 0)
        val apiHash = obj.optString("api_hash", "")

        val remoteAccounts = mutableListOf<RemoteServerAccount>()
        obj.optJSONArray("server_sessions")?.let { arr ->
            for (i in 0 until arr.length()) {
                arr.optJSONObject(i)?.let { remoteAccounts.add(RemoteServerAccount.fromJson(it)) }
            }
        }

        val peers = mutableListOf<ServerPeerItem>()
        obj.optJSONArray("server_peers")?.let { arr ->
            for (i in 0 until arr.length()) {
                arr.optJSONObject(i)?.let { peers.add(ServerPeerItem.fromJson(it)) }
            }
        }

        val stamp = synchronized(timeFmt) { timeFmt.format(Date()) }
        ServersStore.upsertServer(
            app,
            server.copy(
                serviceActive = isActive,
                remoteAccounts = remoteAccounts,
                lastSyncSummary = "Синхр. в $stamp · пиров: ${peers.size}"
            )
        )

        AppRepository.applySyncedServerState(
            context = app,
            psk = psk,
            peers = peers,
            remoteApiId = apiId,
            remoteApiHash = apiHash
        )

        return SyncedVpsStatus(
            serviceActive = isActive,
            psk = psk,
            apiId = apiId,
            apiHash = apiHash,
            remoteAccounts = remoteAccounts,
            serverPeers = peers
        )
    }

    /**
     * Full mutual-contacts sync across ALL accounts:
     * 1) Sends public metadata (user_id, username, phone) of local client accounts to the VPS via
     *    `tgcall-server register-peers` and restarts `tgcall-server` so every server account adds all
     *    client accounts (+ opens a silent dialog to lift PEER_FLOOD) and all other server accounts.
     * 2) Runs `libtgcallclient.so -sync-contacts` through the active MTProxy so every client account
     *    adds all server accounts and all other client accounts to its contacts.
     */
    suspend fun syncAllMutualContacts(context: Context, server: ManagedVpsServer?): Result<String> =
        withContext(Dispatchers.IO) {
            val app = context.applicationContext
            AppRepository.ensureLoaded(app)
            if (AppRepository.stats.value.status != "DISCONNECTED") {
                return@withContext Result.failure(
                    IllegalStateException("Сначала отключите VPN-туннель на вкладке «Главная», затем повторите синхронизацию контактов.")
                )
            }
            if (AppRepository.syncingContacts.value) {
                return@withContext Result.failure(IllegalStateException("Синхронизация контактов уже выполняется"))
            }

            AppRepository.setSyncingContacts(true)
            _busyAction.value = "Синхронизация взаимных контактов..."
            try {
                val cfg = AppRepository.config.value
                val summaryParts = mutableListOf<String>()

                // Step 1: Register client peers on VPS & restart tgcall-server so server accounts add everyone!
                if (server != null) {
                    val peersArr = org.json.JSONArray()
                    cfg.clientSessions.forEach { cs ->
                        peersArr.put(
                            JSONObject().apply {
                                if (cs.name.isNotBlank()) put("name", cs.name)
                                put("user_id", cs.userId)
                                if (cs.username.isNotBlank()) put("username", cs.username.removePrefix("@"))
                                if (cs.phone.isNotBlank()) put("phone", cs.phone)
                                if (cs.dcId > 0) put("dc_id", cs.dcId)
                            }
                        )
                    }
                    val tmpPeers = File(app.cacheDir, "client_peers_${System.nanoTime()}.json")
                    val remotePeers = "/tmp/tgcall_client_peers_${System.nanoTime()}.json"
                    var sshSession: Session? = null
                    try {
                        tmpPeers.writeText(peersArr.toString())
                        sshSession = openSshSession(server)
                        uploadSftp(sshSession, tmpPeers, remotePeers)
                        val cmd = "chmod 600 $remotePeers && " +
                            "/usr/local/bin/tgcall-server register-peers -config /etc/tgcalltunnel/server.json -peers-file $remotePeers; " +
                            "rc=\$?; rm -f $remotePeers; " +
                            "if [ \$rc -eq 0 ]; then systemctl restart tgcall-server && sleep 2; fi; exit \$rc"
                        val (exitCode, out) = execSshCommand(sshSession, server, cmd, timeoutMs = 45_000L)
                        if (exitCode == 0) {
                            queryAndApplyStatusWithSession(app, sshSession, server)
                            summaryParts.add("VPS (${server.displayTitle}): серверные аккаунты добавляют клиентов и друг друга в контакты")
                            AppRepository.appendLog("[CONTACTS] ✅ VPS ${server.host}: зарегистрированы клиентские аккаунты (${cfg.clientSessions.size}), tgcall-server запущен для взаимных контактов")
                        } else {
                            AppRepository.appendLog("[CONTACTS] ⚠️ VPS ${server.host}: register-peers код=$exitCode (${out.take(180).trim()}) — обновите сервер кнопкой «Установить / Обновить сервер»")
                            summaryParts.add("VPS: требуется обновить сервер для автодобавления со стороны VPS")
                        }
                    } catch (e: Exception) {
                        val reason = explainSshException(server.host, server.sshPort, e)
                        AppRepository.appendLog("[CONTACTS] ⚠️ SSH к VPS недоступен (${e.message}) — выполняем клиентскую часть через MTProxy")
                        summaryParts.add("VPS по SSH недоступен (белый список)")
                    } finally {
                        tmpPeers.delete()
                        runCatching { sshSession?.disconnect() }
                    }
                }

                // Step 2: Client accounts add all server accounts and each other via active MTProxy!
                if (cfg.clientSessions.isNotEmpty()) {
                    val localRes = TunnelController.syncClientContactsLocal(app)
                    localRes.onSuccess { msg ->
                        summaryParts.add(msg)
                    }.onFailure { err ->
                        summaryParts.add("Клиенты: ${err.message}")
                    }
                } else if (summaryParts.isEmpty()) {
                    return@withContext Result.failure(IllegalStateException("Нет аккаунтов для добавления в контакты."))
                }

                Result.success(summaryParts.joinToString("\n"))
            } finally {
                _busyAction.value = null
                AppRepository.setSyncingContacts(false)
            }
        }
}

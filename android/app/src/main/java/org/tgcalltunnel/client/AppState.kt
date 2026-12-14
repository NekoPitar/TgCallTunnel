package org.tgcalltunnel.client

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.zip.ZipInputStream

data class ProxyCheckState(
    val ok: Boolean,
    val rttMs: Long = 0,
    val dcId: Int = 0,
    val modeLabel: String = "",
    val error: String = ""
)

data class SessionHealthState(
    val ok: Boolean,
    val status: String, // "ok", "flood_wait", "dead", "error"
    val floodWaitSec: Int = 0,
    val error: String = ""
)

data class ServerPeerItem(
    val name: String = "",
    val userId: Long = 0L,
    val username: String = "",
    val phone: String = "",
    val dcId: Int = 0
) {
    fun toJson(): JSONObject = JSONObject().apply {
        if (name.isNotBlank()) put("name", name)
        put("user_id", userId)
        if (username.isNotBlank()) put("username", username.removePrefix("@"))
        if (phone.isNotBlank()) put("phone", phone)
        if (dcId > 0) put("dc_id", dcId)
    }

    companion object {
        fun fromJson(obj: JSONObject): ServerPeerItem = ServerPeerItem(
            name = obj.optString("name", ""),
            userId = obj.optLong("user_id", 0L),
            username = obj.optString("username", "").removePrefix("@"),
            phone = obj.optString("phone", ""),
            dcId = obj.optInt("dc_id", 0)
        )
    }
}

data class ClientSessionItem(
    val id: String,
    val name: String,
    val userId: Long,
    val username: String,
    val phone: String,
    val dcId: Int,
    val rawJson: String
) {
    companion object {
        fun fromSessionJson(obj: JSONObject, fallbackName: String): ClientSessionItem? {
            val hasGotd = obj.has("gotd_session")
            val isRawGotd = obj.has("Data") && obj.optInt("Version", 0) > 0
            if (!hasGotd && !isRawGotd) return null

            val normalized = if (hasGotd) obj else JSONObject().apply {
                put("name", fallbackName)
                val dc = obj.optJSONObject("Data")?.optInt("DC", 0) ?: 0
                if (dc > 0) put("dc_id", dc)
                put("gotd_session", obj)
            }
            val uid = normalized.optLong("user_id", 0L)
            val uname = normalized.optString("username", "").removePrefix("@")
            val dc = normalized.optInt("dc_id", 0)
            val phone = normalized.optString("phone", "")
            val nm = normalized.optString("name", "").ifBlank {
                when {
                    uname.isNotBlank() -> "@$uname"
                    uid != 0L -> "user_$uid"
                    phone.isNotBlank() -> phone
                    else -> fallbackName
                }
            }
            val key = when {
                uid != 0L -> "uid_$uid"
                phone.isNotBlank() -> "phone_${phone.filter { it.isDigit() }}"
                else -> "${nm}_${normalized.optString("gotd_session").hashCode()}"
            }
            return ClientSessionItem(
                id = key,
                name = nm,
                userId = uid,
                username = uname,
                phone = phone,
                dcId = dc,
                rawJson = normalized.toString()
            )
        }
    }
}

data class PairTelemetry(
    val id: String,
    val clientUserId: Long,
    val serverUserId: Long,
    val dcId: Int,
    val state: String,
    val cooldownSec: Int,
    val activeStreams: Int,
    val lastError: String
)

data class LiveTunnelStats(
    val status: String = "DISCONNECTED", // DISCONNECTED, CONNECTING, CONNECTED
    val callMode: String = "audio",
    val rxBps: Long = 0L,
    val txBps: Long = 0L,
    val bytesRx: Long = 0L,
    val bytesTx: Long = 0L,
    val pingMs: Long = 0L,
    val activeProxy: String = "—",
    val activePairs: Int = 0,
    val standbyPairs: Int = 0,
    val cooldownPairs: Int = 0,
    val deadPairs: Int = 0,
    val totalPairs: Int = 0,
    val pairs: List<PairTelemetry> = emptyList()
)

data class AppConfig(
    val psk: String = "",
    val apiId: Int = 0,
    val apiHash: String = "",
    val proxies: List<String> = emptyList(),
    val selectedProxy: String = "",
    val serverPeers: List<ServerPeerItem> = emptyList(),
    val clientSessions: List<ClientSessionItem> = emptyList(),
    val activePairs: Int = 2,
    val callMode: String = "audio", // "audio" or "video"
    val batchIntervalMs: Int = 12,
    val maxChunkBytes: Int = 12288,
    val maxPps: Double = 16.0,
    val maxInflight: Int = 4,
    val hybridFileDownlink: Boolean = false,
    val hybridThresholdKb: Int = 96,
    val connectionMode: String = "vpn", // "vpn" or "socks"
    val localSocksPort: Int = 1080,
    val enableSocksInVpn: Boolean = true,
    val dnsCsv: String = "1.1.1.1,8.8.8.8",
    val excludedPackages: Set<String> = emptySet(),
    val whitelistMode: Boolean = false
) {
    /** Returns proxies ordered with [selectedProxy] first so Go core always prefers the user's selected proxy. */
    fun orderedProxies(): List<String> {
        if (proxies.isEmpty()) return emptyList()
        val primary = selectedProxy.takeIf { it in proxies } ?: proxies.first()
        return listOf(primary) + proxies.filterNot { it == primary }
    }

    /** Returns the currently active primary MTProxy link, or empty string if none exist. */
    fun primaryProxyOrEmpty(): String = orderedProxies().firstOrNull().orEmpty()
}

object AppRepository {
    private const val CONFIG_FILE_NAME = "tgcall_app_config.json"
    private const val MAX_LOGS = 1500

    @Volatile
    private var initialized = false

    private val _config = MutableStateFlow(AppConfig())
    val config: StateFlow<AppConfig> = _config.asStateFlow()

    private val _stats = MutableStateFlow(LiveTunnelStats())
    val stats: StateFlow<LiveTunnelStats> = _stats.asStateFlow()

    private val _proxyChecks = MutableStateFlow<Map<String, ProxyCheckState>>(emptyMap())
    val proxyChecks: StateFlow<Map<String, ProxyCheckState>> = _proxyChecks.asStateFlow()

    private val _checkingProxies = MutableStateFlow(false)
    val checkingProxies: StateFlow<Boolean> = _checkingProxies.asStateFlow()

    private val _sessionChecks = MutableStateFlow<Map<String, SessionHealthState>>(emptyMap())
    val sessionChecks: StateFlow<Map<String, SessionHealthState>> = _sessionChecks.asStateFlow()

    private val _checkingSessions = MutableStateFlow(false)
    val checkingSessions: StateFlow<Boolean> = _checkingSessions.asStateFlow()

    private val _syncingContacts = MutableStateFlow(false)
    val syncingContacts: StateFlow<Boolean> = _syncingContacts.asStateFlow()

    private val _logs = MutableStateFlow<List<String>>(emptyList())
    val logs: StateFlow<List<String>> = _logs.asStateFlow()

    private val timeFmt = SimpleDateFormat("HH:mm:ss", Locale.US)

    @Synchronized
    fun ensureLoaded(context: Context) {
        if (initialized) return
        initialized = true
        val file = File(context.applicationContext.filesDir, CONFIG_FILE_NAME)
        if (!file.exists()) {
            saveToDisk(context.applicationContext, _config.value)
            return
        }
        runCatching {
            val obj = JSONObject(file.readText())
            val parsed = parseStoredConfig(context.applicationContext, obj)
            _config.value = parsed
            if (obj.optInt("config_schema", 1) < 3) {
                saveToDisk(context.applicationContext, parsed)
            }
        }.onFailure {
            appendLog("[КОНФИГ] Ошибка чтения сохранённого конфига: ${it.message}")
        }
    }

    fun updateConfig(context: Context, transform: (AppConfig) -> AppConfig) {
        ensureLoaded(context)
        val rawUpdated = transform(_config.value)
        val fixedSelected = when {
            rawUpdated.proxies.isEmpty() -> ""
            rawUpdated.selectedProxy in rawUpdated.proxies -> rawUpdated.selectedProxy
            else -> rawUpdated.proxies.first()
        }
        val updated = rawUpdated.copy(selectedProxy = fixedSelected)
        _config.value = updated
        saveToDisk(context.applicationContext, updated)
    }

    fun updateStats(transform: (LiveTunnelStats) -> LiveTunnelStats) {
        _stats.value = transform(_stats.value)
    }

    fun setCheckingProxies(busy: Boolean) {
        _checkingProxies.value = busy
    }

    fun recordProxyCheck(key: String, state: ProxyCheckState) {
        _proxyChecks.value = _proxyChecks.value.toMutableMap().apply {
            put(key, state)
        }
    }

    fun setCheckingSessions(busy: Boolean) {
        _checkingSessions.value = busy
    }

    fun setSyncingContacts(busy: Boolean) {
        _syncingContacts.value = busy
    }

    fun recordSessionCheck(sessionId: String, state: SessionHealthState) {
        _sessionChecks.value = _sessionChecks.value.toMutableMap().apply {
            put(sessionId, state)
        }
    }

    /** Adds or updates a single client AccountSession JSON produced by interactive login or session checker. */
    fun upsertClientSessionJson(context: Context, sessionObj: JSONObject, markHealthy: Boolean = true): ClientSessionItem? {
        val item = ClientSessionItem.fromSessionJson(sessionObj, "client") ?: return null
        updateConfig(context) { cur ->
            val list = cur.clientSessions.toMutableList()
            val existingIdx = list.indexOfFirst {
                it.id == item.id || (item.userId != 0L && it.userId == item.userId)
            }
            if (existingIdx >= 0) {
                list[existingIdx] = item
            } else {
                list.add(item)
            }
            cur.copy(clientSessions = list)
        }
        if (markHealthy) {
            recordSessionCheck(item.id, SessionHealthState(ok = true, status = "ok"))
        }
        return item
    }

    /** Automatically applies PSK, server_peers, and fallback API credentials synced from a VPS over SSH. */
    fun applySyncedServerState(
        context: Context,
        psk: String,
        peers: List<ServerPeerItem>,
        remoteApiId: Int = 0,
        remoteApiHash: String = ""
    ) {
        updateConfig(context) { cur ->
            cur.copy(
                psk = psk.ifBlank { cur.psk },
                serverPeers = peers,
                apiId = if (cur.apiId != 0) cur.apiId else remoteApiId,
                apiHash = cur.apiHash.ifBlank { remoteApiHash }
            )
        }
        appendLog("[СИНХРОНИЗАЦИЯ] Обновлены данные с VPS: PSK получен, серверных аккаунтов=${peers.size}")
    }

    fun appendLog(line: String) {
        val ts = synchronized(timeFmt) { timeFmt.format(Date()) }
        val formatted = if (line.matches(Regex("^(\\d{4}/\\d{2}/\\d{2} |\\d{2}:\\d{2}:\\d{2}).*"))) {
            line
        } else {
            "$ts $line"
        }
        val cur = _logs.value
        val next = if (cur.size >= MAX_LOGS) {
            cur.drop(cur.size - MAX_LOGS + 1) + formatted
        } else {
            cur + formatted
        }
        _logs.value = next
    }

    fun clearLogs() {
        _logs.value = emptyList()
    }

    fun importBundleBytes(context: Context, rawBytes: ByteArray): Result<String> = runCatching {
        ensureLoaded(context)
        var bundleObj: JSONObject? = null
        val extraSessions = mutableListOf<ClientSessionItem>()

        if (isZip(rawBytes)) {
            ZipInputStream(ByteArrayInputStream(rawBytes)).use { zis ->
                var entry = zis.nextEntry
                while (entry != null) {
                    if (!entry.isDirectory) {
                        val text = readZipEntryBytes(zis).toString(Charsets.UTF_8).trim()
                        if (text.startsWith("{") || text.startsWith("[")) {
                            val probe = runCatching { JSONObject(text) }.getOrNull()
                            if (probe != null && probe.has("psk") && (probe.has("server_peers") || probe.has("tuning"))) {
                                bundleObj = probe
                            } else {
                                extraSessions.addAll(extractSessionsFromText(text, File(entry.name).nameWithoutExtension))
                            }
                        }
                    }
                    zis.closeEntry()
                    entry = zis.nextEntry
                }
            }
        } else {
            bundleObj = JSONObject(rawBytes.toString(Charsets.UTF_8).trim())
        }

        val b = bundleObj ?: error("Файл не содержит клиентский конфиг сервера (отсутствует поле psk)")
        val psk = b.optString("psk", "").trim()
        if (psk.isEmpty()) error("В бандле пустой PSK-пароль")

        val peers = mutableListOf<ServerPeerItem>()
        b.optJSONArray("server_peers")?.let { arr ->
            for (i in 0 until arr.length()) {
                arr.optJSONObject(i)?.let { peers.add(ServerPeerItem.fromJson(it)) }
            }
        }

        val proxies = mutableListOf<String>()
        b.optJSONArray("proxies")?.let { arr ->
            for (i in 0 until arr.length()) {
                val p = arr.optString(i, "").trim()
                if (p.isNotEmpty()) proxies.add(p)
            }
        }

        b.optJSONArray("client_sessions")?.let { arr ->
            for (i in 0 until arr.length()) {
                arr.optJSONObject(i)?.let { sObj ->
                    ClientSessionItem.fromSessionJson(sObj, "client_${i + 1}")?.let { extraSessions.add(it) }
                }
            }
        }

        val tuning = b.optJSONObject("tuning")
        updateConfig(context) { cur ->
            val mergedSessions = (cur.clientSessions + extraSessions).distinctBy { it.id }
            val mergedProxies = if (proxies.isNotEmpty()) (proxies + cur.proxies).distinct() else cur.proxies
            cur.copy(
                psk = psk,
                apiId = b.optInt("api_id", cur.apiId).takeIf { it != 0 } ?: cur.apiId,
                apiHash = b.optString("api_hash", cur.apiHash).ifBlank { cur.apiHash },
                serverPeers = if (peers.isNotEmpty()) peers else cur.serverPeers,
                proxies = mergedProxies,
                selectedProxy = cur.selectedProxy.takeIf { it in mergedProxies } ?: mergedProxies.firstOrNull().orEmpty(),
                clientSessions = mergedSessions,
                activePairs = tuning?.optInt("active_pairs", cur.activePairs)?.takeIf { it > 0 } ?: cur.activePairs,
                callMode = tuning?.optString("call_mode", cur.callMode)?.takeIf { it == "audio" || it == "video" } ?: cur.callMode,
                batchIntervalMs = tuning?.optInt("batch_interval_ms", cur.batchIntervalMs)?.takeIf { it >= 2 } ?: cur.batchIntervalMs,
                maxChunkBytes = tuning?.optInt("max_chunk_bytes", cur.maxChunkBytes)?.takeIf { it >= 512 }?.coerceIn(512, 32768) ?: cur.maxChunkBytes,
                maxPps = tuning?.optDouble("max_pps", cur.maxPps)?.takeIf { !it.isNaN() && it > 0.0 } ?: cur.maxPps,
                maxInflight = tuning?.optInt("max_inflight", cur.maxInflight)?.takeIf { it >= 1 }?.coerceIn(1, 8) ?: cur.maxInflight,
                hybridFileDownlink = tuning?.optBoolean("hybrid_file_downlink", cur.hybridFileDownlink) ?: cur.hybridFileDownlink,
                hybridThresholdKb = tuning?.optInt("hybrid_threshold_bytes", cur.hybridThresholdKb * 1024)?.let { (it / 1024).coerceAtLeast(16) } ?: cur.hybridThresholdKb
            )
        }
        val msg = "Импортирован конфиг: серверных пиров=${peers.size}, клиентских сессий=${extraSessions.size}, прокси=${proxies.size}"
        appendLog("[ИМПОРТ] $msg")
        msg
    }

    fun importSessionsBytes(context: Context, rawBytes: ByteArray, sourceName: String = "session"): Result<Int> = runCatching {
        ensureLoaded(context)
        val imported = mutableListOf<ClientSessionItem>()
        if (isZip(rawBytes)) {
            ZipInputStream(ByteArrayInputStream(rawBytes)).use { zis ->
                var entry = zis.nextEntry
                while (entry != null) {
                    if (!entry.isDirectory) {
                        val text = readZipEntryBytes(zis).toString(Charsets.UTF_8).trim()
                        imported.addAll(extractSessionsFromText(text, File(entry.name).nameWithoutExtension))
                    }
                    zis.closeEntry()
                    entry = zis.nextEntry
                }
            }
        } else {
            val text = rawBytes.toString(Charsets.UTF_8).trim()
            imported.addAll(extractSessionsFromText(text, sourceName))
        }

        if (imported.isEmpty()) {
            error("NO_JSON_SESSIONS")
        }

        updateConfig(context) { cur ->
            cur.copy(clientSessions = (cur.clientSessions + imported).distinctBy { it.id })
        }
        appendLog("[ИМПОРТ] Добавлено клиентских сессий: ${imported.size}")
        imported.size
    }

    private fun extractSessionsFromText(text: String, fallbackName: String): List<ClientSessionItem> {
        val out = mutableListOf<ClientSessionItem>()
        val trimmed = text.trim()
        if (trimmed.isEmpty()) return out
        if (trimmed.startsWith("[")) {
            val arr = JSONArray(trimmed)
            for (i in 0 until arr.length()) {
                arr.optJSONObject(i)?.let { obj ->
                    ClientSessionItem.fromSessionJson(obj, "${fallbackName}_${i + 1}")?.let { out.add(it) }
                }
            }
        } else if (trimmed.startsWith("{")) {
            val obj = JSONObject(trimmed)
            if (obj.has("client_sessions")) {
                val arr = obj.optJSONArray("client_sessions") ?: JSONArray()
                for (i in 0 until arr.length()) {
                    arr.optJSONObject(i)?.let { s ->
                        ClientSessionItem.fromSessionJson(s, "${fallbackName}_${i + 1}")?.let { out.add(it) }
                    }
                }
            } else {
                ClientSessionItem.fromSessionJson(obj, fallbackName)?.let { out.add(it) }
            }
        }
        return out
    }

    fun writeRuntimeConfigFile(context: Context, tunFdSockPath: String?): File {
        ensureLoaded(context)
        val cfg = _config.value

        val tuningJson = JSONObject().apply {
            put("active_pairs", cfg.activePairs)
            put("call_mode", cfg.callMode)
            put("batch_interval_ms", cfg.batchIntervalMs)
            put("max_chunk_bytes", cfg.maxChunkBytes)
            put("max_pps", cfg.maxPps)
            put("max_inflight", cfg.maxInflight)
            put("stream_window_bytes", 1024 * 1024)
            put("hybrid_file_downlink", cfg.hybridFileDownlink)
            put("hybrid_threshold_bytes", cfg.hybridThresholdKb * 1024)
            put("call_max_lifetime_sec", 1800)
        }

        val bundleJson = JSONObject().apply {
            put("version", 1)
            put("psk", cfg.psk)
            if (cfg.apiId != 0) put("api_id", cfg.apiId)
            if (cfg.apiHash.isNotBlank()) put("api_hash", cfg.apiHash)
            put("proxies", JSONArray(cfg.orderedProxies()))
            put("server_peers", JSONArray().apply {
                cfg.serverPeers.forEach { put(it.toJson()) }
            })
            put("client_sessions", JSONArray().apply {
                cfg.clientSessions.forEach { put(JSONObject(it.rawJson)) }
            })
            put("tuning", tuningJson)
        }

        val mode = if (cfg.connectionMode == "socks" || tunFdSockPath.isNullOrBlank()) "socks" else "tunfd"
        val rt = JSONObject().apply {
            put("mode", mode)
            if (!tunFdSockPath.isNullOrBlank()) {
                put("tun_fd_sock", tunFdSockPath)
            }
            put("tun_mtu", 1500)
            put("local_socks", "127.0.0.1:${cfg.localSocksPort}")
            put("enable_socks_in_vpn", cfg.enableSocksInVpn)
            put("bundle", bundleJson)
        }

        val outFile = File(context.applicationContext.filesDir, "runtime_config.json")
        outFile.writeText(rt.toString(2))
        return outFile
    }

    private fun saveToDisk(appContext: Context, cfg: AppConfig) {
        runCatching {
            val secure = SecureStringStore(appContext)
            val obj = JSONObject().apply {
                put("config_schema", 3)
                put("psk_enc", secure.encrypt(cfg.psk))
                put("api_id", cfg.apiId)
                put("api_hash_enc", secure.encrypt(cfg.apiHash))
                put("proxies", JSONArray(cfg.proxies))
                put("selected_proxy", cfg.selectedProxy)
                put("server_peers", JSONArray().apply { cfg.serverPeers.forEach { put(it.toJson()) } })
                put("client_sessions", JSONArray().apply { cfg.clientSessions.forEach { put(JSONObject(it.rawJson)) } })
                put("active_pairs", cfg.activePairs)
                put("call_mode", cfg.callMode)
                put("batch_interval_ms", cfg.batchIntervalMs)
                put("max_chunk_bytes", cfg.maxChunkBytes)
                put("max_pps", cfg.maxPps)
                put("max_inflight", cfg.maxInflight)
                put("hybrid_file_downlink", cfg.hybridFileDownlink)
                put("hybrid_threshold_kb", cfg.hybridThresholdKb)
                put("connection_mode", cfg.connectionMode)
                put("local_socks_port", cfg.localSocksPort)
                put("enable_socks_in_vpn", cfg.enableSocksInVpn)
                put("dns_csv", cfg.dnsCsv)
                put("excluded_packages", JSONArray(cfg.excludedPackages.toList()))
                put("whitelist_mode", cfg.whitelistMode)
            }
            val tmp = File(appContext.filesDir, "$CONFIG_FILE_NAME.tmp")
            val dst = File(appContext.filesDir, CONFIG_FILE_NAME)
            tmp.writeText(obj.toString(2))
            tmp.renameTo(dst)
        }
    }

    private fun parseStoredConfig(appContext: Context, obj: JSONObject): AppConfig {
        val secure = SecureStringStore(appContext)
        val proxies = mutableListOf<String>()
        obj.optJSONArray("proxies")?.let { arr ->
            for (i in 0 until arr.length()) {
                val s = arr.optString(i, "").trim()
                if (s.isNotEmpty()) proxies.add(s)
            }
        }
        val peers = mutableListOf<ServerPeerItem>()
        obj.optJSONArray("server_peers")?.let { arr ->
            for (i in 0 until arr.length()) {
                arr.optJSONObject(i)?.let { peers.add(ServerPeerItem.fromJson(it)) }
            }
        }
        val sessions = mutableListOf<ClientSessionItem>()
        obj.optJSONArray("client_sessions")?.let { arr ->
            for (i in 0 until arr.length()) {
                arr.optJSONObject(i)?.let { s ->
                    ClientSessionItem.fromSessionJson(s, "session_${i + 1}")?.let { sessions.add(it) }
                }
            }
        }
        val excluded = mutableSetOf<String>()
        obj.optJSONArray("excluded_packages")?.let { arr ->
            for (i in 0 until arr.length()) {
                val p = arr.optString(i, "").trim()
                if (p.isNotEmpty()) excluded.add(p)
            }
        }

        val finalProxies = proxies
        val selProxy = obj.optString("selected_proxy", "").takeIf { it in finalProxies } ?: finalProxies.firstOrNull().orEmpty()
        val psk = secure.decrypt(obj.optString("psk_enc", "")).ifBlank { obj.optString("psk", "") }
        val apiHash = secure.decrypt(obj.optString("api_hash_enc", "")).ifBlank { obj.optString("api_hash", "") }

        val schema = obj.optInt("config_schema", 1)
        var batchMs = obj.optInt("batch_interval_ms", 12).coerceIn(2, 200)
        var maxChunk = obj.optInt("max_chunk_bytes", 12288).coerceIn(512, 32768)
        var maxPps = obj.optDouble("max_pps", 16.0).takeIf { !it.isNaN() && it > 0.0 } ?: 16.0
        val callMode = obj.optString("call_mode", "audio").let { if (it == "video") "video" else "audio" }
        val defaultInflight = if (callMode == "video") 5 else 4
        var maxInflight = obj.optInt("max_inflight", defaultInflight).coerceIn(1, 8)

        // Seamless one-time migration from v1.1.4 slow defaults or v1.2.0 overly aggressive MTProxy defaults
        if (schema < 3) {
            val rawChunk = obj.optInt("max_chunk_bytes", 12288)
            val rawInflight = obj.optInt("max_inflight", defaultInflight)
            if (rawChunk >= 24576 || rawInflight >= 10 || maxPps >= 28.0) {
                // Old v1.2.0 "Максимум" preset triggered MTProto -429 disconnects -> migrate to stable "Максимум"
                batchMs = 8
                maxChunk = 16384
                maxPps = 22.0
                maxInflight = 6
            } else if ((batchMs == 25 && maxChunk == 8192 && maxPps == 12.0) ||
                (batchMs == 10 && maxChunk == 16384 && maxPps == 20.0)
            ) {
                // Old v1.1.4 or v1.2.0 "Баланс" -> migrate to stable v1.2.1 "Баланс"
                batchMs = 12
                maxChunk = 12288
                maxPps = 16.0
                maxInflight = defaultInflight
            }
        }

        return AppConfig(
            psk = psk,
            apiId = obj.optInt("api_id", 0),
            apiHash = apiHash,
            proxies = finalProxies,
            selectedProxy = selProxy,
            serverPeers = peers,
            clientSessions = sessions,
            activePairs = obj.optInt("active_pairs", 2).coerceAtLeast(1),
            callMode = callMode,
            batchIntervalMs = batchMs,
            maxChunkBytes = maxChunk,
            maxPps = maxPps,
            maxInflight = maxInflight,
            hybridFileDownlink = obj.optBoolean("hybrid_file_downlink", false),
            hybridThresholdKb = obj.optInt("hybrid_threshold_kb", 96).coerceAtLeast(16),
            connectionMode = obj.optString("connection_mode", "vpn"),
            localSocksPort = obj.optInt("local_socks_port", 1080).coerceIn(1024, 65535),
            enableSocksInVpn = obj.optBoolean("enable_socks_in_vpn", true),
            dnsCsv = obj.optString("dns_csv", "1.1.1.1,8.8.8.8"),
            excludedPackages = excluded,
            whitelistMode = obj.optBoolean("whitelist_mode", false)
        )
    }

    private fun isZip(bytes: ByteArray): Boolean =
        bytes.size > 4 && bytes[0] == 0x50.toByte() && bytes[1] == 0x4B.toByte() &&
            bytes[2] == 0x03.toByte() && bytes[3] == 0x04.toByte()

    private fun readZipEntryBytes(zis: ZipInputStream): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        var n = zis.read(buf)
        while (n > 0) {
            out.write(buf, 0, n)
            n = zis.read(buf)
        }
        return out.toByteArray()
    }
}

fun formatBytesRate(bps: Long): String {
    if (bps < 1024) return "$bps Б/с"
    val kb = bps / 1024.0
    if (kb < 1024.0) return String.format(Locale.US, "%.1f КБ/с", kb)
    val mb = kb / 1024.0
    return String.format(Locale.US, "%.2f МБ/с", mb)
}

fun formatBytesTotal(bytes: Long): String {
    if (bytes < 1024) return "$bytes Б"
    val kb = bytes / 1024.0
    if (kb < 1024.0) return String.format(Locale.US, "%.1f КБ", kb)
    val mb = kb / 1024.0
    if (mb < 1024.0) return String.format(Locale.US, "%.2f МБ", mb)
    val gb = mb / 1024.0
    return String.format(Locale.US, "%.2f ГБ", gb)
}

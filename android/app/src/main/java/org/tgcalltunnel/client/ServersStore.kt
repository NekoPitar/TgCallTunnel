package org.tgcalltunnel.client

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.UUID

data class RemoteServerAccount(
    val fileName: String,
    val name: String,
    val userId: Long,
    val username: String,
    val phone: String,
    val dcId: Int
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("file_name", fileName)
        put("name", name)
        put("user_id", userId)
        put("username", username)
        put("phone", phone)
        put("dc_id", dcId)
    }

    companion object {
        fun fromJson(obj: JSONObject): RemoteServerAccount = RemoteServerAccount(
            fileName = obj.optString("file_name", ""),
            name = obj.optString("name", ""),
            userId = obj.optLong("user_id", 0L),
            username = obj.optString("username", "").removePrefix("@"),
            phone = obj.optString("phone", ""),
            dcId = obj.optInt("dc_id", 0)
        )
    }
}

data class ManagedVpsServer(
    val id: String = UUID.randomUUID().toString(),
    val name: String = "",
    val host: String = "",
    val sshPort: Int = 22,
    val sshUser: String = "root",
    val sshPassword: String = "",
    val usePrivateKey: Boolean = false,
    val sshPrivateKey: String = "",
    val sshKeyPassphrase: String = "",
    val serviceActive: Boolean? = null,
    val remoteAccounts: List<RemoteServerAccount> = emptyList(),
    val lastSyncSummary: String = ""
) {
    val displayTitle: String
        get() = name.ifBlank { host }
}

/**
 * Stores VPS server profiles on disk with SSH secrets encrypted via SecureStringStore (AndroidKeyStore AES-GCM).
 */
object ServersStore {
    private const val FILE_NAME = "tgcall_vps_servers.json"

    @Volatile
    private var loaded = false

    private val _servers = MutableStateFlow<List<ManagedVpsServer>>(emptyList())
    val servers: StateFlow<List<ManagedVpsServer>> = _servers.asStateFlow()

    private val _activeServerId = MutableStateFlow<String?>(null)
    val activeServerId: StateFlow<String?> = _activeServerId.asStateFlow()

    @Synchronized
    fun ensureLoaded(context: Context) {
        if (loaded) return
        loaded = true
        val app = context.applicationContext
        val file = File(app.filesDir, FILE_NAME)
        if (!file.exists()) return

        runCatching {
            val secure = SecureStringStore(app)
            val root = JSONObject(file.readText())
            val active = root.optString("active_server_id", "").ifBlank { null }
            val list = mutableListOf<ManagedVpsServer>()
            val arr = root.optJSONArray("servers") ?: JSONArray()
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val accounts = mutableListOf<RemoteServerAccount>()
                o.optJSONArray("remote_accounts")?.let { rArr ->
                    for (j in 0 until rArr.length()) {
                        rArr.optJSONObject(j)?.let { accounts.add(RemoteServerAccount.fromJson(it)) }
                    }
                }
                val activeFlag: Boolean? = if (o.has("service_active") && !o.isNull("service_active")) {
                    o.optBoolean("service_active")
                } else null

                list.add(
                    ManagedVpsServer(
                        id = o.optString("id", UUID.randomUUID().toString()),
                        name = o.optString("name", ""),
                        host = o.optString("host", ""),
                        sshPort = o.optInt("ssh_port", 22).coerceIn(1, 65535),
                        sshUser = o.optString("ssh_user", "root").ifBlank { "root" },
                        sshPassword = secure.decrypt(o.optString("ssh_password_enc", "")),
                        usePrivateKey = o.optBoolean("use_private_key", false),
                        sshPrivateKey = secure.decrypt(o.optString("ssh_private_key_enc", "")),
                        sshKeyPassphrase = secure.decrypt(o.optString("ssh_key_passphrase_enc", "")),
                        serviceActive = activeFlag,
                        remoteAccounts = accounts,
                        lastSyncSummary = o.optString("last_sync_summary", "")
                    )
                )
            }
            _servers.value = list
            _activeServerId.value = active?.takeIf { id -> list.any { it.id == id } } ?: list.firstOrNull()?.id
        }.onFailure {
            AppRepository.appendLog("[СЕРВЕРЫ] Ошибка чтения списка VPS: ${it.message}")
        }
    }

    fun activeServer(context: Context): ManagedVpsServer? {
        ensureLoaded(context)
        val id = _activeServerId.value
        return _servers.value.find { it.id == id } ?: _servers.value.firstOrNull()
    }

    fun selectActiveServer(context: Context, serverId: String) {
        ensureLoaded(context)
        if (_servers.value.any { it.id == serverId }) {
            _activeServerId.value = serverId
            persist(context.applicationContext)
        }
    }

    fun upsertServer(context: Context, server: ManagedVpsServer): ManagedVpsServer {
        ensureLoaded(context)
        val normalized = server.copy(
            id = server.id.ifBlank { UUID.randomUUID().toString() },
            host = server.host.trim(),
            sshUser = server.sshUser.trim().ifBlank { "root" },
            sshPort = server.sshPort.coerceIn(1, 65535)
        )
        val cur = _servers.value.toMutableList()
        val idx = cur.indexOfFirst { it.id == normalized.id }
        if (idx >= 0) {
            cur[idx] = normalized
        } else {
            cur.add(normalized)
        }
        _servers.value = cur
        if (_activeServerId.value == null || cur.size == 1) {
            _activeServerId.value = normalized.id
        }
        persist(context.applicationContext)
        return normalized
    }

    fun deleteServer(context: Context, serverId: String) {
        ensureLoaded(context)
        val next = _servers.value.filterNot { it.id == serverId }
        _servers.value = next
        if (_activeServerId.value == serverId) {
            _activeServerId.value = next.firstOrNull()?.id
        }
        persist(context.applicationContext)
    }

    private fun persist(app: Context) {
        runCatching {
            val secure = SecureStringStore(app)
            val arr = JSONArray()
            for (s in _servers.value) {
                arr.put(
                    JSONObject().apply {
                        put("id", s.id)
                        put("name", s.name)
                        put("host", s.host)
                        put("ssh_port", s.sshPort)
                        put("ssh_user", s.sshUser)
                        put("ssh_password_enc", secure.encrypt(s.sshPassword))
                        put("use_private_key", s.usePrivateKey)
                        put("ssh_private_key_enc", secure.encrypt(s.sshPrivateKey))
                        put("ssh_key_passphrase_enc", secure.encrypt(s.sshKeyPassphrase))
                        if (s.serviceActive != null) put("service_active", s.serviceActive)
                        put("last_sync_summary", s.lastSyncSummary)
                        put("remote_accounts", JSONArray().apply {
                            s.remoteAccounts.forEach { put(it.toJson()) }
                        })
                    }
                )
            }
            val root = JSONObject().apply {
                put("active_server_id", _activeServerId.value ?: "")
                put("servers", arr)
            }
            val tmp = File(app.filesDir, "$FILE_NAME.tmp")
            val dst = File(app.filesDir, FILE_NAME)
            tmp.writeText(root.toString(2))
            tmp.renameTo(dst)
        }
    }
}

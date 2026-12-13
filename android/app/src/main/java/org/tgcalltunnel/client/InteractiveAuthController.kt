package org.tgcalltunnel.client

import android.content.Context
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AutoFixHigh
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import com.jcraft.jsch.ChannelExec
import com.jcraft.jsch.Session
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import org.json.JSONObject
import org.tgcalltunnel.client.ui.StatusColors
import org.tgcalltunnel.client.ui.summarizeProxyLink
import java.io.OutputStream
import java.security.SecureRandom

sealed class AuthTarget {
    object ClientLocal : AuthTarget()
    data class ServerSsh(val server: ManagedVpsServer) : AuthTarget()
}

sealed class AuthStage {
    object InputPhone : AuthStage()
    data class Connecting(val detail: String) : AuthStage()
    data class NeedCode(val phone: String, val codeType: String) : AuthStage()
    data class Need2FA(val phone: String, val hint: String) : AuthStage()
    data class Finalizing(val detail: String) : AuthStage()
    data class Success(val summary: String, val warning: String = "") : AuthStage()
    data class Error(val message: String, val canFallbackToLocalProxy: Boolean = false) : AuthStage()
}

/**
 * Drives interactive Telegram login (phone -> SMS/Telegram code -> optional 2FA -> privacy setup)
 * either locally via libtgcallclient.so over the active Fake-TLS MTProxy, or remotely on a VPS over SSH.
 */
class InteractiveAuthSession(
    private val appContext: Context,
    initialTarget: AuthTarget
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var job: Job? = null

    private val _target = MutableStateFlow(initialTarget)
    val target: StateFlow<AuthTarget> = _target.asStateFlow()

    private val _stage = MutableStateFlow<AuthStage>(AuthStage.InputPhone)
    val stage: StateFlow<AuthStage> = _stage.asStateFlow()

    @Volatile
    private var activeStdin: OutputStream? = null

    @Volatile
    private var activeLocalProc: Process? = null

    @Volatile
    private var activeSshChannel: ChannelExec? = null

    @Volatile
    private var activeSshSession: Session? = null

    fun switchToLocalProxyFallback() {
        closeActiveStreams()
        _target.value = AuthTarget.ClientLocal
        _stage.value = AuthStage.InputPhone
    }

    fun startAuth(
        apiId: Int,
        apiHash: String,
        phone: String,
        useMtProxy: Boolean,
        proxyLink: String,
        desiredUsername: String,
        autoUsername: Boolean
    ) {
        if (apiId <= 0 || apiHash.isBlank()) {
            _stage.value = AuthStage.Error("Введите Telegram API ID и API Hash (получите один раз на my.telegram.org).")
            return
        }
        val cleanPhone = phone.trim()
        if (cleanPhone.length < 7) {
            _stage.value = AuthStage.Error("Введите корректный номер телефона в международном формате (+7999...).")
            return
        }

        // Save global API ID & API Hash once so user never needs to re-enter them!
        AppRepository.updateConfig(appContext) { cur ->
            cur.copy(apiId = apiId, apiHash = apiHash.trim())
        }

        closeActiveStreams()
        job?.cancel()
        val currentTarget = _target.value
        job = scope.launch {
            when (currentTarget) {
                is AuthTarget.ClientLocal -> runLocalClientLogin(
                    apiId = apiId,
                    apiHash = apiHash.trim(),
                    phone = cleanPhone,
                    proxyLink = if (useMtProxy) proxyLink.trim() else "",
                    desiredUsername = desiredUsername.trim(),
                    autoUsername = autoUsername
                )
                is AuthTarget.ServerSsh -> runRemoteServerLogin(
                    server = currentTarget.server,
                    apiId = apiId,
                    apiHash = apiHash.trim(),
                    phone = cleanPhone,
                    desiredUsername = desiredUsername.trim(),
                    autoUsername = autoUsername
                )
            }
        }
    }

    fun submitCode(code: String) {
        val clean = code.trim()
        if (clean.isEmpty()) return
        scope.launch {
            runCatching {
                activeStdin?.write("CODE|$clean\n".toByteArray(Charsets.UTF_8))
                activeStdin?.flush()
                _stage.value = AuthStage.Finalizing("Проверка кода подтверждения...")
            }.onFailure {
                _stage.value = AuthStage.Error("Ошибка отправки кода: ${it.message}")
            }
        }
    }

    fun submit2FA(password: String) {
        if (password.isEmpty()) return
        scope.launch {
            runCatching {
                activeStdin?.write("PASSWORD|$password\n".toByteArray(Charsets.UTF_8))
                activeStdin?.flush()
                _stage.value = AuthStage.Finalizing("Проверка пароля 2FA и настройка приватности звонков...")
            }.onFailure {
                _stage.value = AuthStage.Error("Ошибка отправки пароля 2FA: ${it.message}")
            }
        }
    }

    fun cancelAndClose() {
        scope.launch {
            runCatching {
                activeStdin?.write("CANCEL\n".toByteArray(Charsets.UTF_8))
                activeStdin?.flush()
            }
            closeActiveStreams()
            job?.cancel()
        }
    }

    private fun closeActiveStreams() {
        runCatching { activeStdin?.close() }
        activeStdin = null
        runCatching { activeLocalProc?.destroyForcibly() }
        activeLocalProc = null
        runCatching { activeSshChannel?.disconnect() }
        activeSshChannel = null
        runCatching { activeSshSession?.disconnect() }
        activeSshSession = null
    }

    private fun runLocalClientLogin(
        apiId: Int,
        apiHash: String,
        phone: String,
        proxyLink: String,
        desiredUsername: String,
        autoUsername: Boolean
    ) {
        try {
            val viaText = if (proxyLink.isNotBlank()) "через MTProxy (${summarizeProxyLink(proxyLink)})" else "напрямую"
            _stage.value = AuthStage.Connecting("Подключение к Telegram $viaText...")

            val bin = TunnelController.resolveNativeBinary(appContext)
            val cmd = mutableListOf(
                bin.absolutePath,
                "-auth-interactive",
                "-role", "client",
                "-api-id", apiId.toString(),
                "-api-hash", apiHash,
                "-phone", phone
            )
            if (proxyLink.isNotBlank()) {
                cmd.add("-proxy")
                cmd.add(proxyLink)
            }
            if (desiredUsername.isNotBlank()) {
                cmd.add("-set-username")
                cmd.add(desiredUsername)
            }
            if (autoUsername) {
                cmd.add("-auto-username")
            }

            val proc = ProcessBuilder(cmd)
                .directory(appContext.cacheDir)
                .redirectErrorStream(true)
                .start()

            activeLocalProc = proc
            activeStdin = proc.outputStream

            proc.inputStream.bufferedReader(Charsets.UTF_8).use { reader ->
                var line = reader.readLine()
                while (line != null) {
                    handleAuthEventLine(line, onOk = { okPayload ->
                        val sessObj = okPayload.optJSONObject("session")
                            ?: error("Ответ OK не содержит JSON сессии")
                        val item = AppRepository.upsertClientSessionJson(appContext, sessObj, markHealthy = true)
                            ?: error("Не удалось сохранить клиентскую сессию")
                        val warn = okPayload.optString("username_warning", "")
                        val uDisp = if (item.username.isNotBlank()) "@${item.username}" else "id:${item.userId}"
                        AppRepository.appendLog("[АККАУНТЫ] ✅ Вход выполнен: $uDisp (DC${item.dcId}), приватность звонков настроена")
                        _stage.value = AuthStage.Success(
                            summary = "Клиентский аккаунт добавлен!\n$uDisp · DC${item.dcId} · user_id=${item.userId}\nПриватность звонков: Everybody / P2P: Nobody",
                            warning = warn
                        )
                    })
                    line = reader.readLine()
                }
            }
            proc.waitFor()
            if (_stage.value is AuthStage.Connecting || _stage.value is AuthStage.Finalizing) {
                _stage.value = AuthStage.Error("Процесс авторизации завершился без ответа. Проверьте доступность MTProxy.")
            }
        } catch (e: Exception) {
            _stage.value = AuthStage.Error("Ошибка локального входа: ${e.message}")
        } finally {
            closeActiveStreams()
        }
    }

    private fun runRemoteServerLogin(
        server: ManagedVpsServer,
        apiId: Int,
        apiHash: String,
        phone: String,
        desiredUsername: String,
        autoUsername: Boolean
    ) {
        var sshSession: Session? = null
        try {
            _stage.value = AuthStage.Connecting("Подключение по SSH к VPS ${server.host}...")
            sshSession = try {
                DeployManager.openSshSession(server)
            } catch (e: Exception) {
                val blocked = DeployManager.isLikelyNetworkBlocked(e)
                _stage.value = AuthStage.Error(
                    message = DeployManager.explainSshException(server.host, server.sshPort, e),
                    canFallbackToLocalProxy = blocked
                )
                return
            }
            activeSshSession = sshSession

            // Check that tgcall-server exists on VPS
            val preCheck = sshSession.openChannel("exec") as ChannelExec
            preCheck.setCommand("test -x /usr/local/bin/tgcall-server && echo READY || echo MISSING")
            val preOut = preCheck.inputStream.bufferedReader().also { preCheck.connect(10000) }.readText()
            preCheck.disconnect()
            if (!preOut.contains("READY")) {
                _stage.value = AuthStage.Error("На VPS ${server.host} ещё не установлен сервер! Сначала нажмите «Установить / Обновить сервер».")
                return
            }

            _stage.value = AuthStage.Connecting("Отправка запроса кода подтверждения с VPS ${server.host}...")

            val args = buildString {
                append("/usr/local/bin/tgcall-server auth -json-interactive -role server -config /etc/tgcalltunnel/server.json ")
                append("-api-id ").append(apiId).append(' ')
                append("-api-hash ").append(DeployManager.shellQuote(apiHash)).append(' ')
                append("-phone ").append(DeployManager.shellQuote(phone)).append(' ')
                if (desiredUsername.isNotBlank()) {
                    append("-set-username ").append(DeployManager.shellQuote(desiredUsername)).append(' ')
                }
                if (autoUsername) {
                    append("-auto-username ")
                }
            }
            val wrappedCmd = DeployManager.wrapRootCommand(server, args)
            val channel = sshSession.openChannel("exec") as ChannelExec
            channel.setCommand(wrappedCmd)
            val stdin = channel.outputStream
            val stdout = channel.inputStream
            val stderr = channel.errStream
            channel.connect(15000)

            activeSshChannel = channel
            activeStdin = stdin

            if (wrappedCmd.contains("sudo -S") && server.sshPassword.isNotEmpty()) {
                stdin.write("${server.sshPassword}\n".toByteArray(Charsets.UTF_8))
                stdin.flush()
            }

            var gotOkPayload: JSONObject? = null
            val stderrCollector = StringBuilder()

            val errThread = Thread {
                runCatching {
                    stderr.bufferedReader(Charsets.UTF_8).use { er ->
                        var errLine = er.readLine()
                        while (errLine != null) {
                            if (errLine.isNotBlank()) {
                                synchronized(stderrCollector) {
                                    stderrCollector.appendLine(errLine)
                                }
                                AppRepository.appendLog("[VPS AUTH ERR] $errLine")
                            }
                            errLine = er.readLine()
                        }
                    }
                }
            }.apply {
                isDaemon = true
                start()
            }

            stdout.bufferedReader(Charsets.UTF_8).use { reader ->
                var line = reader.readLine()
                while (line != null) {
                    handleAuthEventLine(line, onOk = { okObj ->
                        gotOkPayload = okObj
                    })
                    line = reader.readLine()
                }
            }
            runCatching { errThread.join(2000) }
            runCatching { channel.disconnect() }

            val okObj = gotOkPayload
            if (okObj != null) {
                _stage.value = AuthStage.Finalizing("Перезапуск tgcall-server и синхронизация пиров с VPS...")
                // Restart tgcall-server & sync PSK + server_peers right on the same SSH session!
                val restartCh = sshSession.openChannel("exec") as ChannelExec
                val restartCmd = DeployManager.wrapRootCommand(server, "systemctl restart tgcall-server && sleep 1")
                restartCh.setCommand(restartCmd)
                val rStdin = restartCh.outputStream
                restartCh.connect(15000)
                if (restartCmd.contains("sudo -S") && server.sshPassword.isNotEmpty()) {
                    rStdin.write("${server.sshPassword}\n".toByteArray(Charsets.UTF_8))
                    rStdin.flush()
                }
                runCatching { restartCh.inputStream.bufferedReader().readText() }
                restartCh.disconnect()

                val synced = DeployManager.queryAndApplyStatusWithSession(appContext, sshSession, server)
                ServersStore.selectActiveServer(appContext, server.id)

                val sessObj = okObj.optJSONObject("session")
                val uid = sessObj?.optLong("user_id", 0L) ?: 0L
                val dc = sessObj?.optInt("dc_id", 0) ?: 0
                val uname = sessObj?.optString("username", "").orEmpty()
                val warn = okObj.optString("username_warning", "")
                val uDisp = if (uname.isNotBlank()) "@$uname" else "id:$uid"

                AppRepository.appendLog("[СЕРВЕРЫ] ✅ Серверный аккаунт $uDisp (DC$dc) добавлен на ${server.host}, сервис перезапущен")
                _stage.value = AuthStage.Success(
                    summary = "Серверный аккаунт добавлен на VPS ${server.host}!\n" +
                        "$uDisp · DC$dc · user_id=$uid\n" +
                        "Сервис tgcall-server перезапущен · синхронизировано пиров: ${synced.serverPeers.size}",
                    warning = if (uname.isBlank() && warn.isBlank()) {
                        "У аккаунта нет @username — рекомендуется задать @username, чтобы любые клиентские аккаунты могли ему звонить."
                    } else warn
                )
            } else if (_stage.value !is AuthStage.Error) {
                val errDetails = synchronized(stderrCollector) { stderrCollector.toString().trim().take(360) }
                _stage.value = AuthStage.Error(
                    "Не удалось завершить вход на VPS. ${errDetails.ifBlank { "Проверьте API ID / Hash и номер." }}"
                )
            }
        } catch (e: Exception) {
            _stage.value = AuthStage.Error("Ошибка SSH-авторизации: ${e.message}")
        } finally {
            closeActiveStreams()
        }
    }

    private fun handleAuthEventLine(rawLine: String, onOk: (JSONObject) -> Unit) {
        val line = rawLine.trim()
        if (!line.startsWith("AUTH_EVENT|")) {
            if (line.isNotBlank()) {
                AppRepository.appendLog("[AUTH] $line")
            }
            return
        }
        val parts = line.split("|", limit = 3)
        if (parts.size < 3) return
        val kind = parts[1]
        val obj = runCatching { JSONObject(parts[2]) }.getOrNull() ?: JSONObject()

        when (kind) {
            "CONNECTING" -> {
                val proxy = obj.optString("proxy", "direct")
                _stage.value = AuthStage.Connecting("Связь с DC Telegram ($proxy)...")
            }
            "NEED_CODE" -> {
                _stage.value = AuthStage.NeedCode(
                    phone = obj.optString("phone", ""),
                    codeType = obj.optString("code_type", "Telegram / SMS")
                )
            }
            "NEED_2FA" -> {
                _stage.value = AuthStage.Need2FA(
                    phone = obj.optString("phone", ""),
                    hint = obj.optString("hint", "")
                )
            }
            "OK" -> onOk(obj)
            "ERROR" -> {
                val code = obj.optString("code", "ERROR")
                val msg = obj.optString("message", "Неизвестная ошибка")
                _stage.value = AuthStage.Error("$code: $msg")
            }
        }
    }
}

private fun randomServerUsername(): String {
    val bytes = ByteArray(3)
    SecureRandom().nextBytes(bytes)
    val hex = bytes.joinToString("") { "%02x".format(it.toInt() and 0xff) }
    return "tgsrv_$hex"
}

@Composable
fun InteractiveTelegramLoginDialog(
    initialTarget: AuthTarget,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val config by AppRepository.config.collectAsState()

    val authSession = remember(initialTarget) {
        InteractiveAuthSession(context.applicationContext, initialTarget)
    }
    DisposableEffect(authSession) {
        onDispose { authSession.cancelAndClose() }
    }

    val currentTarget by authSession.target.collectAsState()
    val stage by authSession.stage.collectAsState()

    val isServerTarget = currentTarget is AuthTarget.ServerSsh
    val activeProxy = config.primaryProxyOrEmpty()

    var apiIdText by remember(config.apiId) {
        mutableStateOf(if (config.apiId > 0) config.apiId.toString() else "")
    }
    var apiHashText by remember(config.apiHash) { mutableStateOf(config.apiHash) }
    var showApiHash by remember { mutableStateOf(false) }

    var phoneText by remember { mutableStateOf("+") }
    var usernameText by remember { mutableStateOf("") }
    var autoGenUsername by remember { mutableStateOf(isServerTarget) }
    var useMtProxy by remember(activeProxy) { mutableStateOf(activeProxy.isNotBlank()) }

    var codeText by remember { mutableStateOf("") }
    var password2faText by remember { mutableStateOf("") }
    var show2fa by remember { mutableStateOf(false) }

    val titleText = when (val t = currentTarget) {
        is AuthTarget.ClientLocal -> "Вход в клиентский аккаунт"
        is AuthTarget.ServerSsh -> "Вход на VPS (${t.server.displayTitle})"
    }

    AlertDialog(
        onDismissRequest = {
            if (stage is AuthStage.Success || stage is AuthStage.InputPhone || stage is AuthStage.Error) {
                authSession.cancelAndClose()
                onDismiss()
            }
        },
        title = { Text(titleText, fontWeight = FontWeight.Bold) },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                when (val s = stage) {
                    is AuthStage.InputPhone -> {
                        if (config.apiId <= 0 || config.apiHash.isBlank()) {
                            Text(
                                "Укажите Telegram API ID и API Hash (один раз с my.telegram.org — сохранятся для всех аккаунтов):",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            OutlinedTextField(
                                value = apiIdText,
                                onValueChange = { apiIdText = it.filter(Char::isDigit) },
                                label = { Text("Telegram API ID") },
                                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                            OutlinedTextField(
                                value = apiHashText,
                                onValueChange = { apiHashText = it.trim() },
                                label = { Text("Telegram API Hash") },
                                singleLine = true,
                                visualTransformation = if (showApiHash) VisualTransformation.None else PasswordVisualTransformation(),
                                trailingIcon = {
                                    IconButton(onClick = { showApiHash = !showApiHash }) {
                                        Icon(
                                            if (showApiHash) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                                            contentDescription = null
                                        )
                                    }
                                },
                                modifier = Modifier.fillMaxWidth()
                            )
                        }

                        OutlinedTextField(
                            value = phoneText,
                            onValueChange = { phoneText = it },
                            label = { Text("Номер телефона (+7999...)") },
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Phone),
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )

                        if (isServerTarget) {
                            Text(
                                "Серверному аккаунту нужен @username, чтобы любые клиентские аккаунты могли ему звонить:",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                            OutlinedTextField(
                                value = usernameText,
                                onValueChange = { usernameText = it.trim().removePrefix("@") },
                                label = { Text("@username (опционально)") },
                                placeholder = { Text("Оставьте пустым для автогенерации") },
                                singleLine = true,
                                trailingIcon = {
                                    IconButton(onClick = { usernameText = randomServerUsername() }) {
                                        Icon(Icons.Default.AutoFixHigh, contentDescription = "Сгенерировать")
                                    }
                                },
                                modifier = Modifier.fillMaxWidth()
                            )
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier.clickable { autoGenUsername = !autoGenUsername }
                            ) {
                                Checkbox(checked = autoGenUsername, onCheckedChange = { autoGenUsername = it })
                                Text(
                                    "Автоматически создать @username, если у аккаунта его нет",
                                    style = MaterialTheme.typography.bodySmall
                                )
                            }
                        } else {
                            // Client login: Use whitelist Fake-TLS MTProxy!
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable(enabled = activeProxy.isNotBlank()) { useMtProxy = !useMtProxy }
                            ) {
                                Checkbox(
                                    checked = useMtProxy && activeProxy.isNotBlank(),
                                    enabled = activeProxy.isNotBlank(),
                                    onCheckedChange = { useMtProxy = it }
                                )
                                Column {
                                    Text(
                                        "Использовать MTProxy при входе",
                                        style = MaterialTheme.typography.bodyMedium,
                                        fontWeight = FontWeight.Medium
                                    )
                                    Text(
                                        text = if (activeProxy.isNotBlank()) summarizeProxyLink(activeProxy) else "Нет добавленных прокси (прямое подключение)",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                            }
                        }
                    }

                    is AuthStage.Connecting -> {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            CircularProgressIndicator(modifier = Modifier.size(26.dp), strokeWidth = 2.5.dp)
                            Text(s.detail, style = MaterialTheme.typography.bodyMedium)
                        }
                    }

                    is AuthStage.NeedCode -> {
                        Text(
                            "Код отправлен на ${s.phone} (${s.codeType}). Введите код подтверждения:",
                            style = MaterialTheme.typography.bodyMedium
                        )
                        OutlinedTextField(
                            value = codeText,
                            onValueChange = { codeText = it.filter { c -> c.isDigit() || c == '-' } },
                            label = { Text("Код из Telegram / SMS") },
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }

                    is AuthStage.Need2FA -> {
                        Text(
                            text = buildString {
                                append("На аккаунте ${s.phone} включён облачный пароль 2FA.")
                                if (s.hint.isNotBlank()) append("\nПодсказка: ${s.hint}")
                            },
                            style = MaterialTheme.typography.bodyMedium
                        )
                        OutlinedTextField(
                            value = password2faText,
                            onValueChange = { password2faText = it },
                            label = { Text("Облачный пароль 2FA") },
                            singleLine = true,
                            visualTransformation = if (show2fa) VisualTransformation.None else PasswordVisualTransformation(),
                            trailingIcon = {
                                IconButton(onClick = { show2fa = !show2fa }) {
                                    Icon(
                                        if (show2fa) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                                        contentDescription = null
                                    )
                                }
                            },
                            modifier = Modifier.fillMaxWidth()
                        )
                    }

                    is AuthStage.Finalizing -> {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp)
                        ) {
                            CircularProgressIndicator(modifier = Modifier.size(26.dp), strokeWidth = 2.5.dp)
                            Text(s.detail, style = MaterialTheme.typography.bodyMedium)
                        }
                    }

                    is AuthStage.Success -> {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Default.CheckCircle, contentDescription = null, tint = StatusColors.Connected)
                            Spacer(Modifier.width(8.dp))
                            Text("Авторизация успешна!", fontWeight = FontWeight.Bold, color = StatusColors.Connected)
                        }
                        Text(s.summary, style = MaterialTheme.typography.bodyMedium)
                        if (s.warning.isNotBlank()) {
                            Spacer(Modifier.height(4.dp))
                            Text(
                                "⚠️ ${s.warning}",
                                style = MaterialTheme.typography.bodySmall,
                                color = StatusColors.FloodWait
                            )
                        }
                    }

                    is AuthStage.Error -> {
                        Text(
                            s.message,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.error
                        )
                        if (s.canFallbackToLocalProxy && activeProxy.isNotBlank()) {
                            Spacer(Modifier.height(8.dp))
                            FilledTonalButton(
                                onClick = {
                                    autoGenUsername = true
                                    authSession.switchToLocalProxyFallback()
                                },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text("Войти локально через MTProxy (выгрузить на VPS позже)")
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            when (stage) {
                is AuthStage.InputPhone -> {
                    Button(
                        onClick = {
                            val id = apiIdText.toIntOrNull() ?: config.apiId
                            val hash = apiHashText.ifBlank { config.apiHash }
                            authSession.startAuth(
                                apiId = id,
                                apiHash = hash,
                                phone = phoneText,
                                useMtProxy = useMtProxy && activeProxy.isNotBlank(),
                                proxyLink = activeProxy,
                                desiredUsername = usernameText,
                                autoUsername = autoGenUsername
                            )
                        }
                    ) {
                        Text("Получить код")
                    }
                }
                is AuthStage.NeedCode -> {
                    Button(
                        enabled = codeText.isNotBlank(),
                        onClick = { authSession.submitCode(codeText) }
                    ) {
                        Text("Подтвердить код")
                    }
                }
                is AuthStage.Need2FA -> {
                    Button(
                        enabled = password2faText.isNotEmpty(),
                        onClick = { authSession.submit2FA(password2faText) }
                    ) {
                        Text("Войти")
                    }
                }
                is AuthStage.Success -> {
                    Button(onClick = onDismiss) { Text("Готово") }
                }
                is AuthStage.Error -> {
                    Button(
                        onClick = {
                            codeText = ""
                            password2faText = ""
                            val id = apiIdText.toIntOrNull() ?: config.apiId
                            val hash = apiHashText.ifBlank { config.apiHash }
                            authSession.startAuth(
                                apiId = id,
                                apiHash = hash,
                                phone = phoneText,
                                useMtProxy = useMtProxy && activeProxy.isNotBlank(),
                                proxyLink = activeProxy,
                                desiredUsername = usernameText,
                                autoUsername = autoGenUsername
                            )
                        }
                    ) {
                        Text("Повторить")
                    }
                }
                else -> {}
            }
        },
        dismissButton = {
            if (stage !is AuthStage.Success) {
                TextButton(
                    onClick = {
                        authSession.cancelAndClose()
                        onDismiss()
                    }
                ) {
                    Text("Отмена")
                }
            }
        }
    )
}

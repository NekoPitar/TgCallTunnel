package org.tgcalltunnel.client.ui

import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Apps
import androidx.compose.material.icons.filled.CloudUpload
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.FileOpen
import androidx.compose.material.icons.filled.GroupAdd
import androidx.compose.material.icons.filled.PersonAdd
import androidx.compose.material.icons.filled.Share
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.FileProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.tgcalltunnel.client.AppRepository
import org.tgcalltunnel.client.AuthTarget
import org.tgcalltunnel.client.DeployManager
import org.tgcalltunnel.client.InteractiveTelegramLoginDialog
import org.tgcalltunnel.client.ServerPeerItem
import org.tgcalltunnel.client.ServersStore
import org.tgcalltunnel.client.TunnelController
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun AccountsConfigScreen() {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val scope = rememberCoroutineScope()

    LaunchedEffect(Unit) {
        ServersStore.ensureLoaded(context)
    }

    val config by AppRepository.config.collectAsState()
    val sessionChecks by AppRepository.sessionChecks.collectAsState()
    val checkingSessions by AppRepository.checkingSessions.collectAsState()
    val syncingContacts by AppRepository.syncingContacts.collectAsState()
    val servers by ServersStore.servers.collectAsState()
    val activeServerId by ServersStore.activeServerId.collectAsState()
    val activeVps = servers.find { it.id == activeServerId } ?: servers.firstOrNull()
    val busyDeployAction by DeployManager.busyAction.collectAsState()

    var showClientLoginDialog by remember { mutableStateOf(false) }
    var showApiHash by remember { mutableStateOf(false) }
    var showPsk by remember { mutableStateOf(false) }
    var showAddServerDialog by remember { mutableStateOf(false) }
    var showPasteBundleDialog by remember { mutableStateOf(false) }
    var showSplitTunnelDialog by remember { mutableStateOf(false) }
    var vpsUploadError by remember { mutableStateOf<String?>(null) }

    // Editable mirrors so typing doesn't jump cursor
    var apiIdText by remember(config.apiId) {
        mutableStateOf(if (config.apiId > 0) config.apiId.toString() else "")
    }
    var apiHashText by remember(config.apiHash) { mutableStateOf(config.apiHash) }
    var pskText by remember(config.psk) { mutableStateOf(config.psk) }
    var activePairsText by remember(config.activePairs) { mutableStateOf(config.activePairs.toString()) }
    var batchMsText by remember(config.batchIntervalMs) { mutableStateOf(config.batchIntervalMs.toString()) }
    var maxPpsText by remember(config.maxPps) { mutableStateOf(config.maxPps.toString()) }
    var maxChunkText by remember(config.maxChunkBytes) { mutableStateOf(config.maxChunkBytes.toString()) }
    var hybridKbText by remember(config.hybridThresholdKb) { mutableStateOf(config.hybridThresholdKb.toString()) }
    var dnsText by remember(config.dnsCsv) { mutableStateOf(config.dnsCsv) }
    var socksPortText by remember(config.localSocksPort) { mutableStateOf(config.localSocksPort.toString()) }

    val bundlePicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            scope.launch {
                val bytes = withContext(Dispatchers.IO) {
                    context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                }
                if (bytes != null) {
                    AppRepository.importBundleBytes(context, bytes)
                        .onSuccess { msg -> Toast.makeText(context, msg, Toast.LENGTH_LONG).show() }
                        .onFailure { e -> Toast.makeText(context, "Ошибка: ${e.message}", Toast.LENGTH_LONG).show() }
                }
            }
        }
    }

    val sessionsPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            scope.launch {
                val bytes = withContext(Dispatchers.IO) {
                    context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                }
                if (bytes != null) {
                    TunnelController.importClientSessionsSmart(context, bytes, "imported")
                        .onSuccess { n -> Toast.makeText(context, "Импортировано сессий: $n", Toast.LENGTH_LONG).show() }
                        .onFailure { e -> Toast.makeText(context, "Ошибка: ${e.message}", Toast.LENGTH_LONG).show() }
                }
            }
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // 1. Global Saved Telegram API ID & API Hash (my.telegram.org)
        item {
            ElevatedCard(
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        "Telegram API (my.telegram.org)",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )
                    Text(
                        "Введите API ID и API Hash один раз (раздел API development tools на my.telegram.org) — они сохраняются зашифрованно и используются при входе во все клиентские и серверные аккаунты.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        OutlinedTextField(
                            value = apiIdText,
                            onValueChange = { v ->
                                val clean = v.filter(Char::isDigit).take(10)
                                apiIdText = clean
                                AppRepository.updateConfig(context) { it.copy(apiId = clean.toIntOrNull() ?: 0) }
                            },
                            label = { Text("API ID") },
                            placeholder = { Text("12345678") },
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedTextField(
                            value = apiHashText,
                            onValueChange = { v ->
                                apiHashText = v.trim()
                                AppRepository.updateConfig(context) { it.copy(apiHash = apiHashText) }
                            },
                            label = { Text("API Hash") },
                            placeholder = { Text("0123456789abcdef...") },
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
                            modifier = Modifier.weight(1.5f)
                        )
                    }
                }
            }
        }

        // 2. Client Telegram Accounts (Interactive Login via Whitelist MTProxy + Health Check + Batch Import)
        item {
            ElevatedCard(
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            "Клиентские аккаунты (${config.clientSessions.size})",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold
                        )
                        if (config.clientSessions.isNotEmpty()) {
                            TextButton(
                                onClick = {
                                    AppRepository.updateConfig(context) { it.copy(clientSessions = emptyList()) }
                                }
                            ) {
                                Text("Очистить", color = MaterialTheme.colorScheme.error)
                            }
                        }
                    }

                    val primaryProxy = config.primaryProxyOrEmpty()
                    Text(
                        text = if (primaryProxy.isNotBlank()) {
                            "Вход и проверка выполняются напрямую с телефона через выбранный MTProxy (${summarizeProxyLink(primaryProxy)}) — работает даже под белым списком!"
                        } else {
                            "Войдите в Telegram-аккаунты, которые будут звонить на ваш VPS. Добавьте MTProxy во вкладке «Прокси», если сеть под белым списком."
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    Button(
                        onClick = { showClientLoginDialog = true },
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp)
                    ) {
                        Icon(Icons.Default.PersonAdd, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text("+ Войти по номеру телефона", fontWeight = FontWeight.SemiBold)
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        FilledTonalButton(
                            onClick = { TunnelController.checkAllClientSessions(context) },
                            enabled = !checkingSessions && config.clientSessions.isNotEmpty(),
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            if (checkingSessions) {
                                CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                            } else {
                                Icon(Icons.Default.VerifiedUser, contentDescription = null, modifier = Modifier.size(18.dp))
                            }
                            Spacer(Modifier.width(6.dp))
                            Text(if (checkingSessions) "Проверка..." else "Проверить сессии", maxLines = 1)
                        }

                        FilledTonalButton(
                            onClick = { sessionsPicker.launch(arrayOf("*/*")) },
                            shape = RoundedCornerShape(12.dp),
                            modifier = Modifier.weight(1f)
                        ) {
                            Text("Импорт JSON/ZIP", maxLines = 1)
                        }

                        OutlinedButton(
                            onClick = { showPasteBundleDialog = true },
                            shape = RoundedCornerShape(12.dp)
                        ) {
                            Icon(Icons.Default.ContentPaste, contentDescription = "Вставить")
                        }
                    }

                    FilledTonalButton(
                        onClick = {
                            scope.launch {
                                DeployManager.syncAllMutualContacts(context, activeVps)
                                    .onSuccess { msg ->
                                        Toast.makeText(context, msg, Toast.LENGTH_LONG).show()
                                    }
                                    .onFailure { e -> vpsUploadError = e.message }
                            }
                        },
                        enabled = !syncingContacts && busyDeployAction == null &&
                            (config.clientSessions.isNotEmpty() || config.serverPeers.isNotEmpty()),
                        shape = RoundedCornerShape(12.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        if (syncingContacts) {
                            CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                        } else {
                            Icon(Icons.Default.GroupAdd, contentDescription = null, modifier = Modifier.size(18.dp))
                        }
                        Spacer(Modifier.width(8.dp))
                        Text(
                            if (syncingContacts) "Добавление взаимных контактов..."
                            else "Подружить все аккаунты (взаимные контакты)",
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }

                    if (config.clientSessions.isEmpty()) {
                        Text(
                            "Нет добавленных клиентских аккаунтов. Нажмите «+ Войти по номеру телефона» или импортируйте JSON / ZIP / Telethon StringSession.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else {
                        HorizontalDivider()
                        config.clientSessions.forEach { sess ->
                            val health = sessionChecks[sess.id]
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 4.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    val label = when {
                                        sess.username.isNotBlank() -> "@${sess.username}"
                                        sess.phone.isNotBlank() -> "+${sess.phone.removePrefix("+")}"
                                        else -> sess.name
                                    }
                                    Text(
                                        text = "$label · DC${sess.dcId.takeIf { it > 0 } ?: "?"}",
                                        style = MaterialTheme.typography.bodyMedium,
                                        fontWeight = FontWeight.SemiBold
                                    )
                                    val meta = buildString {
                                        if (sess.userId != 0L) append("user_id=${sess.userId}") else append("MTProto-сессия")
                                        if (sess.phone.isNotBlank() && sess.username.isNotBlank()) {
                                            append(" · +${sess.phone.removePrefix("+")}")
                                        }
                                    }
                                    Text(
                                        text = meta,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                    if (health != null) {
                                        val (hText, hColor) = when {
                                            health.ok -> "✅ Сессия активна · звонки разрешены" to StatusColors.Connected
                                            health.status == "flood_wait" -> "⏳ FLOOD_WAIT (${health.floodWaitSec} сек)" to StatusColors.FloodWait
                                            health.status == "dead" -> "❌ Недействительна / бан: ${health.error.take(60)}" to StatusColors.Dead
                                            else -> "⚠️ Ошибка проверки: ${health.error.take(60)}" to StatusColors.FloodWait
                                        }
                                        Text(
                                            text = hText,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = hColor,
                                            fontWeight = FontWeight.Medium
                                        )
                                    }
                                }

                                if (activeVps != null) {
                                    IconButton(
                                        enabled = busyDeployAction == null,
                                        onClick = {
                                            scope.launch {
                                                val raw = sess.rawJson.toByteArray(Charsets.UTF_8)
                                                DeployManager.uploadServerSessionsBytes(context, activeVps, raw, ".json")
                                                    .onSuccess { st ->
                                                        Toast.makeText(
                                                            context,
                                                            "Сессия выгружена на VPS ${activeVps.displayTitle} (пиров: ${st.serverPeers.size})",
                                                            Toast.LENGTH_LONG
                                                        ).show()
                                                    }
                                                    .onFailure { e -> vpsUploadError = e.message }
                                            }
                                        }
                                    ) {
                                        Icon(
                                            Icons.Default.CloudUpload,
                                            contentDescription = "Выгрузить сессию на VPS",
                                            tint = MaterialTheme.colorScheme.primary
                                        )
                                    }
                                }

                                IconButton(
                                    onClick = {
                                        AppRepository.updateConfig(context) { cur ->
                                            cur.copy(clientSessions = cur.clientSessions.filterNot { it.id == sess.id })
                                        }
                                    }
                                ) {
                                    Icon(Icons.Default.Delete, contentDescription = "Удалить", tint = MaterialTheme.colorScheme.error)
                                }
                            }
                        }
                    }
                }
            }
        }

        // 3. Server PSK & Server Peers List (Auto-synced from Servers tab + manual fallback)
        item {
            ElevatedCard(
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            "Серверные пиры и PSK (${config.serverPeers.size})",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold
                        )
                        Row {
                            IconButton(onClick = { bundlePicker.launch(arrayOf("*/*")) }) {
                                Icon(Icons.Default.FileOpen, contentDescription = "Импорт бандла")
                            }
                            TextButton(onClick = { showAddServerDialog = true }) {
                                Icon(Icons.Default.Add, contentDescription = null)
                                Spacer(Modifier.width(4.dp))
                                Text("Пир")
                            }
                        }
                    }

                    Text(
                        "Подтягиваются автоматически из вкладки «Серверы» после установки VPS и входа в серверные аккаунты (либо импортируются из client-bundle.zip).",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    OutlinedTextField(
                        value = pskText,
                        onValueChange = { v ->
                            pskText = v.trim()
                            AppRepository.updateConfig(context) { it.copy(psk = pskText) }
                        },
                        label = { Text("PSK-ключ сервера (ChaCha20-Poly1305 HKDF)") },
                        singleLine = true,
                        visualTransformation = if (showPsk) VisualTransformation.None else PasswordVisualTransformation(),
                        trailingIcon = {
                            IconButton(onClick = { showPsk = !showPsk }) {
                                Icon(
                                    if (showPsk) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                                    contentDescription = null
                                )
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    )

                    if (config.serverPeers.isEmpty()) {
                        Text(
                            "Серверные аккаунты ещё не синхронизированы. Откройте вкладку «Серверы» → «+ Войти в серверный аккаунт».",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else {
                        config.serverPeers.forEach { peer ->
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    val uLabel = if (peer.username.isNotBlank()) "@${peer.username}" else "id:${peer.userId}"
                                    Text(
                                        text = "$uLabel · DC${peer.dcId.takeIf { it > 0 } ?: "?"}",
                                        style = MaterialTheme.typography.bodyMedium,
                                        fontWeight = FontWeight.Medium
                                    )
                                    Text(
                                        text = "user_id=${peer.userId}",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )
                                }
                                IconButton(
                                    onClick = {
                                        AppRepository.updateConfig(context) { cur ->
                                            cur.copy(serverPeers = cur.serverPeers.filterNot { it == peer })
                                        }
                                    }
                                ) {
                                    Icon(Icons.Default.Delete, contentDescription = null, tint = MaterialTheme.colorScheme.error)
                                }
                            }
                        }
                    }
                }
            }
        }

        // 4. Pool, Batching, Rate-Limit & Hybrid File Downlink Tuning
        item {
            ElevatedCard(
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        "Параметры пула и транспорта",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilterChip(
                            selected = config.maxPps == 16.0 && config.maxChunkBytes == 12288 && config.batchIntervalMs == 12,
                            onClick = {
                                AppRepository.updateConfig(context) {
                                    it.copy(
                                        batchIntervalMs = 12,
                                        maxChunkBytes = 12288,
                                        maxPps = 16.0,
                                        maxInflight = if (it.callMode == "video") 5 else 4
                                    )
                                }
                            },
                            label = { Text("Баланс") }
                        )
                        FilterChip(
                            selected = config.maxPps >= 20.0 && config.maxChunkBytes >= 16384,
                            onClick = {
                                AppRepository.updateConfig(context) {
                                    it.copy(
                                        batchIntervalMs = 8,
                                        maxChunkBytes = 16384,
                                        maxPps = 22.0,
                                        maxInflight = 6
                                    )
                                }
                            },
                            label = { Text("Максимум") }
                        )
                        FilterChip(
                            selected = config.maxPps <= 10.0 && config.maxChunkBytes <= 8192,
                            onClick = {
                                AppRepository.updateConfig(context) {
                                    it.copy(
                                        batchIntervalMs = 20,
                                        maxChunkBytes = 8192,
                                        maxPps = 10.0,
                                        maxInflight = 2
                                    )
                                }
                            },
                            label = { Text("Щадящий") }
                        )
                    }
                    Text(
                        "Параметры скорости и гибридного режима автоматически синхронизируются с VPS при подключении.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        OutlinedTextField(
                            value = activePairsText,
                            onValueChange = { v ->
                                activePairsText = v
                                v.toIntOrNull()?.takeIf { it in 1..64 }?.let { n ->
                                    AppRepository.updateConfig(context) { it.copy(activePairs = n) }
                                }
                            },
                            label = { Text("Активных пар") },
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedTextField(
                            value = batchMsText,
                            onValueChange = { v ->
                                batchMsText = v
                                v.toIntOrNull()?.takeIf { it in 2..200 }?.let { ms ->
                                    AppRepository.updateConfig(context) { it.copy(batchIntervalMs = ms) }
                                }
                            },
                            label = { Text("Батчинг (мс)") },
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        OutlinedTextField(
                            value = maxPpsText,
                            onValueChange = { v ->
                                maxPpsText = v
                                v.toDoubleOrNull()?.takeIf { it in 1.0..100.0 }?.let { pps ->
                                    AppRepository.updateConfig(context) { it.copy(maxPps = pps) }
                                }
                            },
                            label = { Text("Лимит PPS / пара") },
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Decimal),
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                        OutlinedTextField(
                            value = maxChunkText,
                            onValueChange = { v ->
                                maxChunkText = v
                                v.toIntOrNull()?.takeIf { it in 512..32768 }?.let { sz ->
                                    AppRepository.updateConfig(context) { it.copy(maxChunkBytes = sz) }
                                }
                            },
                            label = { Text("Max Chunk (Б)") },
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                    }

                    var maxInflightText by remember(config.maxInflight) { mutableStateOf(config.maxInflight.toString()) }
                    OutlinedTextField(
                        value = maxInflightText,
                        onValueChange = { v ->
                            maxInflightText = v
                            v.toIntOrNull()?.takeIf { it in 1..8 }?.let { inf ->
                                AppRepository.updateConfig(context) { it.copy(maxInflight = inf) }
                            }
                        },
                        label = { Text("Параллельных RPC (In-flight, 1–8)") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )

                    // Hybrid File Downlink Accelerator toggle
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                "Гибридный файловый режим (downlink)",
                                style = MaterialTheme.typography.bodyMedium,
                                fontWeight = FontWeight.Medium
                            )
                            Text(
                                "Крупные ответы с VPS идут через upload.saveFilePart → upload.getFile сквозь тот же MTProxy",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(
                            checked = config.hybridFileDownlink,
                            onCheckedChange = { enabled ->
                                AppRepository.updateConfig(context) { it.copy(hybridFileDownlink = enabled) }
                            }
                        )
                    }

                    if (config.hybridFileDownlink) {
                        OutlinedTextField(
                            value = hybridKbText,
                            onValueChange = { v ->
                                hybridKbText = v
                                v.toIntOrNull()?.takeIf { it in 16..2048 }?.let { kb ->
                                    AppRepository.updateConfig(context) { it.copy(hybridThresholdKb = kb) }
                                }
                            },
                            label = { Text("Порог гибридного блока (КБ)") },
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                }
            }
        }

        // 5. Network, DNS & Split-Tunneling
        item {
            ElevatedCard(
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Text(
                        "Сеть, DNS и Split-Tunneling",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold
                    )

                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                        OutlinedTextField(
                            value = dnsText,
                            onValueChange = { v ->
                                dnsText = v
                                AppRepository.updateConfig(context) { it.copy(dnsCsv = v) }
                            },
                            label = { Text("DNS серверы") },
                            singleLine = true,
                            modifier = Modifier.weight(1.4f)
                        )
                        OutlinedTextField(
                            value = socksPortText,
                            onValueChange = { v ->
                                socksPortText = v
                                v.toIntOrNull()?.takeIf { it in 1024..65535 }?.let { port ->
                                    AppRepository.updateConfig(context) { it.copy(localSocksPort = port) }
                                }
                            },
                            label = { Text("SOCKS5 порт") },
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                            singleLine = true,
                            modifier = Modifier.weight(1f)
                        )
                    }

                    FilledTonalButton(
                        onClick = { showSplitTunnelDialog = true },
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Default.Apps, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        val modeName = if (config.whitelistMode) "Белый список" else "Исключения"
                        Text("Split-Tunneling ($modeName: ${config.excludedPackages.size})")
                    }
                }
            }
        }
    }

    if (showClientLoginDialog) {
        InteractiveTelegramLoginDialog(
            initialTarget = AuthTarget.ClientLocal,
            onDismiss = { showClientLoginDialog = false }
        )
    }

    if (showAddServerDialog) {
        AddServerPeerDialog(
            onDismiss = { showAddServerDialog = false },
            onAdd = { peer ->
                AppRepository.updateConfig(context) { cur ->
                    cur.copy(serverPeers = cur.serverPeers + peer)
                }
                showAddServerDialog = false
            }
        )
    }

    if (showPasteBundleDialog) {
        var text by remember { mutableStateOf("") }
        var importing by remember { mutableStateOf(false) }
        AlertDialog(
            onDismissRequest = { if (!importing) showPasteBundleDialog = false },
            title = { Text("Вставить JSON или Telethon StringSession") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "Поддерживается JSON сессии, client-bundle.json или строки Telethon StringSession (1...):",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    OutlinedTextField(
                        value = text,
                        onValueChange = { text = it },
                        placeholder = { Text("1BVtsOH... или {\"gotd_session\": ...}") },
                        minLines = 5,
                        maxLines = 10,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedButton(
                        onClick = { text = clipboard.getText()?.text.orEmpty() }
                    ) {
                        Text("Из буфера обмена")
                    }
                }
            },
            confirmButton = {
                Button(
                    enabled = !importing && text.isNotBlank(),
                    onClick = {
                        importing = true
                        scope.launch {
                            val bytes = text.trim().toByteArray(Charsets.UTF_8)
                            val r = AppRepository.importBundleBytes(context, bytes)
                            if (r.isSuccess) {
                                Toast.makeText(context, r.getOrNull(), Toast.LENGTH_LONG).show()
                                importing = false
                                showPasteBundleDialog = false
                            } else {
                                TunnelController.importClientSessionsSmart(context, bytes, "pasted")
                                    .onSuccess { n ->
                                        Toast.makeText(context, "Импортировано сессий: $n", Toast.LENGTH_LONG).show()
                                        importing = false
                                        showPasteBundleDialog = false
                                    }
                                    .onFailure { e ->
                                        importing = false
                                        Toast.makeText(context, "Ошибка импорта: ${e.message}", Toast.LENGTH_LONG).show()
                                    }
                            }
                        }
                    }
                ) {
                    Text(if (importing) "Импорт..." else "Импортировать")
                }
            },
            dismissButton = {
                TextButton(enabled = !importing, onClick = { showPasteBundleDialog = false }) { Text("Отмена") }
            }
        )
    }

    if (showSplitTunnelDialog) {
        SplitTunnelAppsDialog(onDismiss = { showSplitTunnelDialog = false })
    }

    vpsUploadError?.let { msg ->
        AlertDialog(
            onDismissRequest = { vpsUploadError = null },
            title = { Text("Ошибка выгрузки сессии на VPS") },
            text = { Text(msg, style = MaterialTheme.typography.bodyMedium) },
            confirmButton = {
                Button(onClick = { vpsUploadError = null }) { Text("Понятно") }
            }
        )
    }
}

@Composable
private fun AddServerPeerDialog(
    onDismiss: () -> Unit,
    onAdd: (ServerPeerItem) -> Unit
) {
    var userIdStr by remember { mutableStateOf("") }
    var usernameStr by remember { mutableStateOf("") }
    var dcStr by remember { mutableStateOf("2") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Добавить серверный аккаунт вручную") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = userIdStr,
                    onValueChange = { userIdStr = it.trim() },
                    label = { Text("Telegram User ID") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    singleLine = true
                )
                OutlinedTextField(
                    value = usernameStr,
                    onValueChange = { usernameStr = it.trim() },
                    label = { Text("@username (рекомендуется)") },
                    singleLine = true
                )
                OutlinedTextField(
                    value = dcStr,
                    onValueChange = { dcStr = it.trim() },
                    label = { Text("DC ID (1..5)") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    singleLine = true
                )
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    val uid = userIdStr.toLongOrNull() ?: 0L
                    val uname = usernameStr.removePrefix("@")
                    if (uid != 0L || uname.isNotBlank()) {
                        onAdd(
                            ServerPeerItem(
                                userId = uid,
                                username = uname,
                                dcId = dcStr.toIntOrNull() ?: 2
                            )
                        )
                    }
                }
            ) {
                Text("Добавить")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Отмена") }
        }
    )
}

private data class InstalledAppEntry(
    val label: String,
    val packageName: String,
    val isSystem: Boolean
)

@Composable
private fun SplitTunnelAppsDialog(onDismiss: () -> Unit) {
    val context = LocalContext.current
    val config by AppRepository.config.collectAsState()
    var query by remember { mutableStateOf("") }
    var showSystem by remember { mutableStateOf(false) }
    var apps by remember { mutableStateOf<List<InstalledAppEntry>>(emptyList()) }

    LaunchedEffect(Unit) {
        apps = withContext(Dispatchers.IO) {
            val pm = context.packageManager
            pm.getInstalledApplications(PackageManager.GET_META_DATA)
                .filter { it.packageName != context.packageName }
                .map { info ->
                    val sys = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                    val lbl = runCatching { pm.getApplicationLabel(info).toString() }.getOrDefault(info.packageName)
                    InstalledAppEntry(label = lbl, packageName = info.packageName, isSystem = sys)
                }
                .sortedBy { it.label.lowercase(Locale.getDefault()) }
        }
    }

    val filtered = remember(apps, query, showSystem, config.excludedPackages) {
        apps.filter { app ->
            (showSystem || !app.isSystem || app.packageName in config.excludedPackages) &&
                (query.isBlank() || app.label.contains(query, ignoreCase = true) || app.packageName.contains(query, ignoreCase = true))
        }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Split-Tunneling приложений") },
        text = {
            Column(modifier = Modifier.height(420.dp)) {
                Text(
                    "TgCallTunnel всегда исключает себя из VPN автоматически.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Spacer(Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = !config.whitelistMode,
                        onClick = { AppRepository.updateConfig(context) { it.copy(whitelistMode = false) } },
                        label = { Text("Исключить из VPN") }
                    )
                    FilterChip(
                        selected = config.whitelistMode,
                        onClick = { AppRepository.updateConfig(context) { it.copy(whitelistMode = true) } },
                        label = { Text("Только выбранные") }
                    )
                }
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    placeholder = { Text("Поиск приложения...") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.clickable { showSystem = !showSystem }
                ) {
                    Checkbox(checked = showSystem, onCheckedChange = { showSystem = it })
                    Text("Показывать системные", style = MaterialTheme.typography.bodySmall)
                }

                LazyColumn(modifier = Modifier.fillMaxSize()) {
                    items(filtered, key = { it.packageName }) { item ->
                        val checked = item.packageName in config.excludedPackages
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    AppRepository.updateConfig(context) { cur ->
                                        val next = cur.excludedPackages.toMutableSet()
                                        if (checked) next.remove(item.packageName) else next.add(item.packageName)
                                        cur.copy(excludedPackages = next)
                                    }
                                }
                                .padding(vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Checkbox(checked = checked, onCheckedChange = null)
                            Spacer(Modifier.width(8.dp))
                            Column {
                                Text(item.label, style = MaterialTheme.typography.bodyMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text(item.packageName, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1)
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            Button(onClick = onDismiss) { Text("Готово") }
        }
    )
}

// ─── Logs Screen (Логи) ───

@Composable
fun LogsScreen() {
    val context = LocalContext.current
    val clipboard = LocalClipboardManager.current
    val logs by AppRepository.logs.collectAsState()
    val listState = rememberLazyListState()
    var autoScroll by remember { mutableStateOf(true) }

    LaunchedEffect(logs.size, autoScroll) {
        if (autoScroll && logs.isNotEmpty()) {
            listState.animateScrollToItem(logs.size - 1)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            FilledTonalButton(
                onClick = {
                    clipboard.setText(AnnotatedString(logs.joinToString("\n")))
                    Toast.makeText(context, "Логи скопированы (${logs.size} строк)", Toast.LENGTH_SHORT).show()
                },
                enabled = logs.isNotEmpty(),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.weight(1f)
            ) {
                Icon(Icons.Default.ContentCopy, contentDescription = null)
                Spacer(Modifier.width(6.dp))
                Text("Копировать")
            }

            FilledTonalButton(
                onClick = {
                    runCatching {
                        val stamp = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
                        val logFile = File(context.cacheDir, "tgcalltunnel_$stamp.log")
                        logFile.writeText(logs.joinToString("\n"))
                        val uri = FileProvider.getUriForFile(
                            context,
                            "${context.packageName}.fileprovider",
                            logFile
                        )
                        val share = Intent(Intent.ACTION_SEND).apply {
                            type = "text/plain"
                            putExtra(Intent.EXTRA_STREAM, uri)
                            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                        }
                        context.startActivity(Intent.createChooser(share, "Экспорт логов TgCallTunnel"))
                    }.onFailure {
                        Toast.makeText(context, "Ошибка экспорта: ${it.message}", Toast.LENGTH_LONG).show()
                    }
                },
                enabled = logs.isNotEmpty(),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.weight(1f)
            ) {
                Icon(Icons.Default.Share, contentDescription = null)
                Spacer(Modifier.width(6.dp))
                Text("Экспорт")
            }

            IconButton(onClick = { AppRepository.clearLogs() }) {
                Icon(Icons.Default.DeleteSweep, contentDescription = "Очистить")
            }
        }

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 4.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                "Строк: ${logs.size}",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Автопрокрутка", style = MaterialTheme.typography.labelMedium)
                Spacer(Modifier.width(6.dp))
                Switch(checked = autoScroll, onCheckedChange = { autoScroll = it })
            }
        }

        Box(
            modifier = Modifier
                .fillMaxSize()
                .clip(RoundedCornerShape(16.dp))
                .background(StatusColors.TerminalBg)
                .padding(12.dp)
        ) {
            if (logs.isEmpty()) {
                Text(
                    "Журнал пуст. Нажмите «Подключить», «Проверить прокси» или «Установить сервер», чтобы увидеть живые логи.",
                    color = Color(0xFF78909C),
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.sp
                )
            } else {
                LazyColumn(
                    state = listState,
                    verticalArrangement = Arrangement.spacedBy(3.dp),
                    modifier = Modifier.fillMaxSize()
                ) {
                    items(logs) { line ->
                        val lineColor = when {
                            line.contains("ОШИБКА") || line.contains("❌") || line.contains("DEAD") || line.contains("🔌") -> StatusColors.Dead
                            line.contains("FLOOD_WAIT") || line.contains("⚠️") || line.contains("STALL") || line.contains("EXPIRED") -> StatusColors.FloodWait
                            line.contains("✅") || line.contains("ACTIVE") -> StatusColors.Connected
                            line.contains("[DIAG]") -> Color(0xFFB39DDB)
                            line.contains("[PROXY]") || line.contains("[TUN]") || line.contains("[VPN]") || line.contains("[ДЕПЛОЙ]") || line.contains("[MTPROTO]") || line.contains("[СЕССИЯ]") -> Color(0xFF4FC3F7)
                            else -> StatusColors.TerminalText
                        }
                        Text(
                            text = line,
                            color = lineColor,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.5.sp,
                            lineHeight = 15.sp
                        )
                    }
                }
            }
        }
    }
}

package org.tgcalltunnel.client.ui

import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.CloudUpload
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.GroupAdd
import androidx.compose.material.icons.filled.PersonAdd
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.RestartAlt
import androidx.compose.material.icons.filled.RocketLaunch
import androidx.compose.material.icons.filled.Sync
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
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
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.tgcalltunnel.client.AppRepository
import org.tgcalltunnel.client.AuthTarget
import org.tgcalltunnel.client.DeployManager
import org.tgcalltunnel.client.InteractiveTelegramLoginDialog
import org.tgcalltunnel.client.ManagedVpsServer
import org.tgcalltunnel.client.ServersStore

@Composable
fun ServersScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    LaunchedEffect(Unit) {
        ServersStore.ensureLoaded(context)
    }

    val servers by ServersStore.servers.collectAsState()
    val activeId by ServersStore.activeServerId.collectAsState()
    val selectedServer = servers.find { it.id == activeId } ?: servers.firstOrNull()

    val isDeploying by DeployManager.isDeploying.collectAsState()
    val progress by DeployManager.progress.collectAsState()
    val stepText by DeployManager.stepText.collectAsState()
    val deployLogs by DeployManager.deployLogs.collectAsState()
    val busyAction by DeployManager.busyAction.collectAsState()
    val syncingContacts by AppRepository.syncingContacts.collectAsState()
    val animatedProgress by animateFloatAsState(targetValue = progress, label = "deploy_prog")

    var editingServer by remember { mutableStateOf<ManagedVpsServer?>(null) }
    var showAddServerDialog by remember { mutableStateOf(false) }
    var showDeleteConfirm by remember { mutableStateOf<ManagedVpsServer?>(null) }
    var serverAuthTarget by remember { mutableStateOf<ManagedVpsServer?>(null) }

    var showJournalDialog by remember { mutableStateOf(false) }
    var journalText by remember { mutableStateOf("") }
    var loadingJournal by remember { mutableStateOf(false) }
    var errorModalMessage by remember { mutableStateOf<String?>(null) }

    val uploadSessionsPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        val srv = selectedServer
        if (uri != null && srv != null) {
            scope.launch {
                val bytes = withContext(Dispatchers.IO) {
                    context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                }
                if (bytes != null) {
                    val isZip = bytes.size > 4 && bytes[0] == 0x50.toByte() && bytes[1] == 0x4B.toByte()
                    val ext = if (isZip) ".zip" else ".json"
                    DeployManager.uploadServerSessionsBytes(context, srv, bytes, ext)
                        .onSuccess { st ->
                            Toast.makeText(
                                context,
                                "Загружено! Серверных аккаунтов на VPS: ${st.remoteAccounts.size}",
                                Toast.LENGTH_LONG
                            ).show()
                        }
                        .onFailure { e -> errorModalMessage = e.message }
                }
            }
        }
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // 1. VPS Server List & Add VPS Button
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
                            "Мои VPS-серверы (${servers.size})",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold
                        )
                        Button(
                            onClick = { showAddServerDialog = true },
                            enabled = !isDeploying,
                            shape = RoundedCornerShape(12.dp)
                        ) {
                            Icon(Icons.Default.Add, contentDescription = null)
                            Spacer(Modifier.width(4.dp))
                            Text("Добавить VPS")
                        }
                    }

                    if (servers.isEmpty()) {
                        Text(
                            "Добавьте ваш Linux VPS (IP, SSH порт 22, логин root и пароль/ключ), чтобы развернуть сервер и войти в серверные аккаунты прямо с телефона.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    } else {
                        servers.forEach { srv ->
                            val isSelected = srv.id == selectedServer?.id
                            val borderMod = if (isSelected) {
                                Modifier.border(1.5.dp, MaterialTheme.colorScheme.primary, RoundedCornerShape(14.dp))
                            } else Modifier

                            Surface(
                                shape = RoundedCornerShape(14.dp),
                                color = if (isSelected) MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.45f)
                                else MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .then(borderMod)
                                    .clickable { ServersStore.selectActiveServer(context, srv.id) }
                            ) {
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(horizontal = 12.dp, vertical = 10.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    RadioButton(
                                        selected = isSelected,
                                        onClick = { ServersStore.selectActiveServer(context, srv.id) }
                                    )
                                    Column(modifier = Modifier.weight(1f)) {
                                        Row(verticalAlignment = Alignment.CenterVertically) {
                                            Text(
                                                text = srv.displayTitle,
                                                style = MaterialTheme.typography.titleSmall,
                                                fontWeight = FontWeight.SemiBold,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis
                                            )
                                            Spacer(Modifier.width(8.dp))
                                            val dotColor = when (srv.serviceActive) {
                                                true -> StatusColors.Connected
                                                false -> StatusColors.Dead
                                                null -> MaterialTheme.colorScheme.outline
                                            }
                                            Box(
                                                modifier = Modifier
                                                    .size(8.dp)
                                                    .clip(CircleShape)
                                                    .background(dotColor)
                                            )
                                        }
                                        Text(
                                            text = "${srv.sshUser}@${srv.host}:${srv.sshPort}" +
                                                if (srv.lastSyncSummary.isNotBlank()) " · ${srv.lastSyncSummary}" else "",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis
                                        )
                                    }
                                    IconButton(
                                        enabled = !isDeploying,
                                        onClick = { editingServer = srv }
                                    ) {
                                        Icon(Icons.Default.Edit, contentDescription = "Изменить")
                                    }
                                    IconButton(
                                        enabled = !isDeploying,
                                        onClick = { showDeleteConfirm = srv }
                                    ) {
                                        Icon(Icons.Default.Delete, contentDescription = "Удалить", tint = MaterialTheme.colorScheme.error)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 2. Selected VPS Deploy & Daemon Control Card
        if (selectedServer != null) {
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
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    "Управление VPS: ${selectedServer.displayTitle}",
                                    style = MaterialTheme.typography.titleMedium,
                                    fontWeight = FontWeight.Bold
                                )
                                val statusDesc = when (selectedServer.serviceActive) {
                                    true -> "🟢 tgcall-server запущен · аккаунтов: ${selectedServer.remoteAccounts.size}"
                                    false -> "🔴 tgcall-server остановлен"
                                    null -> "⚪ Статус не проверен — нажмите «Синхр.» или «Установить»"
                                }
                                Text(
                                    statusDesc,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = when (selectedServer.serviceActive) {
                                        true -> StatusColors.Connected
                                        false -> MaterialTheme.colorScheme.error
                                        null -> MaterialTheme.colorScheme.onSurfaceVariant
                                    }
                                )
                            }
                        }

                        // 1-Click Auto-Deploy / Update Button
                        Button(
                            onClick = {
                                scope.launch {
                                    DeployManager.deployOrUpdateServer(context, selectedServer)
                                        .onSuccess { st ->
                                            Toast.makeText(
                                                context,
                                                "Сервер готов! PSK и пиры (${st.serverPeers.size}) синхронизированы",
                                                Toast.LENGTH_LONG
                                            ).show()
                                        }
                                        .onFailure { e -> errorModalMessage = e.message }
                                }
                            },
                            enabled = !isDeploying && busyAction == null,
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(50.dp)
                        ) {
                            if (isDeploying) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(20.dp),
                                    strokeWidth = 2.dp,
                                    color = MaterialTheme.colorScheme.onPrimary
                                )
                                Spacer(Modifier.width(10.dp))
                                Text("Установка на VPS...")
                            } else {
                                Icon(Icons.Default.RocketLaunch, contentDescription = null)
                                Spacer(Modifier.width(8.dp))
                                Text("Установить / Обновить сервер", fontWeight = FontWeight.SemiBold)
                            }
                        }

                        if (isDeploying || stepText.isNotBlank()) {
                            LinearProgressIndicator(
                                progress = { animatedProgress },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(6.dp)
                                    .clip(RoundedCornerShape(4.dp))
                            )
                            Text(
                                text = stepText,
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.primary
                            )
                        }

                        if (busyAction != null) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                                Spacer(Modifier.width(8.dp))
                                Text(busyAction!!, style = MaterialTheme.typography.labelMedium)
                            }
                        }

                        // Quick Control Row: Sync PSK & Peers | Restart | Journalctl Logs
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            FilledTonalButton(
                                onClick = {
                                    scope.launch {
                                        DeployManager.refreshAndSyncServer(context, selectedServer)
                                            .onSuccess { st ->
                                                Toast.makeText(
                                                    context,
                                                    "Синхронизировано! Пиров: ${st.serverPeers.size}",
                                                    Toast.LENGTH_SHORT
                                                ).show()
                                            }
                                            .onFailure { e -> errorModalMessage = e.message }
                                    }
                                },
                                enabled = !isDeploying && busyAction == null,
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.weight(1f)
                            ) {
                                Icon(Icons.Default.Sync, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("Синхр.", maxLines = 1)
                            }

                            FilledTonalButton(
                                onClick = {
                                    scope.launch {
                                        DeployManager.restartServerDaemon(context, selectedServer)
                                            .onSuccess {
                                                Toast.makeText(context, "tgcall-server перезапущен", Toast.LENGTH_SHORT).show()
                                            }
                                            .onFailure { e -> errorModalMessage = e.message }
                                    }
                                },
                                enabled = !isDeploying && busyAction == null,
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.weight(1f)
                            ) {
                                Icon(Icons.Default.RestartAlt, contentDescription = null, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(4.dp))
                                Text("Рестарт", maxLines = 1)
                            }

                            OutlinedButton(
                                onClick = {
                                    showJournalDialog = true
                                    loadingJournal = true
                                    scope.launch {
                                        DeployManager.fetchServerJournalLogs(selectedServer, 100)
                                            .onSuccess { journalText = it }
                                            .onFailure { journalText = "Ошибка чтения логов:\n${it.message}" }
                                        loadingJournal = false
                                    }
                                },
                                enabled = !isDeploying,
                                shape = RoundedCornerShape(12.dp)
                            ) {
                                Icon(Icons.Default.Terminal, contentDescription = "journalctl", modifier = Modifier.size(18.dp))
                            }
                        }

                        if (deployLogs.isNotEmpty()) {
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(140.dp)
                                    .clip(RoundedCornerShape(12.dp))
                                    .background(StatusColors.TerminalBg)
                                    .padding(10.dp)
                            ) {
                                Column(
                                    modifier = Modifier.verticalScroll(rememberScrollState()),
                                    verticalArrangement = Arrangement.spacedBy(2.dp)
                                ) {
                                    deployLogs.takeLast(35).forEach { line ->
                                        Text(
                                            text = line,
                                            color = when {
                                                line.contains("❌") -> StatusColors.Dead
                                                line.contains("✅") || line.contains("[✓]") -> StatusColors.Connected
                                                else -> StatusColors.TerminalText
                                            },
                                            fontFamily = FontFamily.Monospace,
                                            fontSize = 11.sp
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 3. Server Telegram Accounts Section (Interactive Login + SFTP Batch Upload + Delete)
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
                            "Серверные аккаунты Telegram (${selectedServer.remoteAccounts.size})",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            "Аккаунты на VPS (/etc/tgcalltunnel/sessions/), которые принимают звонки от вашего телефона:",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )

                        Button(
                            onClick = { serverAuthTarget = selectedServer },
                            enabled = !isDeploying && busyAction == null,
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Icon(Icons.Default.PersonAdd, contentDescription = null)
                            Spacer(Modifier.width(8.dp))
                            Text("+ Войти в серверный аккаунт")
                        }

                        FilledTonalButton(
                            onClick = { uploadSessionsPicker.launch(arrayOf("*/*")) },
                            enabled = !isDeploying && busyAction == null,
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Icon(Icons.Default.CloudUpload, contentDescription = null)
                            Spacer(Modifier.width(8.dp))
                            Text("Загрузить сессии на VPS (JSON / ZIP / Telethon)")
                        }

                        OutlinedButton(
                            onClick = {
                                scope.launch {
                                    DeployManager.syncAllMutualContacts(context, selectedServer)
                                        .onSuccess { msg ->
                                            Toast.makeText(context, msg, Toast.LENGTH_LONG).show()
                                        }
                                        .onFailure { e -> errorModalMessage = e.message }
                                }
                            },
                            enabled = !isDeploying && !syncingContacts && busyAction == null && selectedServer.remoteAccounts.isNotEmpty(),
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            if (syncingContacts) {
                                CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                            } else {
                                Icon(Icons.Default.GroupAdd, contentDescription = null)
                            }
                            Spacer(Modifier.width(8.dp))
                            Text(
                                if (syncingContacts) "Добавление взаимных контактов..."
                                else "Подружить все аккаунты (взаимные контакты)",
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }

                        if (selectedServer.remoteAccounts.isEmpty()) {
                            Card(
                                colors = CardDefaults.cardColors(
                                    containerColor = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.6f)
                                ),
                                shape = RoundedCornerShape(12.dp),
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    "На VPS пока нет серверных сессий. Нажмите «+ Войти в серверный аккаунт» выше и введите код из Telegram/SMS.",
                                    style = MaterialTheme.typography.bodySmall,
                                    modifier = Modifier.padding(12.dp)
                                )
                            }
                        } else {
                            HorizontalDivider()
                            selectedServer.remoteAccounts.forEach { acc ->
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(vertical = 4.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        val title = when {
                                            acc.username.isNotBlank() -> "@${acc.username}"
                                            acc.name.isNotBlank() -> acc.name
                                            else -> "user_${acc.userId}"
                                        }
                                        Text(
                                            text = "$title · DC${acc.dcId.takeIf { it > 0 } ?: "?"}",
                                            style = MaterialTheme.typography.bodyMedium,
                                            fontWeight = FontWeight.SemiBold
                                        )
                                        val sub = buildString {
                                            append("id=${acc.userId}")
                                            if (acc.phone.isNotBlank()) append(" · +${acc.phone.removePrefix("+")}")
                                            if (acc.username.isBlank()) append(" · ⚠️ без @username")
                                        }
                                        Text(
                                            text = sub,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = if (acc.username.isBlank()) StatusColors.FloodWait
                                            else MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                    }
                                    IconButton(
                                        enabled = busyAction == null && !isDeploying,
                                        onClick = {
                                            scope.launch {
                                                DeployManager.deleteServerTelegramAccount(context, selectedServer, acc)
                                                    .onSuccess { st ->
                                                        Toast.makeText(
                                                            context,
                                                            "Аккаунт удалён с VPS (осталось: ${st.remoteAccounts.size})",
                                                            Toast.LENGTH_SHORT
                                                        ).show()
                                                    }
                                                    .onFailure { e -> errorModalMessage = e.message }
                                            }
                                        }
                                    ) {
                                        Icon(
                                            Icons.Default.Delete,
                                            contentDescription = "Удалить с VPS",
                                            tint = MaterialTheme.colorScheme.error
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Add / Edit VPS Dialog
    if (showAddServerDialog || editingServer != null) {
        VpsEditDialog(
            initial = editingServer,
            onDismiss = {
                showAddServerDialog = false
                editingServer = null
            },
            onSave = { saved ->
                val stored = ServersStore.upsertServer(context, saved)
                ServersStore.selectActiveServer(context, stored.id)
                showAddServerDialog = false
                editingServer = null
            }
        )
    }

    // Delete VPS Confirmation
    showDeleteConfirm?.let { srv ->
        AlertDialog(
            onDismissRequest = { showDeleteConfirm = null },
            title = { Text("Удалить VPS из списка?") },
            text = { Text("Сервер «${srv.displayTitle}» (${srv.host}) будет удалён из приложения (сам VPS затронут не будет).") },
            confirmButton = {
                Button(
                    onClick = {
                        ServersStore.deleteServer(context, srv.id)
                        showDeleteConfirm = null
                    }
                ) { Text("Удалить") }
            },
            dismissButton = {
                TextButton(onClick = { showDeleteConfirm = null }) { Text("Отмена") }
            }
        )
    }

    // Interactive Server Telegram Account Login over SSH
    serverAuthTarget?.let { srv ->
        InteractiveTelegramLoginDialog(
            initialTarget = AuthTarget.ServerSsh(srv),
            onDismiss = { serverAuthTarget = null }
        )
    }

    // Journalctl Server Logs Modal
    if (showJournalDialog && selectedServer != null) {
        val clipboard = LocalClipboardManager.current
        AlertDialog(
            onDismissRequest = { showJournalDialog = false },
            title = { Text("Логи VPS (${selectedServer.host})") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = {
                                loadingJournal = true
                                scope.launch {
                                    DeployManager.fetchServerJournalLogs(selectedServer, 100)
                                        .onSuccess { journalText = it }
                                        .onFailure { journalText = "Ошибка:\n${it.message}" }
                                    loadingJournal = false
                                }
                            }
                        ) {
                            Icon(Icons.Default.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Обновить")
                        }
                        OutlinedButton(
                            onClick = {
                                clipboard.setText(AnnotatedString(journalText))
                                Toast.makeText(context, "Логи сервера скопированы", Toast.LENGTH_SHORT).show()
                            }
                        ) {
                            Icon(Icons.Default.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(Modifier.width(4.dp))
                            Text("Копия")
                        }
                    }

                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(340.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .background(StatusColors.TerminalBg)
                            .padding(10.dp)
                    ) {
                        if (loadingJournal) {
                            CircularProgressIndicator(modifier = Modifier.align(Alignment.Center))
                        } else {
                            Text(
                                text = journalText,
                                color = StatusColors.TerminalText,
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp,
                                modifier = Modifier.verticalScroll(rememberScrollState())
                            )
                        }
                    }
                }
            },
            confirmButton = {
                Button(onClick = { showJournalDialog = false }) { Text("Закрыть") }
            }
        )
    }

    // Friendly Error Modal (including whitelist explanation)
    errorModalMessage?.let { msg ->
        AlertDialog(
            onDismissRequest = { errorModalMessage = null },
            title = { Text("Ошибка подключения к VPS") },
            text = { Text(msg, style = MaterialTheme.typography.bodyMedium) },
            confirmButton = {
                Button(onClick = { errorModalMessage = null }) { Text("Понятно") }
            }
        )
    }
}

@Composable
private fun VpsEditDialog(
    initial: ManagedVpsServer?,
    onDismiss: () -> Unit,
    onSave: (ManagedVpsServer) -> Unit
) {
    var name by remember { mutableStateOf(initial?.name.orEmpty()) }
    var host by remember { mutableStateOf(initial?.host.orEmpty()) }
    var portStr by remember { mutableStateOf((initial?.sshPort ?: 22).toString()) }
    var user by remember { mutableStateOf(initial?.sshUser ?: "root") }
    var useKey by remember { mutableStateOf(initial?.usePrivateKey ?: false) }
    var password by remember { mutableStateOf(initial?.sshPassword.orEmpty()) }
    var showPass by remember { mutableStateOf(false) }
    var privateKey by remember { mutableStateOf(initial?.sshPrivateKey.orEmpty()) }
    var passphrase by remember { mutableStateOf(initial?.sshKeyPassphrase.orEmpty()) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (initial == null) "Добавить VPS-сервер" else "Редактировать VPS") },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("Название (опционально)") },
                    placeholder = { Text("Основной VPS") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = host,
                    onValueChange = { host = it.trim() },
                    label = { Text("IP-адрес или домен VPS") },
                    placeholder = { Text("203.0.113.10") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = user,
                        onValueChange = { user = it.trim() },
                        label = { Text("SSH логин") },
                        singleLine = true,
                        modifier = Modifier.weight(1.3f)
                    )
                    OutlinedTextField(
                        value = portStr,
                        onValueChange = { portStr = it.filter(Char::isDigit).take(5) },
                        label = { Text("Порт") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                }

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = !useKey,
                        onClick = { useKey = false },
                        label = { Text("Пароль SSH") }
                    )
                    FilterChip(
                        selected = useKey,
                        onClick = { useKey = true },
                        label = { Text("SSH-ключ") }
                    )
                }

                if (!useKey) {
                    OutlinedTextField(
                        value = password,
                        onValueChange = { password = it },
                        label = { Text("SSH пароль") },
                        singleLine = true,
                        visualTransformation = if (showPass) VisualTransformation.None else PasswordVisualTransformation(),
                        trailingIcon = {
                            IconButton(onClick = { showPass = !showPass }) {
                                Icon(
                                    if (showPass) Icons.Default.VisibilityOff else Icons.Default.Visibility,
                                    contentDescription = null
                                )
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    )
                } else {
                    OutlinedTextField(
                        value = privateKey,
                        onValueChange = { privateKey = it },
                        label = { Text("Приватный ключ PEM / OpenSSH") },
                        minLines = 3,
                        maxLines = 6,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = passphrase,
                        onValueChange = { passphrase = it },
                        label = { Text("Пароль ключа (если есть)") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth()
                    )
                }
            }
        },
        confirmButton = {
            Button(
                enabled = host.isNotBlank() && (if (useKey) privateKey.isNotBlank() else password.isNotEmpty()),
                onClick = {
                    val base = initial ?: ManagedVpsServer()
                    onSave(
                        base.copy(
                            name = name.trim(),
                            host = host.trim(),
                            sshPort = portStr.toIntOrNull()?.coerceIn(1, 65535) ?: 22,
                            sshUser = user.trim().ifBlank { "root" },
                            usePrivateKey = useKey,
                            sshPassword = password,
                            sshPrivateKey = privateKey,
                            sshKeyPassphrase = passphrase
                        )
                    )
                }
            ) {
                Text("Сохранить")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Отмена") }
        }
    )
}

package org.tgcalltunnel.client.ui

import android.content.Context
import android.net.Uri
import android.os.PowerManager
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
import androidx.compose.material.icons.filled.BatteryAlert
import androidx.compose.material.icons.filled.Call
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.NetworkCheck
import androidx.compose.material.icons.filled.PowerSettingsNew
import androidx.compose.material.icons.filled.Speed
import androidx.compose.material.icons.filled.Videocam
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.tgcalltunnel.client.AppRepository
import org.tgcalltunnel.client.ProxyCheckState
import org.tgcalltunnel.client.TunnelController
import org.tgcalltunnel.client.formatBytesRate
import org.tgcalltunnel.client.formatBytesTotal

@Composable
fun HomeScreen(
    onToggleConnect: () -> Unit,
    onRequestBatteryIgnore: () -> Unit
) {
    val context = LocalContext.current
    val config by AppRepository.config.collectAsState()
    val stats by AppRepository.stats.collectAsState()

    val isConnected = stats.status == "CONNECTED"
    val isConnecting = stats.status == "CONNECTING"
    val isRunning = isConnected || isConnecting

    val pm = remember(context) { context.getSystemService(Context.POWER_SERVICE) as? PowerManager }
    val ignoringBattery = pm?.isIgnoringBatteryOptimizations(context.packageName) == true

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        // 1. Hero Connection Card
        item {
            ElevatedCard(
                shape = RoundedCornerShape(24.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(20.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    val badgeColor = when {
                        isConnected -> StatusColors.Connected
                        isConnecting -> StatusColors.Connecting
                        else -> MaterialTheme.colorScheme.outline
                    }
                    val activeCallLabel = if ((if (isRunning) stats.callMode else config.callMode) == "video") {
                        "ВИДЕОЗВОНОК"
                    } else {
                        "АУДИОЗВОНОК"
                    }
                    val statusLabel = when {
                        isConnected -> "ПОДКЛЮЧЕНО · $activeCallLabel"
                        isConnecting -> "УСТАНОВКА ($activeCallLabel)..."
                        else -> "ОТКЛЮЧЕНО"
                    }

                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.Center
                    ) {
                        Box(
                            modifier = Modifier
                                .size(10.dp)
                                .clip(CircleShape)
                                .background(badgeColor)
                        )
                        Spacer(Modifier.width(8.dp))
                        Text(
                            text = statusLabel,
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.Bold,
                            color = badgeColor
                        )
                    }

                    Spacer(Modifier.height(18.dp))

                    Button(
                        onClick = onToggleConnect,
                        shape = RoundedCornerShape(20.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (isRunning) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(60.dp)
                    ) {
                        if (isConnecting) {
                            CircularProgressIndicator(
                                modifier = Modifier.size(22.dp),
                                strokeWidth = 2.5.dp,
                                color = MaterialTheme.colorScheme.onPrimary
                            )
                            Spacer(Modifier.width(12.dp))
                        } else {
                            Icon(Icons.Default.PowerSettingsNew, contentDescription = null)
                            Spacer(Modifier.width(10.dp))
                        }
                        Text(
                            text = if (isRunning) "Отключить туннель" else "Подключить",
                            fontSize = 17.sp,
                            fontWeight = FontWeight.SemiBold
                        )
                    }

                    Spacer(Modifier.height(14.dp))

                    // Connection Mode Selector (VPN TUN vs Local SOCKS5)
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        FilterChip(
                            selected = config.connectionMode != "socks",
                            enabled = !isRunning,
                            onClick = {
                                AppRepository.updateConfig(context) { it.copy(connectionMode = "vpn") }
                            },
                            label = { Text("VPN (L4 TUN)") }
                        )
                        FilterChip(
                            selected = config.connectionMode == "socks",
                            enabled = !isRunning,
                            onClick = {
                                AppRepository.updateConfig(context) { it.copy(connectionMode = "socks") }
                            },
                            label = { Text("SOCKS5 (127.0.0.1:${config.localSocksPort})") }
                        )
                    }

                    Spacer(Modifier.height(6.dp))

                    // Call Mode Selector (Audio Call vs Video Call — switchable anytime, even live!)
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        FilterChip(
                            selected = config.callMode != "video",
                            enabled = true,
                            onClick = { TunnelController.switchCallMode(context, "audio") },
                            leadingIcon = {
                                Icon(Icons.Default.Call, contentDescription = null, modifier = Modifier.size(16.dp))
                            },
                            label = { Text("Аудиозвонок") }
                        )
                        FilterChip(
                            selected = config.callMode == "video",
                            enabled = true,
                            onClick = { TunnelController.switchCallMode(context, "video") },
                            leadingIcon = {
                                Icon(Icons.Default.Videocam, contentDescription = null, modifier = Modifier.size(16.dp))
                            },
                            label = { Text("Видеозвонок") }
                        )
                    }
                }
            }
        }

        // 2. Doze-mode Warning Banner if not exempted
        if (!ignoringBattery) {
            item {
                Card(
                    shape = RoundedCornerShape(18.dp),
                    colors = CardDefaults.cardColors(
                        containerColor = MaterialTheme.colorScheme.secondaryContainer
                    ),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(14.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Icon(
                            Icons.Default.BatteryAlert,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.primary
                        )
                        Spacer(Modifier.width(12.dp))
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                "Защита от Doze-режима",
                                fontWeight = FontWeight.SemiBold,
                                style = MaterialTheme.typography.bodyMedium
                            )
                            Text(
                                "Отключите экономию заряда, чтобы Android не усыплял звонок при выключенном экране",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        TextButton(onClick = onRequestBatteryIgnore) {
                            Text("Разрешить")
                        }
                    }
                }
            }
        }

        // 3. Speed & Ping Grid
        item {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                MetricCard(
                    modifier = Modifier.weight(1f),
                    title = "↓ Скачивание (RX)",
                    primary = formatBytesRate(stats.rxBps),
                    secondary = "Всего: ${formatBytesTotal(stats.bytesRx)}"
                )
                MetricCard(
                    modifier = Modifier.weight(1f),
                    title = "↑ Отдача (TX)",
                    primary = formatBytesRate(stats.txBps),
                    secondary = "Всего: ${formatBytesTotal(stats.bytesTx)}"
                )
            }
        }

        item {
            val primaryProxy = config.primaryProxyOrEmpty()
            ElevatedCard(
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                Icons.Default.Speed,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.primary,
                                modifier = Modifier.size(20.dp)
                            )
                            Spacer(Modifier.width(8.dp))
                            Text("Пинг сигналинга", style = MaterialTheme.typography.titleSmall)
                        }
                        Text(
                            text = if (stats.pingMs > 0) "${stats.pingMs} мс" else "—",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.primary
                        )
                    }
                    Spacer(Modifier.height(10.dp))
                    Text(
                        text = "Основной MTProxy:",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                        text = if (isRunning) {
                            stats.activeProxy
                        } else {
                            primaryProxy.takeIf { it.isNotBlank() }?.let { summarizeProxyLink(it) } ?: "Не задан"
                        },
                        style = MaterialTheme.typography.bodyMedium,
                        fontWeight = FontWeight.Medium,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }

        // 4. Account Pool Counters (Active / Reserve / FloodWait / Dead)
        item {
            ElevatedCard(
                shape = RoundedCornerShape(18.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            "Ферма аккаунтов (PoolManager)",
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold
                        )
                        Text(
                            "Клиент: ${config.clientSessions.size} · Сервер: ${config.serverPeers.size}",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Spacer(Modifier.height(12.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        PoolCounterBadge(Modifier.weight(1f), "Активных", stats.activePairs, StatusColors.Connected)
                        PoolCounterBadge(Modifier.weight(1f), "Резерв", stats.standbyPairs, MaterialTheme.colorScheme.primary)
                        PoolCounterBadge(Modifier.weight(1f), "FloodWait", stats.cooldownPairs, StatusColors.FloodWait)
                        PoolCounterBadge(Modifier.weight(1f), "Мёртвых", stats.deadPairs, StatusColors.Dead)
                    }

                    if (stats.pairs.isNotEmpty()) {
                        Spacer(Modifier.height(12.dp))
                        stats.pairs.forEach { p ->
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(vertical = 4.dp)
                            ) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = "${p.id} · DC${p.dcId} (${p.clientUserId}→${p.serverUserId})",
                                        style = MaterialTheme.typography.bodySmall,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.weight(1f)
                                    )
                                    val stateText = if (p.state == "COOLDOWN" && p.cooldownSec > 0) {
                                        "FLOOD (${p.cooldownSec}с)"
                                    } else if (p.state == "ACTIVE") {
                                        "ACTIVE (${p.activeStreams})"
                                    } else {
                                        p.state
                                    }
                                    val stColor = when (p.state) {
                                        "ACTIVE" -> StatusColors.Connected
                                        "COOLDOWN" -> StatusColors.FloodWait
                                        "DEAD" -> StatusColors.Dead
                                        else -> MaterialTheme.colorScheme.secondary
                                    }
                                    Text(
                                        text = stateText,
                                        style = MaterialTheme.typography.labelSmall,
                                        fontWeight = FontWeight.Bold,
                                        color = stColor
                                    )
                                }
                                if (p.lastError.isNotBlank() && p.state != "ACTIVE") {
                                    Text(
                                        text = p.lastError,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.error,
                                        maxLines = 2,
                                        overflow = TextOverflow.Ellipsis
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

@Composable
private fun MetricCard(
    modifier: Modifier = Modifier,
    title: String,
    primary: String,
    secondary: String
) {
    ElevatedCard(
        shape = RoundedCornerShape(18.dp),
        modifier = modifier
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                text = title,
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            Spacer(Modifier.height(6.dp))
            Text(
                text = primary,
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold
            )
            Spacer(Modifier.height(4.dp))
            Text(
                text = secondary,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

@Composable
private fun PoolCounterBadge(
    modifier: Modifier = Modifier,
    label: String,
    count: Int,
    accent: Color
) {
    Surface(
        shape = RoundedCornerShape(14.dp),
        color = MaterialTheme.colorScheme.surfaceVariant,
        modifier = modifier
    ) {
        Column(
            modifier = Modifier.padding(vertical = 10.dp, horizontal = 6.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Text(
                text = count.toString(),
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.Bold,
                color = accent
            )
            Text(
                text = label,
                style = MaterialTheme.typography.labelSmall,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
    }
}

// ─── Proxies Screen (Прокси) ───

@Composable
fun ProxiesScreen() {
    val context = LocalContext.current
    val config by AppRepository.config.collectAsState()
    val checks by AppRepository.proxyChecks.collectAsState()
    val isChecking by AppRepository.checkingProxies.collectAsState()

    val primaryProxy = config.primaryProxyOrEmpty()

    var showAddDialog by remember { mutableStateOf(false) }
    var editingProxyLink by remember { mutableStateOf<String?>(null) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(16.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Button(
                onClick = { showAddDialog = true },
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(14.dp)
            ) {
                Icon(Icons.Default.Add, contentDescription = null)
                Spacer(Modifier.width(6.dp))
                Text("Добавить")
            }

            FilledTonalButton(
                onClick = { TunnelController.checkAllProxies(context) },
                enabled = !isChecking && config.proxies.isNotEmpty(),
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(14.dp)
            ) {
                if (isChecking) {
                    CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
                } else {
                    Icon(Icons.Default.NetworkCheck, contentDescription = null)
                }
                Spacer(Modifier.width(6.dp))
                Text(if (isChecking) "Проверка..." else "Проверить все")
            }
        }

        Spacer(Modifier.height(8.dp))
        Text(
            text = "Тапните по прокси, чтобы сделать его основным (используется и для VPN-туннеля, и для входа в клиентские аккаунты под белым списком).",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        Spacer(Modifier.height(10.dp))

        if (config.proxies.isEmpty()) {
            Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Text(
                    "Список MTProto-прокси пуст.\nДобавьте прокси ссылкой (t.me/proxy / telegram.dog/proxy) или вручную по полям.",
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        } else {
            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(10.dp),
                modifier = Modifier.fillMaxSize()
            ) {
                items(config.proxies, key = { it }) { link ->
                    val isPrimary = link == primaryProxy
                    val hostPort = extractProxyHostPort(link)
                    val st: ProxyCheckState? = checks[hostPort]
                    val borderMod = if (isPrimary) {
                        Modifier.border(1.5.dp, MaterialTheme.colorScheme.primary, RoundedCornerShape(16.dp))
                    } else {
                        Modifier
                    }

                    ElevatedCard(
                        shape = RoundedCornerShape(16.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .then(borderMod)
                            .clickable {
                                AppRepository.updateConfig(context) { cur ->
                                    cur.copy(selectedProxy = link)
                                }
                            }
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(12.dp)
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                RadioButton(
                                    selected = isPrimary,
                                    onClick = {
                                        AppRepository.updateConfig(context) { cur ->
                                            cur.copy(selectedProxy = link)
                                        }
                                    }
                                )
                                Column(modifier = Modifier.weight(1f)) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                                    ) {
                                        Text(
                                            text = summarizeProxyLink(link),
                                            style = MaterialTheme.typography.titleSmall,
                                            fontWeight = FontWeight.SemiBold,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                            modifier = Modifier.weight(1f, fill = false)
                                        )
                                        if (isPrimary) {
                                            Surface(
                                                shape = RoundedCornerShape(6.dp),
                                                color = MaterialTheme.colorScheme.primaryContainer
                                            ) {
                                                Text(
                                                    text = "ОСНОВНОЙ",
                                                    style = MaterialTheme.typography.labelSmall,
                                                    fontWeight = FontWeight.Bold,
                                                    color = MaterialTheme.colorScheme.primary,
                                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                                )
                                            }
                                        }
                                    }
                                    Text(
                                        text = link,
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 2,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }
                            }

                            if (st != null) {
                                Spacer(Modifier.height(6.dp))
                                val statusText = if (st.ok) {
                                    "✅ Доступен · ${st.rttMs} мс · DC${st.dcId} · ${st.modeLabel}"
                                } else {
                                    "❌ Ошибка: ${st.error.take(90)}"
                                }
                                Text(
                                    text = statusText,
                                    style = MaterialTheme.typography.labelMedium,
                                    color = if (st.ok) StatusColors.Connected else MaterialTheme.colorScheme.error,
                                    modifier = Modifier.padding(start = 12.dp)
                                )
                            }

                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.End,
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                TextButton(
                                    enabled = !isChecking,
                                    onClick = { TunnelController.checkSingleProxy(context, link) }
                                ) {
                                    Icon(Icons.Default.NetworkCheck, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(4.dp))
                                    Text("Проверить")
                                }
                                IconButton(onClick = { editingProxyLink = link }) {
                                    Icon(Icons.Default.Edit, contentDescription = "Изменить")
                                }
                                IconButton(
                                    onClick = {
                                        AppRepository.updateConfig(context) { cur ->
                                            cur.copy(proxies = cur.proxies.filterNot { it == link })
                                        }
                                    }
                                ) {
                                    Icon(
                                        Icons.Default.Delete,
                                        contentDescription = "Удалить",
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

    if (showAddDialog || editingProxyLink != null) {
        AddOrEditProxyDialog(
            editingLink = editingProxyLink,
            isCurrentlyPrimary = editingProxyLink == null || editingProxyLink == primaryProxy,
            onDismiss = {
                showAddDialog = false
                editingProxyLink = null
            },
            onSaveLinks = { newLinks, makePrimary ->
                if (newLinks.isNotEmpty()) {
                    AppRepository.updateConfig(context) { cur ->
                        val updatedList = if (editingProxyLink != null) {
                            cur.proxies.flatMap { existing ->
                                if (existing == editingProxyLink) newLinks else listOf(existing)
                            }.distinct()
                        } else {
                            (cur.proxies + newLinks).distinct()
                        }
                        val nextSelected = if (makePrimary) newLinks.first() else cur.selectedProxy
                        cur.copy(proxies = updatedList, selectedProxy = nextSelected)
                    }
                }
                showAddDialog = false
                editingProxyLink = null
            }
        )
    }
}

@Composable
private fun AddOrEditProxyDialog(
    editingLink: String?,
    isCurrentlyPrimary: Boolean,
    onDismiss: () -> Unit,
    onSaveLinks: (links: List<String>, makePrimary: Boolean) -> Unit
) {
    val clipboard = LocalClipboardManager.current
    val parsedParts = remember(editingLink) { editingLink?.let { extractProxyParts(it) } }

    // Default to manual fields when editing an existing proxy, or link mode when adding new
    var manualMode by remember(editingLink) { mutableStateOf(editingLink != null && parsedParts != null) }
    var inputLinks by remember(editingLink) { mutableStateOf(editingLink.orEmpty()) }

    var hostText by remember(editingLink) { mutableStateOf(parsedParts?.first.orEmpty()) }
    var portText by remember(editingLink) { mutableStateOf(parsedParts?.second ?: "443") }
    var secretText by remember(editingLink) { mutableStateOf(parsedParts?.third.orEmpty()) }
    var makePrimary by remember(editingLink, isCurrentlyPrimary) { mutableStateOf(isCurrentlyPrimary) }

    val canSave = if (manualMode) {
        hostText.trim().isNotEmpty() && (portText.toIntOrNull() ?: 0) in 1..65535 && secretText.trim().isNotEmpty()
    } else {
        parseProxyLinksFromText(inputLinks).isNotEmpty()
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            Text(
                if (editingLink == null) "Добавить MTProto-прокси" else "Редактировать MTProto-прокси",
                fontWeight = FontWeight.Bold
            )
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilterChip(
                        selected = !manualMode,
                        onClick = { manualMode = false },
                        label = { Text(if (editingLink == null) "Ссылкой / списком" else "Ссылкой") }
                    )
                    FilterChip(
                        selected = manualMode,
                        onClick = { manualMode = true },
                        label = { Text("Вручную по полям") }
                    )
                }

                if (!manualMode) {
                    Text(
                        "Вставьте одну или несколько ссылок t.me/proxy?..., telegram.dog/proxy?... или tg://proxy?... (поддерживается Fake-TLS ee...):",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    OutlinedTextField(
                        value = inputLinks,
                        onValueChange = { inputLinks = it },
                        placeholder = { Text("https://telegram.dog/proxy?server=...") },
                        minLines = if (editingLink == null) 4 else 3,
                        maxLines = 8,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedButton(
                        onClick = {
                            val clip = clipboard.getText()?.text.orEmpty()
                            if (clip.isNotBlank()) {
                                inputLinks = if (editingLink != null || inputLinks.isBlank()) clip else "$inputLinks\n$clip"
                            }
                        }
                    ) {
                        Icon(Icons.Default.ContentPaste, contentDescription = null)
                        Spacer(Modifier.width(6.dp))
                        Text("Вставить из буфера")
                    }
                } else {
                    OutlinedTextField(
                        value = hostText,
                        onValueChange = { hostText = it.trim() },
                        label = { Text("Сервер / хост") },
                        placeholder = { Text("proxy.example.com") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = portText,
                        onValueChange = { portText = it.filter(Char::isDigit).take(5) },
                        label = { Text("Порт") },
                        placeholder = { Text("443") },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = secretText,
                        onValueChange = { secretText = it.trim() },
                        label = { Text("Секрет (ee... / dd... / hex / base64)") },
                        placeholder = { Text("ee0011223344556677...") },
                        minLines = 2,
                        maxLines = 4,
                        trailingIcon = {
                            IconButton(
                                onClick = {
                                    val clip = clipboard.getText()?.text?.trim().orEmpty()
                                    if (clip.isNotBlank()) {
                                        val maybeParts = extractProxyParts(clip)
                                        if (maybeParts != null) {
                                            hostText = maybeParts.first
                                            portText = maybeParts.second
                                            secretText = maybeParts.third
                                        } else {
                                            secretText = clip
                                        }
                                    }
                                }
                            ) {
                                Icon(Icons.Default.ContentPaste, contentDescription = "Вставить")
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.clickable { makePrimary = !makePrimary }
                ) {
                    Checkbox(checked = makePrimary, onCheckedChange = { makePrimary = it })
                    Text(
                        "Сделать основным активным прокси",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }
        },
        confirmButton = {
            Button(
                enabled = canSave,
                onClick = {
                    val links = if (manualMode) {
                        val h = hostText.trim()
                        val p = (portText.toIntOrNull() ?: 443).coerceIn(1, 65535)
                        val s = secretText.trim()
                        listOf("https://t.me/proxy?server=${Uri.encode(h)}&port=$p&secret=${Uri.encode(s)}")
                    } else {
                        parseProxyLinksFromText(inputLinks)
                    }
                    onSaveLinks(links, makePrimary)
                }
            ) {
                Text("Сохранить")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Отмена")
            }
        }
    )
}

private val proxyUrlRegex = Regex(
    "(?i)(?:https?://(?:t\\.me|telegram\\.me|telegram\\.dog)/proxy\\?[^\\s\"'<>]+|tg:(?://)?proxy\\?[^\\s\"'<>]+)"
)

fun parseProxyLinksFromText(raw: String): List<String> {
    val found = proxyUrlRegex.findAll(raw).map { it.value.trimEnd('.', ',', ';', ')') }.toMutableList()
    if (found.isEmpty()) {
        raw.lines().map { it.trim() }.filter { it.isNotEmpty() && !it.startsWith("#") }.forEach { line ->
            if (line.contains("proxy?") || line.count { c -> c == ':' } == 2) {
                found.add(line)
            }
        }
    }
    return found.distinct()
}

fun extractProxyParts(link: String): Triple<String, String, String>? {
    return runCatching {
        val trimmed = link.trim()
        if (!trimmed.contains("proxy?") && trimmed.count { it == ':' } == 2) {
            val parts = trimmed.split(':', limit = 3)
            if (parts[0].isNotBlank() && parts[2].isNotBlank()) {
                return@runCatching Triple(parts[0], parts[1].ifBlank { "443" }, parts[2])
            }
        }
        val fixed = if (trimmed.startsWith("tg:proxy?", ignoreCase = true)) {
            "tg://proxy?" + trimmed.substringAfter('?')
        } else trimmed
        val uri = Uri.parse(fixed)
        val server = uri.getQueryParameter("server") ?: uri.getQueryParameter("host") ?: return@runCatching null
        val port = uri.getQueryParameter("port") ?: "443"
        val secret = uri.getQueryParameter("secret") ?: return@runCatching null
        if (server.isNotBlank() && secret.isNotBlank()) Triple(server, port, secret) else null
    }.getOrNull()
}

fun extractProxyHostPort(link: String): String {
    return extractProxyParts(link)?.let { "${it.first}:${it.second}" } ?: link
}

fun summarizeProxyLink(link: String): String {
    return runCatching {
        val parts = extractProxyParts(link) ?: return link
        val server = parts.first
        val port = parts.second
        val secret = parts.third
        val kind = when {
            secret.startsWith("ee", ignoreCase = true) || secret.startsWith("7v") -> "Fake-TLS"
            secret.startsWith("dd", ignoreCase = true) -> "Secured (dd)"
            else -> "MTProto"
        }
        "$server:$port · $kind"
    }.getOrDefault(link)
}

package org.tgcalltunnel.client

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import androidx.core.app.NotificationCompat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/**
 * Persistent Foreground Service holding WakeLock, WifiLock, live speed notification,
 * and underlying network-change / Doze-mode wake recovery.
 */
class TunnelForegroundService : Service() {

    private var wakeLock: PowerManager.WakeLock? = null
    private var wifiLock: WifiManager.WifiLock? = null
    private var notifJob: Job? = null
    private var netRecoveryJob: Job? = null

    private var connectivityManager: ConnectivityManager? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var screenReceiver: BroadcastReceiver? = null
    private val underlyingNetworks = mutableSetOf<Network>()
    @Volatile
    private var primaryNetwork: Network? = null
    @Volatile
    private var primaryTransport: String = ""
    @Volatile
    private var lastTunnelStartMs: Long = 0L
    private var screenOffTimestamp = 0L

    override fun onCreate() {
        super.onCreate()
        ensureChannel()
        acquireLocks()
        registerNetworkMonitor()
        registerScreenMonitor()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopTunnelAndSelf()
                return START_NOT_STICKY
            }
            ACTION_START, null -> {
                lastTunnelStartMs = System.currentTimeMillis()
                promoteForeground(buildNotification("Запуск MTProto-туннеля..."))
                acquireLocks()
                TunnelController.start(applicationContext)
                startNotificationUpdater()
            }
        }
        return START_STICKY
    }

    private fun startNotificationUpdater() {
        notifJob?.cancel()
        notifJob = TunnelController.scope.launch(Dispatchers.Main) {
            var lastText = ""
            delay(1000)
            while (isActive) {
                val st = AppRepository.stats.value
                if (st.status == "DISCONNECTED") {
                    delay(1500)
                    if (AppRepository.stats.value.status == "DISCONNECTED") {
                        stopTunnelAndSelf()
                        break
                    }
                    continue
                }
                val modeTag = if (st.callMode == "video") "Видео" else "Аудио"
                val text = if (st.status == "CONNECTED") {
                    "↓${formatBytesRate(st.rxBps)} ↑${formatBytesRate(st.txBps)} · $modeTag · ${st.pingMs} мс"
                } else {
                    "Установка звонка ($modeTag) через MTProxy..."
                }
                if (text != lastText) {
                    lastText = text
                    getSystemService(NotificationManager::class.java)?.notify(NOTIF_ID, buildNotification(text))
                }
                delay(1500)
            }
        }
    }

    private fun stopTunnelAndSelf() {
        notifJob?.cancel()
        netRecoveryJob?.cancel()
        TunnelController.stop(applicationContext)
        releaseLocks()
        stopForeground(STOP_FOREGROUND_REMOVE)
        getSystemService(NotificationManager::class.java)?.cancel(NOTIF_ID)
        stopSelf()
    }

    private fun registerNetworkMonitor() {
        val cm = getSystemService(CONNECTIVITY_SERVICE) as? ConnectivityManager ?: return
        connectivityManager = cm
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val newType = transportTypeOf(network)
                val hadPrimary: Network?
                val oldType: String
                synchronized(underlyingNetworks) {
                    underlyingNetworks.add(network)
                    hadPrimary = primaryNetwork
                    oldType = primaryTransport
                    if (primaryNetwork == null) {
                        primaryNetwork = network
                        primaryTransport = newType
                    } else if (newType == "WIFI" && oldType == "CELL") {
                        // Prefer newly connected Wi-Fi over cellular
                        primaryNetwork = network
                        primaryTransport = newType
                    }
                }
                // Only restart if we actually recovered from total network loss or switched CELL -> WIFI
                val switched = (hadPrimary == null && oldType.isNotEmpty()) ||
                    (hadPrimary != null && hadPrimary != network && newType == "WIFI" && oldType == "CELL")
                if (switched) {
                    scheduleNetworkRestart("смена сети -> $newType")
                }
            }

            override fun onLost(network: Network) {
                var fallbackNet: Network? = null
                var fallbackType = ""
                var lostPrimary = false
                synchronized(underlyingNetworks) {
                    underlyingNetworks.remove(network)
                    if (primaryNetwork == network) {
                        lostPrimary = true
                        primaryNetwork = null
                        fallbackNet = underlyingNetworks.firstOrNull()
                        if (fallbackNet != null) {
                            fallbackType = transportTypeOf(fallbackNet!!)
                            primaryNetwork = fallbackNet
                            primaryTransport = fallbackType
                        }
                    }
                }
                if (!lostPrimary || AppRepository.stats.value.status == "DISCONNECTED") return
                if (fallbackNet != null) {
                    scheduleNetworkRestart("переключение сети -> $fallbackType")
                } else {
                    AppRepository.appendLog("[СЕТЬ] Базовая сеть потеряна — ожидание восстановления связи...")
                }
            }
            // IMPORTANT: Do NOT trigger restarts in onCapabilitiesChanged!
            // Android fires onCapabilitiesChanged every 15-30s for signal strength / link speed telemetry
            // across both Wi-Fi and Cellular, which would otherwise cause periodic 30s VPN drops.
        }
        val req = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .build()
        runCatching {
            cm.registerNetworkCallback(req, cb)
            networkCallback = cb
        }
    }

    private fun transportTypeOf(network: Network): String {
        val caps = connectivityManager?.getNetworkCapabilities(network) ?: return "OTHER"
        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "WIFI"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "CELL"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> "ETH"
            else -> "OTHER"
        }
    }

    private fun scheduleNetworkRestart(reason: String) {
        if (AppRepository.stats.value.status == "DISCONNECTED") return
        if (System.currentTimeMillis() - lastTunnelStartMs < 15_000L) return
        netRecoveryJob?.cancel()
        netRecoveryJob = TunnelController.scope.launch {
            delay(3000)
            val hasNet = synchronized(underlyingNetworks) { underlyingNetworks.isNotEmpty() }
            if (AppRepository.stats.value.status != "DISCONNECTED" && hasNet) {
                lastTunnelStartMs = System.currentTimeMillis()
                TunnelController.restartForNetworkChange(applicationContext, reason)
            }
        }
    }

    private fun registerScreenMonitor() {
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                when (intent?.action) {
                    Intent.ACTION_SCREEN_OFF -> {
                        screenOffTimestamp = System.currentTimeMillis()
                    }
                    Intent.ACTION_SCREEN_ON -> {
                        val sleptMs = if (screenOffTimestamp > 0L) System.currentTimeMillis() - screenOffTimestamp else 0L
                        screenOffTimestamp = 0L
                        // After prolonged Doze (>10 min) verify active pairs, restart only if all pairs dropped
                        if (sleptMs > 600_000L && AppRepository.stats.value.status != "DISCONNECTED") {
                            TunnelController.scope.launch {
                                delay(4000)
                                val st = AppRepository.stats.value
                                if (st.status != "DISCONNECTED" && st.activePairs == 0) {
                                    TunnelController.restartForNetworkChange(applicationContext, "пробуждение после Doze")
                                }
                            }
                        }
                    }
                }
            }
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
        }
        registerReceiver(receiver, filter)
        screenReceiver = receiver
    }

    private fun acquireLocks() {
        if (wakeLock?.isHeld != true) {
            val pm = getSystemService(POWER_SERVICE) as? PowerManager
            wakeLock = pm?.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "tgcalltunnel:cpu_lock")?.apply {
                setReferenceCounted(false)
                acquire()
            }
        }
        if (wifiLock?.isHeld != true) {
            val wm = applicationContext.getSystemService(WIFI_SERVICE) as? WifiManager
            @Suppress("DEPRECATION")
            val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                WifiManager.WIFI_MODE_FULL_LOW_LATENCY
            } else {
                WifiManager.WIFI_MODE_FULL_HIGH_PERF
            }
            wifiLock = wm?.createWifiLock(mode, "tgcalltunnel:wifi_lock")?.apply {
                setReferenceCounted(false)
                acquire()
            }
        }
    }

    private fun releaseLocks() {
        runCatching { if (wakeLock?.isHeld == true) wakeLock?.release() }
        wakeLock = null
        runCatching { if (wifiLock?.isHeld == true) wifiLock?.release() }
        wifiLock = null
    }

    private fun ensureChannel() {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val ch = NotificationChannel(
            CHANNEL_ID,
            "TgCallTunnel Статус VPN",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "Скорость и статус звонков TgCallTunnel"
            setShowBadge(false)
            setSound(null, null)
            enableVibration(false)
            lockscreenVisibility = Notification.VISIBILITY_PUBLIC
        }
        nm.createNotificationChannel(ch)
    }

    private fun buildNotification(contentText: String): Notification {
        val openPending = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        val stopPending = PendingIntent.getService(
            this,
            1,
            Intent(this, TunnelForegroundService::class.java).apply { action = ACTION_STOP },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setContentTitle("TgCallTunnel")
            .setContentText(contentText)
            .setSmallIcon(R.drawable.ic_stat_vpn)
            .setContentIntent(openPending)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .addAction(R.drawable.ic_stop, "Отключить", stopPending)
            .build()
    }

    private fun promoteForeground(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notification)
        }
    }

    override fun onDestroy() {
        notifJob?.cancel()
        netRecoveryJob?.cancel()
        screenReceiver?.let { runCatching { unregisterReceiver(it) } }
        networkCallback?.let { cb -> runCatching { connectivityManager?.unregisterNetworkCallback(cb) } }
        releaseLocks()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        const val CHANNEL_ID = "tgcall_vpn_status"
        const val NOTIF_ID = 101
        const val ACTION_START = "org.tgcalltunnel.client.START"
        const val ACTION_STOP = "org.tgcalltunnel.client.STOP"
    }
}

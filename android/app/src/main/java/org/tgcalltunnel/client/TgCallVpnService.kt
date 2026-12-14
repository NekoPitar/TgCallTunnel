package org.tgcalltunnel.client

import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log

/**
 * VpnService establishing the TUN interface for L4 tun2socks routing.
 * ALWAYS adds addDisallowedApplication(packageName) so MTProto Fake-TLS connections never loop into VPN.
 */
class TgCallVpnService : VpnService() {

    @Volatile
    private var tunPfd: ParcelFileDescriptor? = null

    override fun onCreate() {
        super.onCreate()
        instance = this
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return START_STICKY
    }

    override fun onRevoke() {
        AppRepository.appendLog("[VPN] Системное разрешение VPN отозвано пользователем или другим VPN")
        TunnelController.stop(applicationContext)
        stopSelf()
    }

    override fun onDestroy() {
        closeTun()
        if (instance === this) {
            instance = null
        }
        super.onDestroy()
    }

    fun establishTun(
        ip: String,
        prefix: Int,
        dnsServers: List<String>,
        mtu: Int,
        excludedApps: Set<String>,
        whitelistMode: Boolean
    ): ParcelFileDescriptor {
        if (prepare(this) != null) {
            error("VPN-разрешение не выдано системой")
        }

        val builder = Builder()
            .setSession("TgCallTunnel")
            .setMtu(mtu)
            .addAddress(ip, prefix)
            .addRoute("0.0.0.0", 0)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        for (dns in dnsServers) {
            val clean = dns.trim()
            if (clean.isNotEmpty()) {
                runCatching { builder.addDnsServer(clean) }
            }
        }

        // CRITICAL: prevent MTProto Fake-TLS socket loop!
        applySplitTunneling(builder, excludedApps, whitelistMode)

        closeTun()
        val pfd = builder.establish() ?: error("VpnService.Builder.establish() вернул null")
        tunPfd = pfd
        AppRepository.appendLog("[VPN] Поднят интерфейс TUN (ip=$ip/$prefix, mtu=$mtu, dns=${dnsServers.joinToString(",")})")
        return pfd
    }

    private fun applySplitTunneling(builder: Builder, selectedApps: Set<String>, whitelistMode: Boolean) {
        if (whitelistMode) {
            val validAllowed = selectedApps.filter { it != packageName && isInstalled(it) }
            if (validAllowed.isNotEmpty()) {
                for (pkg in validAllowed) {
                    runCatching { builder.addAllowedApplication(pkg) }
                }
                AppRepository.appendLog("[VPN] Split-Tunnel (белый список): ${validAllowed.size} приложений через VPN (само приложение исключено)")
                return
            }
            // Fallback to full tunnel excluding self if whitelist is empty
        }

        // Always exclude our own package so Go MTProto client connects directly via underlying network!
        runCatching { builder.addDisallowedApplication(packageName) }
            .onFailure { Log.e("TgCallVpnService", "Failed to exclude self package!", it) }

        var excludedCount = 0
        for (pkg in selectedApps) {
            if (pkg != packageName && isInstalled(pkg)) {
                if (runCatching { builder.addDisallowedApplication(pkg) }.isSuccess) {
                    excludedCount++
                }
            }
        }
        if (excludedCount > 0) {
            AppRepository.appendLog("[VPN] Split-Tunnel: исключено $excludedCount приложений + $packageName")
        } else {
            AppRepository.appendLog("[VPN] Исключён $packageName (защита от петли MTProto)")
        }
    }

    private fun isInstalled(pkg: String): Boolean = try {
        packageManager.getApplicationInfo(pkg, 0)
        true
    } catch (_: PackageManager.NameNotFoundException) {
        false
    }

    fun closeTun() {
        runCatching { tunPfd?.close() }
        tunPfd = null
    }

    companion object {
        @Volatile
        var instance: TgCallVpnService? = null
            private set
    }
}

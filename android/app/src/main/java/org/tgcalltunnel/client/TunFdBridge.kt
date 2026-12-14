package org.tgcalltunnel.client

import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.os.ParcelFileDescriptor
import android.os.Process
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

/**
 * Transfers the VpnService TUN ParcelFileDescriptor to libtgcallclient.so over an abstract
 * Unix domain socket using SCM_RIGHTS (LocalSocket.setFileDescriptorsForSend).
 * Go listens first (RecvTunFD) and Android connects after Builder.establish(), avoiding startup races.
 */
object TunFdBridge {
    private const val RETRY_DELAY_MS = 180L
    private const val MAX_ATTEMPTS = 30

    fun newSocketName(): String = "tgcall_tun_fd_${Process.myPid()}_${System.nanoTime()}"

    fun goSockPath(name: String): String = "@$name"

    suspend fun sendOnce(
        name: String,
        pfd: ParcelFileDescriptor,
        shouldContinue: () -> Boolean = { true }
    ): Boolean = withContext(Dispatchers.IO) {
        var lastErr: Throwable? = null
        for (attempt in 1..MAX_ATTEMPTS) {
            if (!shouldContinue()) {
                return@withContext false
            }
            var socket: LocalSocket? = null
            try {
                socket = LocalSocket()
                socket.connect(LocalSocketAddress(name, LocalSocketAddress.Namespace.ABSTRACT))
                socket.setFileDescriptorsForSend(arrayOf(pfd.fileDescriptor))
                socket.outputStream.write(1)
                socket.outputStream.flush()
                AppRepository.appendLog("[TUN] Файловый дескриптор TUN передан в Go-ядро (попытка #$attempt)")
                return@withContext true
            } catch (e: Exception) {
                lastErr = e
            } finally {
                runCatching { socket?.close() }
            }
            if (!shouldContinue()) {
                return@withContext false
            }
            delay(RETRY_DELAY_MS)
        }
        if (!shouldContinue()) {
            return@withContext false
        }
        throw IllegalStateException("TunFdBridge: не удалось передать TUN fd за $MAX_ATTEMPTS попыток", lastErr)
    }
}

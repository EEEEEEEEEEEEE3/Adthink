package com.adthink.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.util.Log
import com.adthink.engine.Engine
import kotlinx.coroutines.flow.MutableStateFlow

/**
 * DNS-only VpnService. Only the local DNS address is routed into the TUN, so
 * other device traffic stays outside the VPN. The Go engine reads the DNS
 * queries from the TUN and answers them through AdGuard dnsproxy upstreams.
 *
 * Configuration (blocklists, upstreams) and tunnel setup run on a worker
 * thread so large blocklists never block the main thread.
 */
class AdthinkVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.adthink.vpn.action.START"
        const val ACTION_STOP = "com.adthink.vpn.action.STOP"
        const val DNS_ADDR = "10.111.222.2"
        const val VPN_ADDR = "10.111.222.1"
        const val MTU = 1500
        private const val CHANNEL_ID = "adthink_status"
        private const val NOTIFICATION_ID = 1001
        private const val TAG = "AdthinkVPN"
        val running = MutableStateFlow(false)
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    @Volatile private var active = false
    @Volatile private var starting = false
    @Volatile private var wantStop = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopVpn()
                return START_NOT_STICKY
            }
            else -> startVpn()
        }
        return START_STICKY
    }

    private fun startVpn() {
        if (active || starting) return
        starting = true
        wantStop = false
        Thread({
            Log.i(TAG, "Starting VPN service")
            val store = AppStore(this)
            // Push upstreams + rules before the tunnel starts (blocking is fine here).
            if (!EngineBridge.apply(store)) {
                Log.w(TAG, "Engine config has an error; starting tunnel anyway")
            }
            if (wantStop) {
                mainHandler.post { starting = false }
                return@Thread
            }

            var establishError: String? = null
            val pfd: ParcelFileDescriptor? = try {
                Builder()
                    .setSession("Adthink")
                    .setMtu(MTU)
                    .addAddress(VPN_ADDR, 30)
                    .addDnsServer(DNS_ADDR)
                    .addRoute(DNS_ADDR, 32)
                    .establish()
            } catch (e: Exception) {
                establishError = e.message ?: e.javaClass.simpleName
                Log.e(TAG, "VPN establish() failed", e)
                null
            }
            if (pfd == null) {
                EngineBridge.reportError(
                    "Could not start the VPN tunnel: ${establishError ?: "establish() returned null"}. Check that another VPN or a device policy is not blocking Adthink."
                )
                mainHandler.post {
                    starting = false
                    active = false
                    running.value = false
                    stopSelf()
                }
                return@Thread
            }

            if (wantStop) {
                runCatching { pfd.close() }
                mainHandler.post { starting = false }
                return@Thread
            }

            val fd = pfd.detachFd()
            try {
                Engine.start(fd.toLong(), MTU.toLong(), DNS_ADDR)
                Log.i(TAG, "VPN tunnel is up")
                mainHandler.post {
                    starting = false
                    active = true
                    running.value = true
                    showNotification()
                }
            } catch (e: Exception) {
                Log.e(TAG, "Engine.start failed", e)
                runCatching { ParcelFileDescriptor.adoptFd(fd).close() }
                runCatching { Engine.stop() }
                EngineBridge.reportError("Could not start the DNS engine: ${e.message ?: "unknown error"}")
                mainHandler.post {
                    starting = false
                    active = false
                    running.value = false
                    stopSelf()
                }
            }
        }, "adthink-vpn-start").start()
    }

    private fun stopVpn() {
        wantStop = true
        starting = false
        runCatching { Engine.stop() }
        active = false
        running.value = false
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
        stopSelf()
    }

    private fun showNotification() {
        val nm = getSystemService(NotificationManager::class.java)
        runCatching {
            if (nm.getNotificationChannel(CHANNEL_ID) == null) {
                nm.createNotificationChannel(
                    NotificationChannel(CHANNEL_ID, "Adthink protection status", NotificationManager.IMPORTANCE_LOW)
                )
            }
        }
        val openIntent = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this, 1, Intent(this, AdthinkVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val notification: Notification = Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("Adthink is protecting your DNS")
            .setContentText("DNS filtering is active")
            .setSmallIcon(R.drawable.ic_stat_adthink)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .addAction(
                Notification.Action.Builder(
                    R.drawable.ic_stat_adthink, "Disconnect", stopIntent
                ).build()
            )
            .build()
        runCatching { startForeground(NOTIFICATION_ID, notification) }
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        if (active || starting) stopVpn()
        super.onDestroy()
    }
}

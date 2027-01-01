package com.adthink.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.database.ContentObserver
import android.net.ConnectivityManager
import android.net.Network
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.provider.Settings
import android.system.OsConstants
import android.util.Log
import androidx.core.app.ServiceCompat
import com.adthink.engine.Engine
import kotlinx.coroutines.flow.MutableStateFlow

/**
 * DNS VPN service with two modes:
 * - Normal mode: DNS-only. Only the local DNS address is routed into the TUN,
 *   so other device traffic stays outside the VPN. The native Rust engine reads
 *   the DNS queries from the TUN and forwards them to the configured upstreams.
 * - Lockdown mode (Always-on VPN + "Block connections without VPN"): the
 *   system blocks every packet that does not leave through the VPN, so the
 *   service routes all IPv4/IPv6 traffic into the TUN. The engine answers
 *   DNS and forwards other TCP/UDP traffic (full tunnel). Without this, the
 *   device would have no internet at all.
 *
 * The service setup follows Rethink DNS (which works on One UI 9 / Android 16):
 * a foreground service with type systemExempted (fallback connectedDevice),
 * startForeground called at once, establish() on the main thread, a configure
 * intent, and allowFamily for IPv4/IPv6 in DNS-only mode.
 */
class AdthinkVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.adthink.vpn.action.START"
        const val ACTION_STOP = "com.adthink.vpn.action.STOP"
        const val DNS_ADDR = "10.111.222.2"
        const val VPN_ADDR = "10.111.222.1"
        const val VPN_ADDR6 = "fd10:1111:2222::1"
        const val MTU = 1500
        private const val CHANNEL_ID = "adthink_status"
        private const val NOTIFICATION_ID = 1001
        private const val TAG = "AdthinkVPN"
        val running = MutableStateFlow(false)
    }

    private val mainHandler = Handler(Looper.getMainLooper())
    private var netCallback: ConnectivityManager.NetworkCallback? = null
    @Volatile private var active = false
    @Volatile private var starting = false
    @Volatile private var wantStop = false
    @Volatile private var fullTunnel = false
    private var lockdownObserver: ContentObserver? = null
    private var lastEstablishError: String? = null

    // While connected, VpnService.isLockdownEnabled() reports whether the
    // system currently applies lockdown to this VPN (it returns false before
    // the first tunnel exists). Poll it while the tunnel is up so changes of
    // "Block connections without VPN" are always seen.
    private val lockdownCheck = object : Runnable {
        override fun run() {
            maybeReestablishForLockdownChange()
            if (!wantStop && (active || starting)) {
                mainHandler.postDelayed(this, 1500)
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        registerLockdownObserver()
        mainHandler.postDelayed(lockdownCheck, 1500)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // A null intent means the system restarted the service after a process
        // kill. Do not start a tunnel without the user tapping Connect.
        if (intent == null) {
            stopVpn()
            return START_NOT_STICKY
        }
        when (intent.action) {
            ACTION_STOP -> stopVpn()
            else -> {
                // If the system re-delivers the VPN intent while a tunnel is
                // up, keep the live tunnel unless the lockdown mode changed.
                if (active && !starting) {
                    val lockdown = lockdownNow()
                    if (lockdown != fullTunnel && !wantStop) {
                        Log.i(TAG, "onStartCommand: lockdown mode changed (lockdown=$lockdown, fullTunnel=$fullTunnel); re-establishing tunnel")
                        reestablishTunnel(lockdown)
                    }
                } else {
                    startVpn()
                }
            }
        }
        return START_NOT_STICKY
    }

    /**
     * True when the system currently applies always-on lockdown to this VPN.
     * VpnService.isLockdownEnabled() returns false until a tunnel is already
     * established, so only call this while connected or right after
     * establish() (the service rebuilds the tunnel when this turns true).
     */
    private fun lockdownNow(): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && runCatching { isLockdownEnabled }.getOrDefault(false)

    /**
     * Watches the always-on VPN settings. When the user turns "Block
     * connections without VPN" on or off while a tunnel is already running,
     * Android applies the new policy to the existing TUN without calling
     * establish() again. We must rebuild the tunnel ourselves so its routes
     * (full tunnel vs DNS-only) and the engine mode match the new lockdown
     * state; otherwise all non-DNS traffic is blocked in lockdown.
     */
    private fun registerLockdownObserver() {
        if (lockdownObserver != null) return
        val observer = object : ContentObserver(mainHandler) {
            override fun onChange(selfChange: Boolean, uri: Uri?) {
                super.onChange(selfChange, uri)
                maybeReestablishForLockdownChange()
            }
        }
        // Settings.Secure.ALWAYS_ON_VPN_APP / ALWAYS_ON_VPN_LOCKDOWN are hidden
        // framework constants; use the same key strings directly.
        for (key in listOf("always_on_vpn_app", "always_on_vpn_lockdown")) {
            runCatching {
                contentResolver.registerContentObserver(Settings.Secure.getUriFor(key), false, observer)
            }.onFailure { Log.w(TAG, "Could not observe setting $key", it) }
        }
        lockdownObserver = observer
    }

    private fun unregisterLockdownObserver() {
        val observer = lockdownObserver ?: return
        lockdownObserver = null
        runCatching { contentResolver.unregisterContentObserver(observer) }
    }

    private fun maybeReestablishForLockdownChange() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return
        if (!active || starting || wantStop) return
        val lockdown = lockdownNow()
        if (lockdown == fullTunnel) return
        Log.i(TAG, "Lockdown mode changed while connected (lockdown=$lockdown, fullTunnel=$fullTunnel); re-establishing tunnel")
        reestablishTunnel(lockdown)
    }

    private fun reestablishTunnel(desiredFullTunnel: Boolean) {
        if (starting || wantStop) return
        starting = true
        active = false
        // Stop the running engine first: it closes the old TUN fd, so the next
        // Builder.establish() can create a fresh TUN with the new routes.
        runCatching { Engine.stop() }
        mainHandler.post { establishTunnel(desiredFullTunnel) }
    }

    private fun startVpn() {
        if (active || starting) return
        starting = true
        wantStop = false
        startNetworkTracking()
        // Android 14+ and One UI require startForeground within 5 seconds,
        // with a service type that is declared in the manifest.
        if (!promoteToForeground()) {
            starting = false
            return
        }
        mainHandler.removeCallbacks(lockdownCheck)
        mainHandler.postDelayed(lockdownCheck, 1500)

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
            // Rethink calls Builder.establish() on the main thread. Do the same.
            mainHandler.post { establishTunnel() }
        }, "adthink-vpn-start").start()
    }

    private fun promoteToForeground(): Boolean {
        val notif = buildStartupNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val err1 = startForegroundWithType(ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED, notif)
            if (err1 == null) return true
            Log.w(TAG, "systemExempted type failed ($err1); trying connectedDevice")
            val err2 = startForegroundWithType(ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE, notif)
            if (err2 == null) return true
            Log.e(TAG, "startForeground failed: $err1 / $err2")
            failStart("Could not start the foreground service: $err2")
            return false
        }
        return try {
            startForeground(NOTIFICATION_ID, notif)
            true
        } catch (e: Exception) {
            Log.e(TAG, "startForeground failed", e)
            failStart("Could not start the foreground service: ${e.message ?: e.javaClass.simpleName}")
            false
        }
    }

    private fun startForegroundWithType(type: Int, notif: Notification): String? {
        return try {
            ServiceCompat.startForeground(this, NOTIFICATION_ID, notif, type)
            null
        } catch (e: Exception) {
            "${e.javaClass.simpleName}: ${e.message}"
        }
    }

    private fun failStart(message: String) {
        EngineBridge.reportError(message)
        mainHandler.post {
            starting = false
            active = false
            fullTunnel = false
            running.value = false
            stopNetworkTracking()
            runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
            stopSelf()
        }
    }

    /**
     * Builds the VPN interface. In full-tunnel mode (lockdown) it adds IPv6
     * and default IPv4/IPv6 routes so all traffic enters the TUN; otherwise
     * only DNS is routed (DNS-only mode).
     */
    private fun establishInterface(full: Boolean): ParcelFileDescriptor? {
        Log.i(TAG, "Establishing tunnel (lockdown=$full)")
        return try {
            val configureIntent = PendingIntent.getActivity(
                this, 0, Intent(this, MainActivity::class.java),
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            val builder = Builder()
                .setSession("Adthink")
                .setMtu(MTU)
                .addAddress(VPN_ADDR, 30)
                .addDnsServer(DNS_ADDR)
                .addRoute(DNS_ADDR, 32)
                .setConfigureIntent(configureIntent)
            // setMetered was added in API 29; minSdk is 26.
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }
            if (full) {
                // Full tunnel: carry all IPv4 and IPv6 traffic.
                builder.addAddress(VPN_ADDR6, 64)
                builder.addRoute("0.0.0.0", 0)
                builder.addRoute("::", 0)
            }
            // Keep Adthink's own DNS upstream sockets outside the VPN (same as
            // Rethink). Without this, some Samsung builds route the engine's
            // DoH/DoH3 traffic into the VPN and every lookup fails.
            try {
                builder.addDisallowedApplication(packageName)
            } catch (e: PackageManager.NameNotFoundException) {
                Log.w(TAG, "Could not exclude own package from VPN", e)
            } catch (e: Exception) {
                Log.w(TAG, "addDisallowedApplication failed", e)
            }
            if (!full) {
                // DNS-only mode: let apps that support it bypass the VPN.
                try {
                    builder.allowBypass()
                } catch (e: Exception) {
                    Log.w(TAG, "allowBypass failed", e)
                }
            }
            // Follow the current active network so Wi-Fi <-> mobile switches
            // keep working while the VPN is up.
            val cm = getSystemService(ConnectivityManager::class.java)
            val activeNet = cm?.activeNetwork
            if (activeNet != null) {
                builder.setUnderlyingNetworks(arrayOf(activeNet))
            } else {
                builder.setUnderlyingNetworks(null)
            }
            if (!full && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                // DNS-only VPN: IPv4 and IPv6 traffic that is not DNS bypasses
                // the tunnel (same as Rethink's DNS-only mode). Without this,
                // IPv6 apps can fail while the VPN is on.
                builder.allowFamily(OsConstants.AF_INET)
                builder.allowFamily(OsConstants.AF_INET6)
            }
            builder.establish()
        } catch (e: Exception) {
            lastEstablishError = e.message ?: e.javaClass.simpleName
            Log.e(TAG, "VPN establish() failed", e)
            null
        }
    }

    private fun establishTunnel(forcedFull: Boolean? = null) {
        if (wantStop) {
            starting = false
            return
        }
        lastEstablishError = null
        // Lockdown (Always-on VPN + "Block connections without VPN") blocks
        // every packet that does not leave through the VPN. A DNS-only tunnel
        // would leave the device without internet, so in lockdown route all
        // traffic into the TUN and let the engine forward it (full tunnel).
        // Android exempts the VPN app itself from lockdown, so the engine's
        // upstream sockets still work.
        var full = forcedFull ?: false
        var pfd = establishInterface(full)
        // Before the first tunnel exists VpnService.isLockdownEnabled() always
        // returns false. After establish() the system knows this VPN, so check
        // again: if lockdown is active, replace the DNS-only tunnel with a full
        // tunnel right away.
        if (pfd != null && forcedFull == null && !full && lockdownNow()) {
            Log.i(TAG, "Lockdown is active; rebuilding tunnel as full tunnel")
            runCatching { pfd.close() }
            full = true
            pfd = establishInterface(true)
        }
        if (pfd == null) {
            failStart(
                "Could not start the VPN tunnel: ${lastEstablishError ?: "establish() returned null"}. Check that another VPN or a device policy is not blocking Adthink."
            )
            return
        }
        if (wantStop) {
            runCatching { pfd.close() }
            starting = false
            return
        }
        fullTunnel = full
        val startFull = full
        val tun = pfd
        Thread({
            val fd = tun.detachFd()
            try {
                if (startFull) {
                    Engine.startFullTunnel(fd.toLong(), MTU.toLong(), DNS_ADDR)
                } else {
                    Engine.start(fd.toLong(), MTU.toLong(), DNS_ADDR)
                }
                if (wantStop) {
                    // Disconnect arrived while the engine was starting.
                    Log.i(TAG, "Stop requested during engine start; stopping tunnel")
                    runCatching { Engine.stop() }
                    mainHandler.post {
                        starting = false
                        active = false
                        fullTunnel = false
                        running.value = false
                        stopNetworkTracking()
                        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
                        stopSelf()
                    }
                    return@Thread
                }
                Log.i(TAG, if (startFull) "VPN tunnel is up (full tunnel)" else "VPN tunnel is up")
                mainHandler.post {
                    if (wantStop) {
                        runCatching { Engine.stop() }
                        starting = false
                        active = false
                        fullTunnel = false
                        running.value = false
                        stopNetworkTracking()
                        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
                        stopSelf()
                        return@post
                    }
                    starting = false
                    active = true
                    running.value = true
                    updateNotification()
                }
            } catch (e: Exception) {
                Log.e(TAG, "Engine start failed", e)
                runCatching { ParcelFileDescriptor.adoptFd(fd).close() }
                runCatching { Engine.stop() }
                failStart("Could not start the DNS engine: ${e.message ?: "unknown error"}")
            }
        }, "adthink-engine-start").start()
    }

    private fun startNetworkTracking() {
        if (netCallback != null) return
        runCatching {
            val cm = getSystemService(ConnectivityManager::class.java) ?: return
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    mainHandler.post {
                        runCatching { setUnderlyingNetworks(arrayOf(network)) }
                    }
                }

                override fun onLost(network: Network) {
                    // Keep the remaining active network (or let the system pick
                    // one) when the default network goes away.
                    mainHandler.post {
                        val active = runCatching { cm.activeNetwork }.getOrNull()
                        runCatching { setUnderlyingNetworks(active?.let { arrayOf(it) }) }
                    }
                }
            }
            netCallback = cb
            cm.registerDefaultNetworkCallback(cb)
        }
    }

    private fun stopNetworkTracking() {
        val cb = netCallback ?: return
        netCallback = null
        runCatching {
            getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb)
        }
    }

    private fun stopVpn() {
        wantStop = true
        starting = false
        stopNetworkTracking()
        runCatching { Engine.stop() }
        active = false
        fullTunnel = false
        running.value = false
        runCatching { stopForeground(STOP_FOREGROUND_REMOVE) }
        stopSelf()
    }

    private fun ensureChannel(nm: NotificationManager) {
        if (nm.getNotificationChannel(CHANNEL_ID) == null) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "Adthink protection status", NotificationManager.IMPORTANCE_LOW)
            )
        }
    }

    private fun buildNotification(text: String): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        // A missing channel makes startForeground fail; create it synchronously.
        runCatching { ensureChannel(nm) }
        if (runCatching { nm.getNotificationChannel(CHANNEL_ID) }.getOrNull() == null) {
            runCatching { ensureChannel(nm) }
        }
        val openIntent = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = PendingIntent.getService(
            this, 1, Intent(this, AdthinkVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("Adthink")
            .setContentText(text)
            .setSmallIcon(R.drawable.ic_stat_adthink)
            .setContentIntent(openIntent)
            .setOngoing(true)
            .addAction(
                Notification.Action.Builder(
                    R.drawable.ic_stat_adthink, "Disconnect", stopIntent
                ).build()
            )
            .build()
    }

    private fun buildStartupNotification(): Notification = buildNotification("Starting DNS protection…")

    private fun updateNotification() {
        runCatching {
            val nm = getSystemService(NotificationManager::class.java)
            val text = if (fullTunnel) "Lockdown: all traffic goes through Adthink" else "DNS filtering is active"
            nm.notify(NOTIFICATION_ID, buildNotification(text))
        }
    }

    override fun onRevoke() {
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        mainHandler.removeCallbacks(lockdownCheck)
        unregisterLockdownObserver()
        if (active || starting) stopVpn()
        stopNetworkTracking()
        super.onDestroy()
    }
}

package com.adthink.vpn

import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import com.adthink.vpn.ui.AdthinkApp
import com.adthink.vpn.ui.AdthinkTheme

class MainActivity : ComponentActivity() {
    private companion object {
        const val TAG = "AdthinkVPN"
    }

    private val store by lazy { AppStore(applicationContext) }
    private val mainHandler = Handler(Looper.getMainLooper())
    private var consentInFlight = false

    private val vpnConsent = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
        consentInFlight = false
        if (result.resultCode == RESULT_OK) {
            Log.i(TAG, "VPN consent granted")
            startVpnService()
        } else {
            Log.w(TAG, "VPN consent not granted (result=${result.resultCode})")
            EngineBridge.reportError(
                "VPN permission was not granted. Tap Connect and choose OK in the connection request."
            )
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            AdthinkTheme {
                AdthinkApp(
                    store = store,
                    onConnect = { connect() },
                    onDisconnect = { disconnect() },
                )
            }
        }
    }

    private fun connect() {
        if (consentInFlight) return
        // Ask for VPN permission first. Asking for the notification permission
        // first and opening the VPN consent from its callback can drop the VPN
        // dialog on some Samsung builds. On Android 13+ the VPN still runs
        // when notifications are off; the user can allow them in Settings.
        mainHandler.post { proceedConnect() }
    }

    private fun proceedConnect() {
        val consent = try {
            VpnService.prepare(this)
        } catch (e: Exception) {
            Log.e(TAG, "VpnService.prepare failed", e)
            EngineBridge.reportError("Could not request VPN permission: ${e.message ?: e.javaClass.simpleName}")
            return
        }
        if (consent != null) {
            try {
                consentInFlight = true
                Log.i(TAG, "Showing VPN consent dialog")
                vpnConsent.launch(consent)
            } catch (e: Exception) {
                consentInFlight = false
                Log.e(TAG, "Could not show VPN consent dialog", e)
                EngineBridge.reportError(
                    "This device did not open the VPN consent dialog. Check that another VPN, Always-on VPN, or a device policy does not block it."
                )
            }
        } else {
            Log.i(TAG, "VPN already allowed; starting service")
            startVpnService()
        }
    }

    private fun startVpnService() {
        // The service applies stored upstreams and rules on its worker thread.
        val intent = Intent(this, AdthinkVpnService::class.java).setAction(AdthinkVpnService.ACTION_START)
        try {
            startService(intent)
        } catch (e: Exception) {
            Log.e(TAG, "startService failed", e)
            EngineBridge.reportError("Could not start the VPN service: ${e.message ?: e.javaClass.simpleName}")
        }
    }

    private fun disconnect() {
        val intent = Intent(this, AdthinkVpnService::class.java).setAction(AdthinkVpnService.ACTION_STOP)
        try {
            startService(intent)
        } catch (e: Exception) {
            Log.e(TAG, "stopService failed", e)
            EngineBridge.reportError("Could not stop the VPN service: ${e.message ?: e.javaClass.simpleName}")
        }
    }
}

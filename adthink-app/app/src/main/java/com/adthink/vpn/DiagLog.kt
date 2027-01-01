package com.adthink.vpn

import android.content.Context
import android.os.Build
import android.util.Log
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * In-app diagnostics log for Settings -> Error logs.
 *
 * Records VPN service events, network changes and engine errors with a
 * timestamp. Lines are kept in memory and appended to a small file in the app
 * data dir, so the log still has the events from before a crash or restart.
 * The user can copy the whole log and send it back.
 */
object DiagLog {
    private const val TAG = "AdthinkDiag"
    private const val FILE_NAME = "adthink_events.log"
    private const val MAX_LINES = 400
    private const val MAX_FILE_BYTES = 128 * 1024L

    private val lock = Any()
    private val lines = ArrayDeque<String>()
    private val fmt = SimpleDateFormat("MM-dd HH:mm:ss.SSS", Locale.US)
    private var file: File? = null
    private var header: String = ""
    private var loaded = false

    /** Loads old lines and writes the device/app header once per process. */
    fun init(context: Context) {
        synchronized(lock) {
            if (loaded) return
            loaded = true
            val app = context.applicationContext
            file = File(app.filesDir, FILE_NAME)
            runCatching {
                val f = file!!
                if (f.exists()) {
                    f.readLines().takeLast(MAX_LINES).forEach { lines.addLast(it) }
                }
            }
            val version = runCatching {
                val pm = app.packageManager
                val info = pm.getPackageInfo(app.packageName, 0)
                val code = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    info.longVersionCode
                } else {
                    @Suppress("DEPRECATION")
                    info.versionCode.toLong()
                }
                "${info.versionName} ($code)"
            }.getOrDefault("unknown")
            header = "Adthink $version | ${Build.MANUFACTURER} ${Build.MODEL} | " +
                "Android ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT}) | " +
                Build.SUPPORTED_ABIS.joinToString(",")
            appendLocked("${fmt.format(Date())} [app] process started: $header")
        }
    }

    fun log(category: String, message: String) {
        Log.i(TAG, "$category: $message")
        append(category, message, error = false)
    }

    fun error(category: String, message: String) {
        Log.e(TAG, "$category: $message")
        append(category, message, error = true)
    }

    private fun append(category: String, message: String, error: Boolean) {
        val tag = if (error) "ERROR:$category" else category
        val line = "${fmt.format(Date())} [$tag] $message"
        synchronized(lock) {
            if (!loaded) {
                lines.addLast(line)
                while (lines.size > MAX_LINES) lines.removeFirst()
                return
            }
            appendLocked(line)
        }
    }

    private fun appendLocked(line: String) {
        lines.addLast(line)
        while (lines.size > MAX_LINES) lines.removeFirst()
        val f = file ?: return
        runCatching {
            f.appendText(line + "\n")
            if (f.length() > MAX_FILE_BYTES) {
                f.writeText(lines.joinToString("\n", postfix = "\n"))
            }
        }
    }

    fun count(): Int = synchronized(lock) { lines.size }

    fun clear() {
        synchronized(lock) {
            lines.clear()
            runCatching { file?.writeText("") }
        }
    }

    /** Recent app events as plain text. */
    fun eventsText(): String = synchronized(lock) {
        if (lines.isEmpty()) "(no events yet)" else lines.joinToString("\n")
    }

    /**
     * Full text for the copy button: device header, app events and the native
     * engine log.
     */
    fun dump(context: Context, nativeLog: String): String {
        init(context)
        val sb = StringBuilder()
        sb.append("=== Adthink diagnostics ===\n")
        sb.append("Copied: ").append(SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US).format(Date())).append('\n')
        sb.append("Device: ").append(Build.MANUFACTURER).append(' ').append(Build.MODEL)
            .append(" | Android ").append(Build.VERSION.RELEASE)
            .append(" (SDK ").append(Build.VERSION.SDK_INT).append(") | ")
            .append(Build.SUPPORTED_ABIS.joinToString(",")).append('\n')
        if (header.isNotEmpty()) sb.append("App: ").append(header).append('\n')
        sb.append("\n=== App events ===\n")
        sb.append(eventsText()).append('\n')
        sb.append("\n=== Native engine ===\n")
        sb.append(nativeLog.trim().ifEmpty { "(no native log yet)" }).append('\n')
        return sb.toString()
    }
}

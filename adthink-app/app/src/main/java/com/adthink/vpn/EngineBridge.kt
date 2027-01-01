package com.adthink.vpn

import com.adthink.engine.Engine
import kotlinx.coroutines.flow.MutableStateFlow
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.Executors

data class EngineStats(
    val total: Long = 0,
    val blocked: Long = 0,
    val allowed: Long = 0,
    val errors: Long = 0,
    val avgMs: Double = 0.0,
    val cacheHits: Long = 0,
    val staleHits: Long = 0,
)

data class QueryLogItem(
    val time: Long,
    val domain: String,
    val type: String,
    val blocked: Boolean,
    val latencyMs: Long,
    val result: String,
    val detail: String,
)

/** Small wrapper around the native Adthink engine (AdGuard dnsproxy inside). */
object EngineBridge {
    /** Last error surfaced to the UI; null when the last apply succeeded. */
    val lastError = MutableStateFlow<String?>(null)

    /** Unique block-rule count reported by the engine, when known. */
    val blockRuleCount = MutableStateFlow<Int?>(null)

    // Single background worker so blocklist reads/parsing and upstream setup never
    // run on the main thread, while still applying changes in order.
    private val exec = Executors.newSingleThreadExecutor { r ->
        Thread(r, "adthink-engine-apply").apply { isDaemon = true }
    }

    fun reportError(message: String) {
        DiagLog.error("error", message)
        lastError.value = message
    }

    fun clearError() {
        lastError.value = null
    }

    /** Applies the stored configuration to the engine on a worker thread. */
    fun applyAsync(store: AppStore) {
        exec.execute { apply(store) }
    }

    /**
     * Pushes upstreams, QoS settings and rules to the native engine. Blocking:
     * call it from a worker thread (or via [applyAsync]). Returns true on success
     * and records the failure in [lastError] otherwise.
     */
    @Synchronized
    fun apply(store: AppStore): Boolean {
        var err: String? = null
        val profile = store.selectedProfile()
        if (profile.urls.isNotEmpty()) {
            val qos = store.qos()
            runCatching {
                // QoS first: it sets the bootstrap servers the upstreams use.
                Engine.setQos(
                    qos.cacheEnabled,
                    qos.cacheEntries.toLong(),
                    qos.minTtlSec.toLong(),
                    qos.maxTtlSec.toLong(),
                    qos.bootstrap,
                    qos.staleOnError,
                )
                Engine.setUpstreams(
                    profile.urls.joinToString(","),
                    profile.mode,
                    qos.timeoutMs.toLong(),
                    qos.preferIpv6,
                    qos.insecure,
                )
            }.onFailure {
                err = "DNS/QoS config error: ${it.message ?: it.javaClass.simpleName}"
            }
        } else {
            err = "No DNS server configured"
        }
        runCatching {
            val count = Engine.setRules(store.composeBlockRules(), store.composeAllowRules())
            blockRuleCount.value = count.toInt()
        }.onFailure {
            if (err == null) err = "Blocklist error: ${it.message ?: it.javaClass.simpleName}"
        }
        if (err != null) {
            DiagLog.error("engine", "apply failed: $err")
        } else {
            DiagLog.log("engine", "config applied: servers=${profile.urls.size} mode=${profile.mode} rules=${blockRuleCount.value ?: 0}")
        }
        lastError.value = err
        return err == null
    }

    fun isEngineRunning(): Boolean = runCatching { Engine.running() }.getOrDefault(true)

    fun stats(): EngineStats = runCatching {
        val o = JSONObject(Engine.statsJson())
        EngineStats(
            total = o.optLong("total", 0),
            blocked = o.optLong("blocked", 0),
            allowed = o.optLong("allowed", 0),
            errors = o.optLong("errors", 0),
            avgMs = o.optDouble("avgMs", 0.0),
            cacheHits = o.optLong("cacheHits", 0),
            staleHits = o.optLong("staleHits", 0),
        )
    }.getOrDefault(EngineStats())

    fun queryLog(limit: Int = 200): List<QueryLogItem> = runCatching {
        val arr = JSONArray(Engine.queryLogJson(limit.toLong()))
        val out = ArrayList<QueryLogItem>(arr.length())
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            out.add(
                QueryLogItem(
                    time = o.optLong("time", 0),
                    domain = o.optString("domain", ""),
                    type = o.optString("type", "A"),
                    blocked = o.optBoolean("blocked", false),
                    latencyMs = o.optLong("latencyMs", 0),
                    result = o.optString("result", "ok"),
                    detail = o.optString("detail", ""),
                )
            )
        }
        out
    }.getOrDefault(emptyList())

    fun version(): String = runCatching { Engine.version() }.getOrDefault("Adthink Engine")

    /** Native engine event/error log (for Settings -> Error logs). */
    fun diagLog(): String = runCatching { Engine.diagLog() }.getOrDefault("")

    fun clearLog() {
        runCatching { Engine.clearQueryLog() }
    }
}

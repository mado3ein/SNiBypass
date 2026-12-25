package ir.snibypass.data

import android.content.Context
import android.content.SharedPreferences
import ir.snibypass.core.BypassMethod
import ir.snibypass.core.FragmentPlan
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONArray
import org.json.JSONObject

/** One upstream endpoint in the pool: the user's own server IP:port. */
data class PoolEntry(
    val host: String,
    val port: Int = 443,
    /** True for shipped sample IPs that are NOT the user's server. */
    val sample: Boolean = false,
    val latencyMs: Long? = null,
    val healthy: Boolean? = null,
    val errors: Int = 0,
) {
    val label: String get() = "$host:$port"

    fun toJson(): JSONObject = JSONObject()
        .put("host", host)
        .put("port", port)
        .put("sample", sample)

    companion object {
        fun fromJson(obj: JSONObject): PoolEntry? {
            val host = obj.optString("host").trim()
            if (host.isEmpty()) return null
            return PoolEntry(
                host = host,
                port = obj.optInt("port", 443).coerceIn(1, 65535),
                sample = obj.optBoolean("sample", false),
            )
        }

        /** Persian/Arabic-Indic digits -> ASCII, so fa keyboards work. */
        fun normalizeDigits(text: String): String = buildString(text.length) {
            for (c in text) append(
                when (c) {
                    in '\u06F0'..'\u06F9' -> '0' + (c - '\u06F0')
                    in '\u0660'..'\u0669' -> '0' + (c - '\u0660')
                    else -> c
                },
            )
        }

        /** Parse "1.2.3.4", "1.2.3.4:8443" or a hostname. Null if invalid. */
        fun parse(text: String, defaultPort: Int = 443): PoolEntry? {
            val raw = normalizeDigits(text).trim()
            if (raw.isEmpty()) return null
            val host: String
            val port: Int
            val colon = raw.lastIndexOf(':')
            if (colon > 0 && raw.indexOf(':') == colon) {
                host = raw.substring(0, colon).trim()
                port = raw.substring(colon + 1).trim().toIntOrNull() ?: return null
            } else {
                host = raw
                port = defaultPort
            }
            if (host.isEmpty() || port !in 1..65535) return null
            if (!host.all { it.isLetterOrDigit() || it == '.' || it == '-' || it == '_' }) {
                return null
            }
            return PoolEntry(host = host, port = port)
        }
    }
}

data class AppSettings(
    val method: BypassMethod = BypassMethod.PATTNG,
    val listenPort: Int = 40443,
    val fragmentSize: Int = 64,
    val delayMs: Long = 10,
    /** Editable PattNG per-segment sizes, remainder appended automatically. */
    val pattngSizesText: String = FragmentPlan.pattngSegmentSizes().joinToString(","),
    val connectTimeoutMs: Int = 4000,
    val connectRetries: Int = 3,
    val pool: List<PoolEntry> = SAMPLE_POOL,
) {
    /** True while the pool still contains only shipped sample IPs. */
    val onlySamples: Boolean get() = pool.isEmpty() || pool.all { it.sample }

    companion object {
        /**
         * Sample endpoints shipped so the UI is not empty. They are NOT the
         * user's server: the relay forwards to pool IPs, so the user must
         * add their own server IP:port and remove these. The UI shows a
         * loud banner until that is done (desktop lesson).
         */
        val SAMPLE_POOL: List<PoolEntry> = listOf(
            PoolEntry("109.176.239.73", 443, sample = true),
            PoolEntry("109.176.239.74", 443, sample = true),
            PoolEntry("194.87.44.122", 443, sample = true),
            PoolEntry("83.217.195.7", 443, sample = true),
        )
    }
}

/** SharedPreferences-backed settings with a StateFlow for the UI/service. */
class SettingsStore(context: Context) {
    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences("snibypass", Context.MODE_PRIVATE)

    private val _settings = MutableStateFlow(load())
    val settings: StateFlow<AppSettings> = _settings.asStateFlow()

    private fun load(): AppSettings {
        val poolJson = prefs.getString(KEY_POOL, null)
        val pool = if (poolJson == null) {
            AppSettings.SAMPLE_POOL
        } else {
            runCatching {
                val arr = JSONArray(poolJson)
                List(arr.length()) { i -> PoolEntry.fromJson(arr.getJSONObject(i)) }
                    .filterNotNull()
            }.getOrDefault(AppSettings.SAMPLE_POOL)
        }
        return AppSettings(
            method = BypassMethod.fromId(prefs.getString(KEY_METHOD, null)),
            listenPort = prefs.getInt(KEY_LISTEN_PORT, 40443).coerceIn(1, 65535),
            fragmentSize = prefs.getInt(KEY_FRAGMENT_SIZE, 64).coerceIn(1, 4096),
            delayMs = prefs.getLong(KEY_DELAY_MS, 10).coerceIn(0, 1000),
            pattngSizesText = prefs.getString(KEY_PATTNG_SIZES, null)
                ?: FragmentPlan.pattngSegmentSizes().joinToString(","),
            connectTimeoutMs = prefs.getInt(KEY_CONNECT_TIMEOUT, 4000).coerceIn(500, 30000),
            connectRetries = prefs.getInt(KEY_CONNECT_RETRIES, 3).coerceIn(1, 10),
            pool = pool,
        )
    }

    fun update(transform: (AppSettings) -> AppSettings) {
        val next = transform(_settings.value)
        _settings.value = next
        val arr = JSONArray()
        next.pool.forEach { arr.put(it.toJson()) }
        prefs.edit()
            .putString(KEY_METHOD, next.method.id)
            .putInt(KEY_LISTEN_PORT, next.listenPort)
            .putInt(KEY_FRAGMENT_SIZE, next.fragmentSize)
            .putLong(KEY_DELAY_MS, next.delayMs)
            .putString(KEY_PATTNG_SIZES, next.pattngSizesText)
            .putInt(KEY_CONNECT_TIMEOUT, next.connectTimeoutMs)
            .putInt(KEY_CONNECT_RETRIES, next.connectRetries)
            .putString(KEY_POOL, arr.toString())
            .apply()
    }

    /** Add [entry] as the primary (first) pool endpoint, de-duplicated. */
    fun addPoolEntry(entry: PoolEntry) = update { s ->
        s.copy(pool = listOf(entry.copy(sample = false)) +
            s.pool.filterNot { it.host == entry.host && it.port == entry.port })
    }

    fun removePoolEntry(entry: PoolEntry) = update { s ->
        s.copy(pool = s.pool.filterNot { it.host == entry.host && it.port == entry.port })
    }

    /** Runtime probe results are kept in memory only (not persisted). */
    fun applyProbeResults(results: Map<String, Pair<Boolean, Long?>>) {
        _settings.value = _settings.value.copy(
            pool = _settings.value.pool.map { entry ->
                val r = results[entry.label] ?: return@map entry
                entry.copy(
                    healthy = r.first,
                    latencyMs = r.second,
                    errors = if (r.first) 0 else entry.errors + 1,
                )
            }
        )
    }

    private companion object {
        const val KEY_METHOD = "method"
        const val KEY_LISTEN_PORT = "listen_port"
        const val KEY_FRAGMENT_SIZE = "fragment_size"
        const val KEY_DELAY_MS = "delay_ms"
        const val KEY_PATTNG_SIZES = "pattng_sizes"
        const val KEY_CONNECT_TIMEOUT = "connect_timeout_ms"
        const val KEY_CONNECT_RETRIES = "connect_retries"
        const val KEY_POOL = "pool_json"
    }
}

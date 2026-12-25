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

/** Where a pool entry came from. */
enum class PoolSource(val id: String, val faLabel: String) {
    /** Fetched from an update link, like the Windows version. */
    LINK("link", "از لینک"),

    /** Typed in by the user. */
    MANUAL("manual", "دستی"),

    /** Shipped placeholder, not yet replaced by a link update. */
    SAMPLE("sample", "نمونه"),
    ;

    companion object {
        fun fromId(id: String?): PoolSource =
            entries.firstOrNull { it.id == id } ?: MANUAL
    }
}

/** One upstream endpoint in the pool. */
data class PoolEntry(
    val host: String,
    val port: Int = 443,
    val source: PoolSource = PoolSource.MANUAL,
    val latencyMs: Long? = null,
    val healthy: Boolean? = null,
    val errors: Int = 0,
) {
    val label: String get() = "$host:$port"

    /** True for shipped placeholder IPs not yet replaced via link update. */
    val sample: Boolean get() = source == PoolSource.SAMPLE

    fun toJson(): JSONObject = JSONObject()
        .put("host", host)
        .put("port", port)
        .put("source", source.id)
        .put("sample", sample)
        .put("latencyMs", latencyMs ?: JSONObject.NULL)
        .put("healthy", healthy ?: JSONObject.NULL)

    companion object {
        fun fromJson(obj: JSONObject): PoolEntry? {
            val host = obj.optString("host").trim()
            if (host.isEmpty()) return null
            val source = if (obj.has("source")) {
                PoolSource.fromId(obj.optString("source"))
            } else if (obj.optBoolean("sample", false)) {
                PoolSource.SAMPLE
            } else {
                PoolSource.MANUAL
            }
            return PoolEntry(
                host = host,
                port = obj.optInt("port", 443).coerceIn(1, 65535),
                source = source,
                latencyMs = if (obj.isNull("latencyMs")) {
                    null
                } else {
                    obj.optLong("latencyMs")
                },
                healthy = if (obj.isNull("healthy")) {
                    null
                } else {
                    obj.optBoolean("healthy")
                },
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
    /** Update-link URLs, one per line (Windows UPDATE_SOURCES parity). */
    val updateSourcesText: String = DEFAULT_UPDATE_SOURCES.joinToString("\n"),
    /** Epoch ms of the last successful link update, 0 = never. */
    val lastUpdateMs: Long = 0,
) {
    /** True while the pool still contains only shipped sample IPs. */
    val onlySamples: Boolean get() = pool.isEmpty() || pool.all { it.sample }

    val updateSources: List<String>
        get() = updateSourcesText.lines().map { it.trim() }.filter { it.isNotEmpty() }

    companion object {
        /** Same default source as the Windows version. */
        val DEFAULT_UPDATE_SOURCES: List<String> = listOf(
            "https://raw.githubusercontent.com/mado3ein/SNiBypass/main/ips.txt",
        )

        /** Auto-update on start when the list is older than this (Windows: 6h). */
        const val UPDATE_MAX_AGE_MS: Long = 6L * 60 * 60 * 1000

        /**
         * Placeholder endpoints shipped so the UI is not empty. They mirror
         * the current upstream ips.txt, but until the user runs the link
         * update (or adds an IP manually) they are treated as samples and
         * the relay refuses to start with only them.
         */
        val SAMPLE_POOL: List<PoolEntry> = listOf(
            PoolEntry("109.176.239.73", 443, PoolSource.SAMPLE),
            PoolEntry("109.176.239.74", 443, PoolSource.SAMPLE),
            PoolEntry("194.87.44.122", 443, PoolSource.SAMPLE),
            PoolEntry("83.217.195.7", 443, PoolSource.SAMPLE),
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
            updateSourcesText = prefs.getString(KEY_UPDATE_SOURCES, null)
                ?: AppSettings.DEFAULT_UPDATE_SOURCES.joinToString("\n"),
            lastUpdateMs = prefs.getLong(KEY_LAST_UPDATE, 0),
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
            .putString(KEY_UPDATE_SOURCES, next.updateSourcesText)
            .putLong(KEY_LAST_UPDATE, next.lastUpdateMs)
            .apply()
    }

    /** Add [entry] as the primary (first) pool endpoint, de-duplicated. */
    fun addPoolEntry(entry: PoolEntry) = update { s ->
        s.copy(pool = listOf(entry.copy(source = PoolSource.MANUAL)) +
            s.pool.filterNot { it.host == entry.host && it.port == entry.port })
    }

    fun removePoolEntry(entry: PoolEntry) = update { s ->
        s.copy(pool = s.pool.filterNot { it.host == entry.host && it.port == entry.port })
    }

    /**
     * Apply a successful link update: link entries (already probe-sorted)
     * replace samples and previous link entries; manual entries are kept
     * first so a hand-entered server is never lost by an update.
     */
    fun applyLinkUpdate(linkEntries: List<PoolEntry>) = update { s ->
        val manual = s.pool.filter { it.source == PoolSource.MANUAL }
        val merged = (manual + linkEntries)
            .distinctBy { it.label }
        s.copy(pool = merged, lastUpdateMs = System.currentTimeMillis())
    }

    /** Probe results are persisted and the pool is re-sorted fastest-first. */
    fun applyProbeResults(results: Map<String, Pair<Boolean, Long?>>) = update { s ->
        val probed = s.pool.map { entry ->
            val r = results[entry.label] ?: return@map entry
            entry.copy(
                healthy = r.first,
                latencyMs = r.second,
                errors = if (r.first) 0 else entry.errors + 1,
            )
        }
        s.copy(
            pool = probed.sortedWith(
                compareBy(
                    { entry: PoolEntry ->
                        when (entry.healthy) {
                            true -> 0
                            null -> 1
                            false -> 2
                        }
                    },
                    { entry: PoolEntry -> entry.latencyMs ?: Long.MAX_VALUE },
                ),
            ),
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
        const val KEY_UPDATE_SOURCES = "update_sources"
        const val KEY_LAST_UPDATE = "last_update_ms"
    }
}

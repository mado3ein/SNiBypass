package ir.snibypass.core

import ir.snibypass.data.PoolEntry
import ir.snibypass.data.PoolSource
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.withContext

/**
 * IP-list update from links — Android parity with the Windows updater
 * (`crates/snibypass-core/src/updater.rs` + `ips.rs`):
 * fetch -> parse (txt / JSON / JSON-lines) -> drop Cloudflare, private and
 * invalid -> TCP-probe -> sort by latency -> keep the fastest.
 * Nothing is replaced when the update fails or yields zero live IPs.
 */
object IpUpdater {

    const val MAX_SOURCE_BYTES = 2 * 1024 * 1024
    const val USER_AGENT = "SNiBypass/1.0 (+https://t.me/DevMado3ein)"

    /** Windows UPDATE_MAX default: keep the 12 fastest live IPs. */
    const val MAX_KEPT = 12

    /** Phone-sane cap on how many candidates get probed per update. */
    const val MAX_PROBED = 128

    private val CLOUDFLARE_V4 = listOf(
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
        "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
        "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
        "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    )

    data class ParseStats(
        var raw: Int = 0,
        var valid: Int = 0,
        var excludedCloudflare: Int = 0,
        var excludedPrivate: Int = 0,
        var excludedInvalid: Int = 0,
        var duplicates: Int = 0,
    ) {
        fun add(other: ParseStats) {
            raw += other.raw
            valid += other.valid
            excludedCloudflare += other.excludedCloudflare
            excludedPrivate += other.excludedPrivate
            excludedInvalid += other.excludedInvalid
            duplicates += other.duplicates
        }
    }

    data class Outcome(
        val ok: Boolean,
        /** Persian, user-facing summary (success or failure). */
        val messageFa: String,
        /** Live entries sorted fastest-first; empty when !ok. */
        val entries: List<PoolEntry> = emptyList(),
        val candidates: Int = 0,
        val alive: Int = 0,
    )

    // ------------------------------------------------------------ URL rules

    /** Turn GitHub blob / gist links into raw links; leave the rest alone. */
    fun normalizeSourceUrl(source: String): String {
        val text = source.trim().trim('"', '\'').replace(" ", "%20")
        if (text.isEmpty()) return ""
        stripGithubPrefix(text)?.let { rest ->
            val parts = rest.split('/')
            if (parts.size >= 4 && parts[2] == "blob") {
                return "https://raw.githubusercontent.com/${parts[0]}/${parts[1]}/" +
                    parts.drop(3).joinToString("/")
            }
            if (parts.size == 2 || (parts.size == 3 && parts[2].isEmpty())) {
                return "https://raw.githubusercontent.com/${parts[0]}/${parts[1]}" +
                    "/HEAD/README.md"
            }
        }
        stripPrefixCi(text, "https://gist.github.com/")
            ?.let { return gistRaw(it) }
        stripPrefixCi(text, "http://gist.github.com/")
            ?.let { return gistRaw(it) }
        stripPrefixCi(text, "github.com/")
            ?.let { return normalizeSourceUrl("https://github.com/$it") }
        return text
    }

    private fun gistRaw(rest: String): String {
        val parts = rest.trimEnd('/').split('/')
        return if (parts.size == 2) {
            "https://gist.githubusercontent.com/${parts[0]}/${parts[1]}/raw"
        } else {
            "https://gist.github.com/$rest"
        }
    }

    private fun stripPrefixCi(text: String, prefix: String): String? =
        if (text.length >= prefix.length &&
            text.substring(0, prefix.length).equals(prefix, ignoreCase = true)
        ) {
            text.substring(prefix.length)
        } else {
            null
        }

    private fun stripGithubPrefix(text: String): String? {
        for (prefix in listOf(
            "https://github.com/", "http://github.com/",
            "https://www.github.com/", "http://www.github.com/",
        )) {
            stripPrefixCi(text, prefix)?.let { return it }
        }
        return null
    }

    /** Cache-buster for GitHub raw URLs so a new commit is seen at once. */
    fun freshFetchUrl(url: String, stampMs: Long = System.currentTimeMillis()): String {
        val isGithubRaw = url.contains("://raw.githubusercontent.com/") ||
            url.contains("://gist.githubusercontent.com/")
        if (!isGithubRaw) return url
        val sep = if (url.contains('?')) '&' else '?'
        return "$url${sep}t=$stampMs"
    }

    // ------------------------------------------------------------- IP rules

    /** Parse "a.b.c.d" into a 32-bit value, or null. */
    fun ipv4ToLong(host: String): Long? {
        val parts = host.split('.')
        if (parts.size != 4) return null
        var value = 0L
        for (part in parts) {
            if (part.isEmpty() || part.length > 3 || !part.all { it.isDigit() }) {
                return null
            }
            val octet = part.toInt()
            if (octet > 255) return null
            value = (value shl 8) or octet.toLong()
        }
        return value
    }

    fun isCloudflareIp(host: String): Boolean {
        val addr = ipv4ToLong(host) ?: return false
        return CLOUDFLARE_V4.any { cidr ->
            val slash = cidr.indexOf('/')
            val base = ipv4ToLong(cidr.substring(0, slash)) ?: return@any false
            val bits = cidr.substring(slash + 1).toInt()
            val mask = if (bits == 0) 0L else (0xFFFFFFFFL shl (32 - bits)) and 0xFFFFFFFFL
            (addr and mask) == (base and mask)
        }
    }

    /** Public IPv4 check mirroring the Windows core. */
    fun isPublicIpv4(host: String): Boolean {
        val addr = ipv4ToLong(host) ?: return false
        val o1 = (addr shr 24).toInt()
        val o2 = (addr shr 16).toInt() and 0xFF
        val o3 = (addr shr 8).toInt() and 0xFF
        return when {
            o1 == 0 -> false // 0.0.0.0/8
            o1 == 10 -> false // private
            o1 == 127 -> false // loopback
            o1 == 100 && o2 in 64..127 -> false // CGNAT
            o1 == 169 && o2 == 254 -> false // link-local
            o1 == 172 && o2 in 16..31 -> false // private
            o1 == 192 && o2 == 168 -> false // private
            o1 == 192 && o2 == 0 && o3 == 0 -> false // IETF special
            o1 == 192 && o2 == 0 && o3 == 2 -> false // TEST-NET-1
            o1 == 198 && o2 == 51 && o3 == 100 -> false // TEST-NET-2
            o1 == 203 && o2 == 0 && o3 == 113 -> false // TEST-NET-3
            o1 == 198 && o2 in 18..19 -> false // benchmarking
            o1 in 224..255 -> false // multicast / reserved / broadcast
            else -> true
        }
    }

    // --------------------------------------------------------------- parsing

    private val IPV4_TOKEN =
        Regex("""(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?![\d.])""")

    /** IPv4 endpoint tokens in a text fragment (Windows regex parity). */
    fun findIpv4Tokens(text: String): List<String> =
        IPV4_TOKEN.findAll(PoolEntry.normalizeDigits(text)).map { it.value }.toList()

    private val JSON_HOST = Regex(
        """"(?:ip|address|server|host|addr|endpoint)"\s*:\s*"([^"]+)"""",
        RegexOption.IGNORE_CASE,
    )
    private val JSON_PORT = Regex(
        """"port"\s*:\s*"?(\d{1,5})"?""",
        RegexOption.IGNORE_CASE,
    )

    /**
     * Candidate endpoint strings from arbitrary list content: plain lines,
     * JSON arrays/objects and JSON-lines. Pure Kotlin (no org.json) so it
     * is unit-testable on the JVM.
     */
    fun entriesFromText(text: String): List<String> {
        val stripped = text.trim().trimStart('\uFEFF')
        if (stripped.isEmpty()) return emptyList()
        val out = mutableListOf<String>()
        // JSON objects carrying host + separate port fields, merged in
        // document order with bare IPv4 tokens (mixed JSON arrays).
        if (stripped.contains('{')) {
            val hostMatches = JSON_HOST.findAll(stripped).toList()
            if (hostMatches.isNotEmpty()) {
                val hostRanges = hostMatches.map { it.range }
                val items = mutableListOf<Pair<Int, String>>()
                for (match in hostMatches) {
                    val host = match.groupValues[1].trim()
                    val value = if (host.contains(':')) {
                        host
                    } else {
                        // Port in the same object (next ~120 chars).
                        val tail = stripped.substring(
                            match.range.last + 1,
                            minOf(stripped.length, match.range.last + 121),
                        )
                        val port = JSON_PORT.find(tail.substringBefore('}'))
                            ?.groupValues?.get(1)
                        if (port != null) "$host:$port" else host
                    }
                    items.add(match.range.first to value)
                }
                val normalized = PoolEntry.normalizeDigits(stripped)
                for (token in IPV4_TOKEN.findAll(normalized)) {
                    val insideHost = hostRanges.any {
                        token.range.first in it
                    }
                    if (!insideHost) {
                        items.add(token.range.first to token.value)
                    }
                }
                return items.sortedBy { it.first }.map { it.second }
            }
        }
        for (rawLine in stripped.lines()) {
            val line = rawLine.substringBefore('#').trim()
                .trim(',', '[', ']', '"', '\'')
            if (line.isEmpty()) continue
            val tokens = findIpv4Tokens(line)
            if (tokens.isEmpty()) {
                out.add(line)
            } else {
                out.addAll(tokens)
            }
        }
        return out
    }

    /**
     * Parse list content into validated, filtered pool entries.
     * Mirrors Windows `parse_entries` (Cloudflare excluded by default).
     */
    fun parseEntries(
        text: String,
        defaultPort: Int = 443,
        excludeCloudflare: Boolean = true,
        maxItems: Int = 5000,
    ): Pair<List<PoolEntry>, ParseStats> {
        val stats = ParseStats()
        val entries = mutableListOf<PoolEntry>()
        val seen = HashSet<String>()
        for (raw0 in entriesFromText(text)) {
            stats.raw++
            val raw = raw0.trim().trim('"', '\'')
            if (raw.isEmpty()) {
                stats.excludedInvalid++
                continue
            }
            val endpointText = if (raw.contains("://")) {
                raw.substringAfter("://").substringBefore('/')
            } else {
                raw
            }
            val entry = parseIpv4Endpoint(endpointText, defaultPort)
                ?: findIpv4Tokens(raw).firstOrNull()
                    ?.let { parseIpv4Endpoint(it, defaultPort) }
            if (entry == null) {
                stats.excludedInvalid++
                continue
            }
            if (!isPublicIpv4(entry.host)) {
                stats.excludedPrivate++
                continue
            }
            if (excludeCloudflare && isCloudflareIp(entry.host)) {
                stats.excludedCloudflare++
                continue
            }
            if (!seen.add(entry.label)) {
                stats.duplicates++
                continue
            }
            entries.add(entry)
            stats.valid++
            if (maxItems > 0 && entries.size >= maxItems) break
        }
        return entries to stats
    }

    private fun parseIpv4Endpoint(text: String, defaultPort: Int): PoolEntry? {
        val raw = PoolEntry.normalizeDigits(text).trim()
        val colon = raw.lastIndexOf(':')
        val host: String
        val port: Int
        if (colon > 0 && raw.indexOf(':') == colon) {
            host = raw.substring(0, colon).trim()
            port = raw.substring(colon + 1).trim().toIntOrNull() ?: return null
        } else {
            host = raw
            port = defaultPort
        }
        if (port !in 1..65535) return null
        if (ipv4ToLong(host) == null) return null
        return PoolEntry(host = host, port = port, source = PoolSource.LINK)
    }

    // ---------------------------------------------------------------- fetch

    /** Fetch one source; returns text or throws IOException with a reason. */
    suspend fun fetchSource(source: String, timeoutMs: Int = 10_000): String =
        withContext(Dispatchers.IO) {
            val url = normalizeSourceUrl(source)
            if (!url.startsWith("https://") && !url.startsWith("http://")) {
                throw IOException("لینک معتبر نیست (باید با https شروع شود)")
            }
            val conn = URL(freshFetchUrl(url)).openConnection() as HttpURLConnection
            try {
                conn.connectTimeout = timeoutMs
                conn.readTimeout = timeoutMs
                conn.instanceFollowRedirects = true
                conn.setRequestProperty("User-Agent", USER_AGENT)
                conn.setRequestProperty("Accept", "application/json, text/plain, */*")
                conn.setRequestProperty("Cache-Control", "no-cache")
                val code = conn.responseCode
                if (code !in 200..299) {
                    throw IOException("HTTP $code")
                }
                val bytes = conn.inputStream.use { input ->
                    val buffer = ByteArray(MAX_SOURCE_BYTES + 1)
                    var total = 0
                    while (total < buffer.size) {
                        val n = input.read(buffer, total, buffer.size - total)
                        if (n < 0) break
                        total += n
                    }
                    if (total > MAX_SOURCE_BYTES) {
                        throw IOException("فایل لینک بزرگ‌تر از ۲ مگابایت است")
                    }
                    buffer.copyOf(total)
                }
                String(bytes, Charsets.UTF_8).trimStart('\uFEFF')
            } finally {
                conn.disconnect()
            }
        }

    /**
     * Full update: fetch all [sources] in parallel, parse/filter, probe
     * with [probe] (label -> (ok, ms)), keep the [MAX_KEPT] fastest live.
     * [progress] receives Persian status lines for UI + log.
     */
    suspend fun updateFromLinks(
        sources: List<String>,
        probe: suspend (List<PoolEntry>) -> Map<String, Pair<Boolean, Long?>>,
        progress: (String) -> Unit = {},
    ): Outcome {
        val cleaned = sources.map { normalizeSourceUrl(it) }.filter { it.isNotEmpty() }
        if (cleaned.isEmpty()) {
            return Outcome(
                ok = false,
                messageFa = "هیچ لینک به‌روزرسانی تنظیم نشده است؛ در تب مخزن IP " +
                    "لینک را وارد کن.",
            )
        }
        progress("در حال گرفتن لیست IP از ${cleaned.size} لینک…")
        val fetched = coroutineScope {
            cleaned.map { source ->
                async {
                    source to runCatching { fetchSource(source) }
                }
            }.awaitAll()
        }
        val stats = ParseStats()
        val combined = mutableListOf<PoolEntry>()
        val seen = HashSet<String>()
        val errors = mutableListOf<String>()
        for ((source, result) in fetched) {
            result.onSuccess { text ->
                val (entries, s) = parseEntries(text)
                stats.add(s)
                var added = 0
                for (entry in entries) {
                    if (seen.add(entry.label)) {
                        combined.add(entry)
                        added++
                    }
                }
                progress(
                    "لینک خوانده شد: $added IP جدید " +
                        "(کلادفلر حذف‌شده: ${s.excludedCloudflare}، " +
                        "نامعتبر: ${s.excludedInvalid + s.excludedPrivate})",
                )
            }.onFailure { e ->
                errors.add("$source: ${e.message}")
                progress("خواندن لینک ناموفق بود: ${e.message}")
            }
        }
        if (combined.isEmpty()) {
            return Outcome(
                ok = false,
                messageFa = "از لینک هیچ IP قابل استفاده‌ای پیدا نشد؛ مخزن قبلی " +
                    "دست نخورد." +
                    if (errors.isNotEmpty()) " خطا: ${errors.first()}" else "",
                candidates = 0,
            )
        }
        val toProbe = combined.take(MAX_PROBED)
        if (combined.size > MAX_PROBED) {
            progress(
                "از ${combined.size} IP فقط $MAX_PROBED تای اول تست می‌شوند.",
            )
        }
        progress("در حال تست ${toProbe.size} IP (اسکن)…")
        val results = probe(toProbe)
        val alive = toProbe
            .mapNotNull { entry ->
                val r = results[entry.label] ?: return@mapNotNull null
                if (r.first && r.second != null) {
                    entry.copy(healthy = true, latencyMs = r.second, errors = 0)
                } else {
                    null
                }
            }
            .sortedBy { it.latencyMs ?: Long.MAX_VALUE }
        if (alive.isEmpty()) {
            return Outcome(
                ok = false,
                messageFa = "هیچ‌کدام از ${toProbe.size} IP لینک پاسخ نداد؛ مخزن " +
                    "قبلی دست نخورد. اگر VPN کلاینت V2Ray روشن است، SNiBypass را " +
                    "از VPN آن مستثنا کن و دوباره تلاش کن.",
                candidates = combined.size,
                alive = 0,
            )
        }
        val kept = alive.take(MAX_KEPT)
        return Outcome(
            ok = true,
            messageFa = "به‌روزرسانی انجام شد: ${alive.size} از ${toProbe.size} IP " +
                "زنده بود؛ ${kept.size} تای سریع‌تر در مخزن ذخیره شد " +
                "(سریع‌ترین: ${kept.first().label} با ${kept.first().latencyMs} ms).",
            entries = kept,
            candidates = combined.size,
            alive = alive.size,
        )
    }
}

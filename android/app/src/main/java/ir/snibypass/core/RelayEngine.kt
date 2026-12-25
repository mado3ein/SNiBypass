package ir.snibypass.core

import ir.snibypass.data.AppSettings
import ir.snibypass.data.PoolEntry
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.cancel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

data class RelayStats(
    val running: Boolean = false,
    val listenLabel: String = "127.0.0.1:40443",
    val method: BypassMethod = BypassMethod.PATTNG,
    val activeTarget: String? = null,
    val activeLatencyMs: Long? = null,
    val connections: Int = 0,
    val totalConnections: Long = 0,
    val bytesUp: Long = 0,
    val bytesDown: Long = 0,
    val fragmentedHellos: Long = 0,
    val lastSni: String? = null,
    val startedAtMs: Long = 0,
    val errorFa: String? = null,
)

data class LogLine(val atMs: Long, val level: String, val message: String)

/**
 * Local TCP relay: listens on 127.0.0.1:[AppSettings.listenPort], forwards
 * each connection to a pool endpoint (user's server IP:port, primary first,
 * sequential failover), and fragments the first TLS ClientHello according
 * to the selected [BypassMethod]. No root, no VPN permission, no raw
 * sockets — plain java.net sockets with TCP_NODELAY.
 */
class RelayEngine(
    private val settingsProvider: () -> AppSettings,
) {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var serverSocket: ServerSocket? = null
    private var acceptJob: Job? = null
    private val clientSockets = ConcurrentHashMap.newKeySet<Socket>()

    private val bytesUp = AtomicLong(0)
    private val bytesDown = AtomicLong(0)
    private val totalConnections = AtomicLong(0)
    private val fragmentedHellos = AtomicLong(0)

    private val _stats = MutableStateFlow(RelayStats())
    val stats: StateFlow<RelayStats> = _stats.asStateFlow()

    private val _logs = MutableStateFlow<List<LogLine>>(emptyList())
    val logs: StateFlow<List<LogLine>> = _logs.asStateFlow()

    @Volatile
    private var running = false

    fun log(level: String, message: String) {
        val line = LogLine(System.currentTimeMillis(), level, message)
        _logs.value = (_logs.value + line).takeLast(MAX_LOG_LINES)
    }

    private fun publish(errorFa: String? = _stats.value.errorFa) {
        val s = settingsProvider()
        _stats.value = _stats.value.copy(
            running = running,
            listenLabel = "127.0.0.1:${s.listenPort}",
            method = s.method,
            connections = clientSockets.size,
            totalConnections = totalConnections.get(),
            bytesUp = bytesUp.get(),
            bytesDown = bytesDown.get(),
            fragmentedHellos = fragmentedHellos.get(),
            errorFa = errorFa,
        )
    }

    /** Start listening. Returns a Persian error message, or null on success. */
    fun start(): String? {
        if (running) return null
        val settings = settingsProvider()
        if (settings.pool.isEmpty() || settings.onlySamples) {
            // Starting with only sample IPs guarantees failure: traffic
            // would go to someone else's server. Refuse loudly instead.
            val msg = "اول IP سرور خودت را در مخزن IP اضافه کن و نمونه‌ها را حذف کن؛ " +
                "با IP نمونه کانفیگ وصل نمی‌شود."
            log("error", "start refused: pool has no user server IP")
            publish(errorFa = msg)
            return msg
        }
        val socket = try {
            ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(InetAddress.getByName("127.0.0.1"), settings.listenPort))
            }
        } catch (e: IOException) {
            val msg = "پورت ${settings.listenPort} در دسترس نیست؛ شاید برنامه دیگری از آن استفاده می‌کند."
            log("error", "bind failed: ${e.message}")
            publish(errorFa = msg)
            return msg
        }
        serverSocket = socket
        running = true
        _stats.value = RelayStats(
            running = true,
            listenLabel = "127.0.0.1:${settings.listenPort}",
            method = settings.method,
            startedAtMs = System.currentTimeMillis(),
        )
        log(
            "info",
            "relay listening on 127.0.0.1:${settings.listenPort} " +
                "method=${settings.method.id} pool=${settings.pool.size} targets",
        )
        if (settings.onlySamples) {
            log(
                "warn",
                "pool contains only sample IPs — add your own server IP or " +
                    "connections will go to the wrong server",
            )
        }
        acceptJob = scope.launch {
            while (isActive && running) {
                val client = try {
                    socket.accept()
                } catch (e: IOException) {
                    if (running) log("error", "accept failed: ${e.message}")
                    break
                }
                launch { handleClient(client) }
            }
        }
        publish(errorFa = null)
        return null
    }

    fun stop() {
        if (!running && serverSocket == null) return
        running = false
        acceptJob?.cancel()
        acceptJob = null
        runCatching { serverSocket?.close() }
        serverSocket = null
        // Cut live connections too, like the fixed desktop build.
        clientSockets.forEach { runCatching { it.close() } }
        clientSockets.clear()
        log("info", "relay stopped")
        publish(errorFa = null)
    }

    private suspend fun handleClient(client: Socket) {
        val settings = settingsProvider()
        clientSockets.add(client)
        totalConnections.incrementAndGet()
        publish()
        var upstream: Socket? = null
        try {
            client.tcpNoDelay = true
            client.keepAlive = true
            val connected = connectUpstream(settings)
            if (connected == null) {
                log("error", "no reachable target in pool")
                publish(
                    errorFa = "به هیچ IP مخزن وصل نشد. IP سرور و پورت را بررسی کن؛ " +
                        "اگر VPN کلاینت V2Ray روشن است، SNiBypass را از VPN آن " +
                        "مستثنا کن (per-app proxy) وگرنه اتصال در حلقه می‌افتد.",
                )
                return
            }
            upstream = connected.first
            val entry = connected.second
            _stats.value = _stats.value.copy(
                activeTarget = entry.label,
                activeLatencyMs = connected.third,
            )
            publish(errorFa = null)
            log("info", "connection -> ${entry.label} (${connected.third} ms)")

            // Read the first chunk (ideally the whole ClientHello record)
            // before pumping, so it can be fragmented.
            val first = readFirstChunk(client)
            if (first.isEmpty()) {
                log(
                    "warn",
                    "client sent nothing within ${FIRST_READ_TIMEOUT_MS}ms; " +
                        "check the config really points at 127.0.0.1:${settings.listenPort}",
                )
            } else {
                writeFragmented(upstream.getOutputStream(), first, settings)
            }
            pumpBoth(client, upstream)
        } catch (e: IOException) {
            log("warn", "connection closed: ${e.message}")
        } finally {
            clientSockets.remove(client)
            runCatching { client.close() }
            runCatching { upstream?.close() }
            publish()
        }
    }

    /**
     * Sequential failover, primary first. A short stagger is deliberately
     * NOT used across different servers: a faster sample IP must not win
     * over the user's real server (desktop lesson, stagger raised there).
     */
    private suspend fun connectUpstream(
        settings: AppSettings,
    ): Triple<Socket, PoolEntry, Long>? = withContext(Dispatchers.IO) {
        val attempts = settings.pool.take(settings.connectRetries.coerceAtLeast(1))
            .ifEmpty { settings.pool }
        // If retries < pool size we still try the whole pool once: a dead
        // primary should not make the relay useless.
        val ordered = (attempts + settings.pool).distinctBy { it.label }
        for (entry in ordered) {
            val started = System.currentTimeMillis()
            try {
                val socket = Socket()
                socket.tcpNoDelay = true
                socket.keepAlive = true
                socket.connect(
                    InetSocketAddress(entry.host, entry.port),
                    settings.connectTimeoutMs,
                )
                return@withContext Triple(
                    socket, entry, System.currentTimeMillis() - started,
                )
            } catch (e: IOException) {
                log("warn", "target ${entry.label} failed: ${e.message}")
            }
        }
        null
    }

    /**
     * Read the first TLS record if the client sends one promptly; otherwise
     * return whatever arrived within a short window (possibly empty).
     */
    private suspend fun readFirstChunk(client: Socket): ByteArray =
        withContext(Dispatchers.IO) {
            val input = client.getInputStream()
            val buffer = ByteArray(16 * 1024)
            // A TLS client speaks first; do not wait forever for it.
            client.soTimeout = FIRST_READ_TIMEOUT_MS.toInt()
            try {
                val firstRead = try {
                    input.read(buffer)
                } catch (e: SocketTimeoutException) {
                    -1
                } catch (e: IOException) {
                    -1
                }
                if (firstRead <= 0) return@withContext ByteArray(0)
                var read = firstRead
                val expected = TlsHello.firstRecordTotal(buffer.copyOf(read))
                if (expected != null) {
                    while (read < expected && read < buffer.size) {
                        val n = try {
                            input.read(buffer, read, minOf(expected, buffer.size) - read)
                        } catch (e: SocketTimeoutException) {
                            break
                        } catch (e: IOException) {
                            break
                        }
                        if (n <= 0) break
                        read += n
                    }
                }
                buffer.copyOf(read)
            } finally {
                runCatching { client.soTimeout = 0 }
            }
        }

    private suspend fun writeFragmented(
        output: OutputStream,
        first: ByteArray,
        settings: AppSettings,
    ) {
        val info = TlsHello.parseClientHello(first)
        if (info != null) {
            _stats.value = _stats.value.copy(lastSni = info.sni)
            log("info", "ClientHello SNI=${info.sni} method=${settings.method.id}")
        }
        val sizes = FragmentPlan.parseSizes(settings.pattngSizesText)
            ?: FragmentPlan.pattngSegmentSizes()
        val chunks = FragmentPlan.plan(
            data = first,
            method = settings.method,
            fragmentSize = settings.fragmentSize,
            pattngSizes = sizes,
        )
        withContext(Dispatchers.IO) {
            chunks.forEachIndexed { index, chunk ->
                output.write(chunk)
                output.flush()
                bytesUp.addAndGet(chunk.size.toLong())
                if (index < chunks.lastIndex && settings.delayMs > 0) {
                    delay(settings.delayMs)
                }
            }
        }
        if (chunks.size > 1) {
            fragmentedHellos.incrementAndGet()
            log("info", "ClientHello sent in ${chunks.size} fragments")
        }
        publish()
    }

    private suspend fun pumpBoth(client: Socket, upstream: Socket) = coroutineScope {
        val up = async(Dispatchers.IO) {
            pump(client.getInputStream(), upstream.getOutputStream(), bytesUp)
            runCatching { upstream.shutdownOutput() }
        }
        val down = async(Dispatchers.IO) {
            pump(upstream.getInputStream(), client.getOutputStream(), bytesDown)
            runCatching { client.shutdownOutput() }
        }
        // The download direction decides the connection's lifetime: when
        // the server closes (or writing to the client fails because it
        // went away), close both sockets so the upload pump cannot hang
        // half-open. A client half-close alone must not truncate the
        // response, so we do not stop on `up` finishing.
        try {
            down.await()
        } finally {
            runCatching { client.close() }
            runCatching { upstream.close() }
        }
        runCatching { up.await() }
        publish()
    }

    private fun pump(input: InputStream, output: OutputStream, counter: AtomicLong) {
        val buffer = ByteArray(64 * 1024)
        try {
            while (true) {
                val n = input.read(buffer)
                if (n < 0) break
                if (n == 0) continue
                output.write(buffer, 0, n)
                output.flush()
                counter.addAndGet(n.toLong())
            }
        } catch (e: IOException) {
            // Peer reset / socket closed by stop(): normal termination.
        }
    }

    /** TCP-probe every pool entry in parallel; returns label -> (ok, ms). */
    suspend fun probePool(
        pool: List<PoolEntry>,
        timeoutMs: Int = 2500,
    ): Map<String, Pair<Boolean, Long?>> = coroutineScope {
        pool.map { entry ->
            async(Dispatchers.IO) {
                val started = System.currentTimeMillis()
                val failure = runCatching {
                    Socket().use { socket ->
                        socket.connect(
                            InetSocketAddress(entry.host, entry.port), timeoutMs,
                        )
                    }
                }.exceptionOrNull()
                val ok = failure == null
                if (!ok) {
                    log("warn", "probe ${entry.label} failed: ${failure?.message}")
                }
                entry.label to (ok to if (ok) {
                    System.currentTimeMillis() - started
                } else {
                    null
                })
            }
        }.awaitAll().toMap()
    }

    fun shutdown() {
        stop()
        scope.cancel()
    }

    private companion object {
        const val MAX_LOG_LINES = 300
        const val FIRST_READ_TIMEOUT_MS = 3000L
    }
}

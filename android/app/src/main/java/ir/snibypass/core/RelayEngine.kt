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
    /** Connections where the server actually answered (handshake bytes). */
    val successfulHandshakes: Long = 0,
    /** Upstream attempts closed/timed out with zero bytes back. */
    val zeroDownstreamAttempts: Long = 0,
    /** Persian summary of the last finished/failed connection. */
    val lastResultFa: String? = null,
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
    private val upstreamSockets = ConcurrentHashMap.newKeySet<Socket>()

    private val bytesUp = AtomicLong(0)
    private val bytesDown = AtomicLong(0)
    private val totalConnections = AtomicLong(0)
    private val fragmentedHellos = AtomicLong(0)
    private val successfulHandshakes = AtomicLong(0)
    private val zeroDownstreamAttempts = AtomicLong(0)
    private val lastPublishMs = AtomicLong(0)

    /** Last target that actually answered; tried first next time. */
    @Volatile
    private var lastGoodLabel: String? = null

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
            successfulHandshakes = successfulHandshakes.get(),
            zeroDownstreamAttempts = zeroDownstreamAttempts.get(),
        )
    }

    /** Throttled publish so live byte counters move during a connection. */
    private fun publishThrottled() {
        val now = System.currentTimeMillis()
        val last = lastPublishMs.get()
        if (now - last >= 500 && lastPublishMs.compareAndSet(last, now)) {
            publish()
        }
    }

    /** Start listening. Returns a Persian error message, or null on success. */
    fun start(): String? {
        if (running) return null
        val settings = settingsProvider()
        if (settings.pool.isEmpty() || settings.onlySamples) {
            // Starting with only sample IPs guarantees failure: traffic
            // would go to someone else's server. Refuse loudly instead.
            val msg = "اول در تب «مخزن IP» دکمه «به‌روزرسانی IPها از لینک» را بزن " +
                "(یا IP سرورت را دستی اضافه کن)؛ با IP نمونه کانفیگ وصل نمی‌شود."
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
        upstreamSockets.forEach { runCatching { it.close() } }
        upstreamSockets.clear()
        log("info", "relay stopped")
        publish(errorFa = null)
    }

    /**
     * One client connection with real failover:
     *
     * The first chunk (ClientHello) is read BEFORE dialing, so it can be
     * replayed to the next pool IP when a target accepts TCP but then
     * closes / times out / sends a TLS alert without answering. That was
     * the "ping and speed numbers show but the config never connects"
     * failure: TCP connect to a wrong/dead-filtered IP succeeds (so ping
     * tests look alive) while the TLS handshake silently dies, and the old
     * relay never tried the next IP. Now a connection only counts as
     * established once downstream bytes actually arrive.
     */
    private suspend fun handleClient(client: Socket) {
        val settings = settingsProvider()
        clientSockets.add(client)
        val connId = totalConnections.incrementAndGet()
        val connStarted = System.currentTimeMillis()
        var connUp = 0L
        var connDown = 0L
        publish()
        var upstream: Socket? = null
        try {
            client.tcpNoDelay = true
            client.keepAlive = true

            val first = readFirstChunk(client)
            val hello = if (first.isEmpty()) null else TlsHello.parseClientHello(first)
            if (first.isEmpty()) {
                log(
                    "warn",
                    "conn#$connId client sent nothing within " +
                        "${FIRST_READ_TIMEOUT_MS}ms; check the config really " +
                        "points at 127.0.0.1:${settings.listenPort}",
                )
            } else if (hello != null) {
                _stats.value = _stats.value.copy(lastSni = hello.sni)
                log(
                    "info",
                    "conn#$connId ClientHello SNI=${hello.sni} " +
                        "method=${settings.method.id} bytes=${first.size}",
                )
            } else {
                log(
                    "warn",
                    "conn#$connId first chunk is not a parseable ClientHello " +
                        "(${first.size} bytes); relaying as-is",
                )
            }

            val candidates = orderedCandidates(settings)
            var lastFailure = "no target tried"
            var established: Triple<Socket, PoolEntry, ByteArray>? = null
            for ((index, entry) in candidates.withIndex()) {
                val attempt = tryTarget(entry, first, settings, connId)
                val attemptSocket = attempt.socket
                if (attemptSocket != null) {
                    established = Triple(attemptSocket, entry, attempt.firstDown)
                    connUp += first.size
                    break
                }
                lastFailure = attempt.failure
                if (index < candidates.lastIndex) {
                    log(
                        "warn",
                        "conn#$connId ${entry.label} failed ($lastFailure); " +
                            "trying next IP with the same ClientHello",
                    )
                }
            }

            if (established == null) {
                val msg = "اتصال برقرار نشد: ${candidates.size} IP مخزن امتحان شد " +
                    "ولی هیچ‌کدام پاسخ نداد (آخرین خطا: $lastFailure). " +
                    "اگر پینگ/تست سرعت عدد نشان می‌دهد ولی کانفیگ وصل نمی‌شود، " +
                    "یعنی فقط اتصال TCP برقرار می‌شود و هندشیک TLS می‌میرد؛ " +
                    "«به‌روزرسانی IPها از لینک» را بزن و اگر VPN کلاینت V2Ray " +
                    "روشن است SNiBypass را از VPN آن مستثنا کن (per-app proxy)."
                log("error", "conn#$connId all targets failed: $lastFailure")
                _stats.value = _stats.value.copy(lastResultFa = msg)
                publish(errorFa = msg)
                return
            }

            upstream = established.first
            val entry = established.second
            val firstDown = established.third
            upstreamSockets.add(upstream)
            lastGoodLabel = entry.label
            successfulHandshakes.incrementAndGet()
            _stats.value = _stats.value.copy(
                activeTarget = entry.label,
                lastResultFa = "اتصال به ${entry.label} برقرار شد و سرور پاسخ داد.",
            )
            publish(errorFa = null)
            log(
                "info",
                "conn#$connId established -> ${entry.label} " +
                    "firstDown=${firstDown.size} bytes",
            )
            if (firstDown.isNotEmpty()) {
                withContext(Dispatchers.IO) {
                    val out = client.getOutputStream()
                    out.write(firstDown)
                    out.flush()
                }
                bytesDown.addAndGet(firstDown.size.toLong())
                connDown += firstDown.size
            }
            val pumped = pumpBoth(client, upstream)
            connUp += pumped.first
            connDown += pumped.second
            val seconds = (System.currentTimeMillis() - connStarted) / 1000
            log(
                "info",
                "conn#$connId closed target=${entry.label} up=$connUp " +
                    "down=$connDown duration=${seconds}s",
            )
            _stats.value = _stats.value.copy(
                lastResultFa = "آخرین اتصال (${entry.label}): آپلود " +
                    "$connUp بایت، دانلود $connDown بایت، ${seconds} ثانیه.",
            )
        } catch (e: IOException) {
            log("warn", "conn#$connId connection closed: ${e.message}")
        } finally {
            clientSockets.remove(client)
            upstream?.let { upstreamSockets.remove(it) }
            runCatching { client.close() }
            runCatching { upstream?.close() }
            publish()
        }
    }

    /** Last-good target first, then pool order (latency-sorted by update/scan). */
    private fun orderedCandidates(settings: AppSettings): List<PoolEntry> {
        val pool = settings.pool
        val ordered = if (lastGoodLabel != null) {
            pool.sortedBy { if (it.label == lastGoodLabel) 0 else 1 }
        } else {
            pool
        }
        val limit = maxOf(settings.connectRetries, minOf(pool.size, MAX_FAILOVER_ATTEMPTS))
        return ordered.take(limit.coerceAtLeast(1))
    }

    private class Attempt(
        val socket: Socket?,
        val firstDown: ByteArray = ByteArray(0),
        val failure: String = "",
    )

    /**
     * Dial one target, replay the (fragmented) first chunk, and — for a
     * TLS ClientHello — require downstream handshake bytes before calling
     * it established. Zero bytes back, EOF, timeout or a TLS alert all
     * mean "try the next IP", never a silently dead connection.
     */
    private suspend fun tryTarget(
        entry: PoolEntry,
        first: ByteArray,
        settings: AppSettings,
        connId: Long,
    ): Attempt = withContext(Dispatchers.IO) {
        val socket = Socket()
        try {
            socket.tcpNoDelay = true
            socket.keepAlive = true
            val started = System.currentTimeMillis()
            socket.connect(
                InetSocketAddress(entry.host, entry.port),
                minOf(settings.connectTimeoutMs, CONNECT_TIMEOUT_CAP_MS),
            )
            val connectMs = System.currentTimeMillis() - started
            _stats.value = _stats.value.copy(activeLatencyMs = connectMs)
            log("info", "conn#$connId tcp -> ${entry.label} (${connectMs} ms)")
            if (first.isNotEmpty()) {
                writeFragmented(socket.getOutputStream(), first, settings)
            }
            val expectResponse = first.isNotEmpty() &&
                TlsHello.looksLikeTlsHandshake(first)
            if (!expectResponse) {
                return@withContext Attempt(socket)
            }
            socket.soTimeout = FIRST_RESPONSE_TIMEOUT_MS
            val buffer = ByteArray(16 * 1024)
            val n = try {
                socket.getInputStream().read(buffer)
            } catch (e: SocketTimeoutException) {
                zeroDownstreamAttempts.incrementAndGet()
                runCatching { socket.close() }
                return@withContext Attempt(
                    null,
                    failure = "سرور ${entry.label} در " +
                        "${FIRST_RESPONSE_TIMEOUT_MS / 1000} ثانیه هیچ پاسخی نداد",
                )
            }
            runCatching { socket.soTimeout = 0 }
            when {
                n <= 0 -> {
                    zeroDownstreamAttempts.incrementAndGet()
                    runCatching { socket.close() }
                    Attempt(
                        null,
                        failure = "سرور ${entry.label} اتصال را بدون پاسخ بست",
                    )
                }
                (buffer[0].toInt() and 0xFF) == TLS_ALERT -> {
                    zeroDownstreamAttempts.incrementAndGet()
                    runCatching { socket.close() }
                    Attempt(
                        null,
                        failure = "سرور ${entry.label} هندشیک TLS را رد کرد (alert)",
                    )
                }
                else -> Attempt(socket, firstDown = buffer.copyOf(n))
            }
        } catch (e: IOException) {
            runCatching { socket.close() }
            Attempt(null, failure = "${entry.label}: ${e.message}")
        }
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

    /** Pump both directions; returns (bytesUp, bytesDown) for this conn. */
    private suspend fun pumpBoth(
        client: Socket,
        upstream: Socket,
    ): Pair<Long, Long> = coroutineScope {
        val up = async(Dispatchers.IO) {
            val n = pump(client.getInputStream(), upstream.getOutputStream(), bytesUp)
            runCatching { upstream.shutdownOutput() }
            n
        }
        val down = async(Dispatchers.IO) {
            val n = pump(upstream.getInputStream(), client.getOutputStream(), bytesDown)
            runCatching { client.shutdownOutput() }
            n
        }
        // The download direction decides the connection's lifetime: when
        // the server closes (or writing to the client fails because it
        // went away), close both sockets so the upload pump cannot hang
        // half-open. A client half-close alone must not truncate the
        // response, so we do not stop on `up` finishing.
        val downBytes = try {
            down.await()
        } finally {
            runCatching { client.close() }
            runCatching { upstream.close() }
        }
        val upBytes = runCatching { up.await() }.getOrDefault(0L)
        publish()
        upBytes to downBytes
    }

    private fun pump(
        input: InputStream,
        output: OutputStream,
        counter: AtomicLong,
    ): Long {
        val buffer = ByteArray(64 * 1024)
        var total = 0L
        try {
            while (true) {
                val n = input.read(buffer)
                if (n < 0) break
                if (n == 0) continue
                output.write(buffer, 0, n)
                output.flush()
                counter.addAndGet(n.toLong())
                total += n
                publishThrottled()
            }
        } catch (e: IOException) {
            // Peer reset / socket closed by stop(): normal termination.
        }
        return total
    }

    /** TCP-probe every pool entry in parallel; returns label -> (ok, ms). */
    suspend fun probePool(
        pool: List<PoolEntry>,
        timeoutMs: Int = 2500,
    ): Map<String, Pair<Boolean, Long?>> = coroutineScope {
        val semaphore = kotlinx.coroutines.sync.Semaphore(MAX_PROBE_CONCURRENCY)
        pool.map { entry ->
            async(Dispatchers.IO) {
                semaphore.acquire()
                try {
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
                } finally {
                    semaphore.release()
                }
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

        /** Wait this long for ServerHello bytes before failing over. */
        const val FIRST_RESPONSE_TIMEOUT_MS = 3000

        /** Per-attempt TCP connect cap so dead IPs cannot stall failover. */
        const val CONNECT_TIMEOUT_CAP_MS = 3000

        /** Try at most this many pool IPs per connection. */
        const val MAX_FAILOVER_ATTEMPTS = 8

        const val MAX_PROBE_CONCURRENCY = 16
        const val TLS_ALERT = 0x15
    }
}

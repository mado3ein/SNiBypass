package ir.snibypass.core

import ir.snibypass.data.AppSettings
import ir.snibypass.data.PoolEntry
import ir.snibypass.data.PoolSource
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.concurrent.thread
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * End-to-end relay tests on loopback with fake upstreams. These prove the
 * data path (fragmented ClientHello in, bytes back out) and the failover
 * replay that fixes "ping shows numbers but the config never connects".
 */
class RelayEngineTest {

    private fun freePort(): Int = ServerSocket(0).use { it.localPort }

    private fun clientHello(sni: String): ByteArray {
        val name = sni.toByteArray(Charsets.US_ASCII)
        val extBody = ByteArray(2 + 1 + 2 + name.size)
        put16(extBody, 0, name.size + 3)
        extBody[2] = 0
        put16(extBody, 3, name.size)
        name.copyInto(extBody, 5)
        val extensions = ByteArray(4 + extBody.size)
        put16(extensions, 0, 0x0000)
        put16(extensions, 2, extBody.size)
        extBody.copyInto(extensions, 4)
        val body = mutableListOf<Byte>()
        body += listOf(0x03, 0x03)
        repeat(32) { body.add(0x42) }
        body.add(32)
        repeat(32) { body.add(0x24) }
        body += listOf(0x00, 0x20)
        repeat(16) { body += listOf(0x13, 0x01) }
        body += listOf(0x01, 0x00)
        body.add(((extensions.size shr 8) and 0xFF).toByte())
        body.add((extensions.size and 0xFF).toByte())
        extensions.forEach { body.add(it) }
        val hello = ByteArray(5 + 4 + body.size)
        hello[0] = 0x16
        hello[1] = 0x03
        hello[2] = 0x01
        put16(hello, 3, 4 + body.size)
        hello[5] = 0x01
        hello[6] = ((body.size shr 16) and 0xFF).toByte()
        hello[7] = ((body.size shr 8) and 0xFF).toByte()
        hello[8] = (body.size and 0xFF).toByte()
        body.forEachIndexed { i, b -> hello[9 + i] = b }
        return hello
    }

    private fun put16(data: ByteArray, pos: Int, value: Int) {
        data[pos] = ((value shr 8) and 0xFF).toByte()
        data[pos + 1] = (value and 0xFF).toByte()
    }

    /** Fake upstream: records received bytes, echoes everything back. */
    private class EchoUpstream {
        val server = ServerSocket(0)
        val received = CopyOnWriteArrayList<Byte>()
        @Volatile var running = true

        fun start() {
            thread(isDaemon = true) {
                while (running) {
                    val client = try {
                        server.accept()
                    } catch (e: Exception) {
                        break
                    }
                    thread(isDaemon = true) {
                        try {
                            val input = client.getInputStream()
                            val output = client.getOutputStream()
                            val buffer = ByteArray(8192)
                            while (true) {
                                val n = input.read(buffer)
                                if (n < 0) break
                                for (i in 0 until n) received.add(buffer[i])
                                output.write(buffer, 0, n)
                                output.flush()
                            }
                        } catch (e: Exception) {
                            // closed
                        } finally {
                            runCatching { client.close() }
                        }
                    }
                }
            }
        }

        fun stop() {
            running = false
            runCatching { server.close() }
        }
    }

    /** Fake upstream that accepts TCP then closes with zero bytes back. */
    private class SilentCloseUpstream {
        val server = ServerSocket(0)
        @Volatile var running = true

        fun start() {
            thread(isDaemon = true) {
                while (running) {
                    val client = try {
                        server.accept()
                    } catch (e: Exception) {
                        break
                    }
                    // Read whatever arrives, then close without answering:
                    // exactly a wrong/filtered IP after a successful TCP
                    // connect (ping looks alive, TLS dies).
                    thread(isDaemon = true) {
                        runCatching {
                            client.soTimeout = 2000
                            val buffer = ByteArray(8192)
                            runCatching { client.getInputStream().read(buffer) }
                        }
                        runCatching { client.close() }
                    }
                }
            }
        }

        fun stop() {
            running = false
            runCatching { server.close() }
        }
    }

    private fun engineFor(pool: List<PoolEntry>, listenPort: Int): RelayEngine {
        val settings = AppSettings(
            method = BypassMethod.PATTNG,
            listenPort = listenPort,
            delayMs = 0,
            connectTimeoutMs = 2000,
            connectRetries = 3,
            pool = pool,
        )
        return RelayEngine { settings }
    }

    private fun entry(port: Int) =
        PoolEntry("127.0.0.1", port, PoolSource.LINK)

    @Test
    fun fragmentedHelloFlowsBothWays() {
        val upstream = EchoUpstream().apply { start() }
        val listenPort = freePort()
        val engine = engineFor(listOf(entry(upstream.server.localPort)), listenPort)
        try {
            assertEquals(null, engine.start())
            val hello = clientHello("example.com")
            Socket("127.0.0.1", listenPort).use { client ->
                client.soTimeout = 5000
                client.getOutputStream().write(hello)
                client.getOutputStream().flush()
                val echoed = ByteArray(hello.size)
                var read = 0
                while (read < hello.size) {
                    val n = client.getInputStream()
                        .read(echoed, read, hello.size - read)
                    assertTrue("echo stream closed early at $read", n > 0)
                    read += n
                }
                assertArrayEquals(hello, echoed)
                // More data after the handshake keeps flowing.
                val payload = "ping-after-handshake".toByteArray()
                client.getOutputStream().write(payload)
                client.getOutputStream().flush()
                val back = ByteArray(payload.size)
                var got = 0
                while (got < payload.size) {
                    val n = client.getInputStream().read(back, got, payload.size - got)
                    assertTrue(n > 0)
                    got += n
                }
                assertArrayEquals(payload, back)
            }
            // Upstream received the exact original bytes (fragmentation
            // reassembles to the same stream).
            val deadline = System.currentTimeMillis() + 3000
            while (upstream.received.size < hello.size &&
                System.currentTimeMillis() < deadline
            ) {
                Thread.sleep(20)
            }
            assertArrayEquals(
                hello,
                upstream.received.take(hello.size).toByteArray(),
            )
            assertEquals(1L, engine.stats.value.successfulHandshakes)
            assertEquals("example.com", engine.stats.value.lastSni)
        } finally {
            engine.shutdown()
            upstream.stop()
        }
    }

    @Test
    fun failoverReplaysHelloWhenFirstIpAnswersNothing() {
        val dead = SilentCloseUpstream().apply { start() }
        val good = EchoUpstream().apply { start() }
        val listenPort = freePort()
        val engine = engineFor(
            listOf(entry(dead.server.localPort), entry(good.server.localPort)),
            listenPort,
        )
        try {
            assertEquals(null, engine.start())
            val hello = clientHello("example.com")
            Socket("127.0.0.1", listenPort).use { client ->
                client.soTimeout = 8000
                client.getOutputStream().write(hello)
                client.getOutputStream().flush()
                val echoed = ByteArray(hello.size)
                var read = 0
                while (read < hello.size) {
                    val n = client.getInputStream()
                        .read(echoed, read, hello.size - read)
                    assertTrue("no failover echo, closed at $read", n > 0)
                    read += n
                }
                assertArrayEquals(hello, echoed)
            }
            assertEquals(1L, engine.stats.value.successfulHandshakes)
            assertTrue(engine.stats.value.zeroDownstreamAttempts >= 1)
            assertEquals(
                "127.0.0.1:${good.server.localPort}",
                engine.stats.value.activeTarget,
            )
        } finally {
            engine.shutdown()
            dead.stop()
            good.stop()
        }
    }

    @Test
    fun allTargetsSilentGivesLoudPersianError() {
        val dead1 = SilentCloseUpstream().apply { start() }
        val dead2 = SilentCloseUpstream().apply { start() }
        val listenPort = freePort()
        val engine = engineFor(
            listOf(entry(dead1.server.localPort), entry(dead2.server.localPort)),
            listenPort,
        )
        try {
            assertEquals(null, engine.start())
            val hello = clientHello("example.com")
            Socket("127.0.0.1", listenPort).use { client ->
                client.soTimeout = 8000
                client.getOutputStream().write(hello)
                client.getOutputStream().flush()
                // Relay must close the client connection, not hang it.
                val n = runCatching { client.getInputStream().read() }
                    .getOrDefault(-1)
                assertEquals(-1, n)
            }
            val deadline = System.currentTimeMillis() + 3000
            while (engine.stats.value.errorFa == null &&
                System.currentTimeMillis() < deadline
            ) {
                Thread.sleep(20)
            }
            assertNotNull(engine.stats.value.errorFa)
            assertTrue(engine.stats.value.zeroDownstreamAttempts >= 2)
            assertEquals(0L, engine.stats.value.successfulHandshakes)
        } finally {
            engine.shutdown()
            dead1.stop()
            dead2.stop()
        }
    }

    private fun List<Byte>.toByteArray(): ByteArray {
        val out = ByteArray(size)
        forEachIndexed { i, b -> out[i] = b }
        return out
    }
}

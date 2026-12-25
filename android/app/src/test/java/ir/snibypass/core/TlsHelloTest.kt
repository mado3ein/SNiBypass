package ir.snibypass.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TlsHelloTest {

    /** Minimal well-formed single-record ClientHello carrying [sni]. */
    private fun clientHello(sni: String): ByteArray {
        val name = sni.toByteArray(Charsets.US_ASCII)
        // server_name extension body: list_len(2) type(1) name_len(2) name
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
        body += listOf(0x03, 0x03) // legacy_version
        repeat(32) { body.add(0x42) } // random
        body.add(32) // session id length
        repeat(32) { body.add(0x24) } // session id
        // 16 cipher suites, like a real browser/Xray hello: this pushes
        // the SNI past byte ~110, where the PattNG cuts land.
        body += listOf(0x00, 0x20)
        repeat(16) { body += listOf(0x13, 0x01) }
        body += listOf(0x01, 0x00) // compression methods
        body.add(((extensions.size shr 8) and 0xFF).toByte())
        body.add((extensions.size and 0xFF).toByte())
        extensions.forEach { body.add(it) }

        val hello = ByteArray(5 + 4 + body.size)
        hello[0] = 0x16
        hello[1] = 0x03
        hello[2] = 0x01
        put16(hello, 3, 4 + body.size) // record length
        hello[5] = 0x01 // ClientHello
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

    @Test
    fun parsesSniAndSpan() {
        val hello = clientHello("example.com")
        val info = TlsHello.parseClientHello(hello)
        assertNotNull(info)
        assertEquals("example.com", info!!.sni)
        assertEquals(
            "example.com",
            String(hello.copyOfRange(info.sniStart, info.sniEnd), Charsets.US_ASCII),
        )
        assertEquals(hello.size, info.recordTotal)
        assertEquals("example.com", TlsHello.readSni(hello))
    }

    @Test
    fun rejectsNonTlsAndTruncated() {
        assertNull(TlsHello.parseClientHello("GET / HTTP/1.1\r\n\r\n".toByteArray()))
        val hello = clientHello("example.com")
        assertNull(TlsHello.parseClientHello(hello.copyOf(30)))
        assertNull(TlsHello.firstRecordTotal(byteArrayOf(0x16, 0x03)))
        assertEquals(hello.size, TlsHello.firstRecordTotal(hello))
    }

    @Test
    fun pattngRecipeComposesToExpectedSizes() {
        // [0,104,1] then [114,1] -> cuts at 104, 105, 114, 115.
        assertEquals(listOf(104, 1, 9, 1), FragmentPlan.pattngSegmentSizes())
    }

    @Test
    fun pattngPlanPreservesBytesAndSplitsEarly() {
        val hello = clientHello("very-long-subdomain.example-server.com")
        val chunks = FragmentPlan.plan(hello, BypassMethod.PATTNG)
        assertArrayEquals(hello, chunks.fold(ByteArray(0)) { acc, c -> acc + c })
        assertTrue(chunks.size >= 4)
        assertEquals(104, chunks[0].size)
        // The first segments end before/at the start of the SNI, so a DPI
        // reading only the first segment(s) cannot see the hostname.
        val sni = "very-long-subdomain.example-server.com".toByteArray()
        assertTrue(!contains(chunks[0], sni))
        assertTrue(!contains(chunks[0] + chunks[1], sni))
    }

    @Test
    fun segmentPlanFixedChunksPreserveBytes() {
        val hello = clientHello("example.com")
        val chunks = FragmentPlan.plan(hello, BypassMethod.SEGMENT, fragmentSize = 16)
        assertArrayEquals(hello, chunks.fold(ByteArray(0)) { acc, c -> acc + c })
        assertTrue(chunks.all { it.size <= 16 })
        assertTrue(chunks.size > 1)
    }

    @Test
    fun fragmentPlanReframesRecordsAndCutsSni() {
        val hello = clientHello("example.com")
        val info = TlsHello.parseClientHello(hello)!!
        val chunks = FragmentPlan.plan(hello, BypassMethod.FRAGMENT, fragmentSize = 4096)
        assertTrue(chunks.size >= 3)
        // Every chunk is a well-formed TLS handshake record.
        for (chunk in chunks) {
            assertEquals(0x16, chunk[0].toInt() and 0xFF)
            val len = ((chunk[3].toInt() and 0xFF) shl 8) or (chunk[4].toInt() and 0xFF)
            assertEquals(chunk.size - 5, len)
        }
        // Concatenated record payloads equal the original handshake payload.
        val payload = chunks.fold(ByteArray(0)) { acc, c -> acc + c.copyOfRange(5, c.size) }
        assertArrayEquals(hello.copyOfRange(5, hello.size), payload)
        // The full SNI appears in no single record.
        val sni = hello.copyOfRange(info.sniStart, info.sniEnd)
        assertTrue(chunks.none { contains(it, sni) })
    }

    @Test
    fun offPlanIsIdentity() {
        val hello = clientHello("example.com")
        val chunks = FragmentPlan.plan(hello, BypassMethod.OFF)
        assertEquals(1, chunks.size)
        assertArrayEquals(hello, chunks[0])
    }

    @Test
    fun parseSizesValidation() {
        assertEquals(listOf(104, 1, 9, 1), FragmentPlan.parseSizes("104,1,9,1"))
        assertEquals(listOf(104, 1), FragmentPlan.parseSizes(" 104 1 "))
        assertNull(FragmentPlan.parseSizes(""))
        assertNull(FragmentPlan.parseSizes("104,abc"))
        assertNull(FragmentPlan.parseSizes("-5,10"))
        assertNull(FragmentPlan.parseSizes("99999"))
    }

    private fun contains(haystack: ByteArray, needle: ByteArray): Boolean {
        if (needle.isEmpty() || needle.size > haystack.size) return false
        outer@ for (i in 0..haystack.size - needle.size) {
            for (j in needle.indices) {
                if (haystack[i + j] != needle[j]) continue@outer
            }
            return true
        }
        return false
    }
}

class PoolEntryParseTest {
    @Test
    fun parsesIpAndPort() {
        val e = ir.snibypass.data.PoolEntry.parse("1.2.3.4:8443")
        assertEquals("1.2.3.4", e?.host)
        assertEquals(8443, e?.port)
    }

    @Test
    fun parsesPersianDigits() {
        // fa keyboard digits must not make scan/add silently fail.
        val e = ir.snibypass.data.PoolEntry.parse("\u06F1.\u06F2.\u06F3.\u06F4:\u06F4\u06F4\u06F3")
        assertEquals("1.2.3.4", e?.host)
        assertEquals(443, e?.port)
    }

    @Test
    fun rejectsGarbage() {
        assertNull(ir.snibypass.data.PoolEntry.parse(""))
        assertNull(ir.snibypass.data.PoolEntry.parse("1.2.3.4:99999"))
        assertNull(ir.snibypass.data.PoolEntry.parse("http://1.2.3.4"))
    }
}

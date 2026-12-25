package ir.snibypass.core

/**
 * Pure TLS ClientHello parsing + fragmentation planning.
 *
 * Ported from the Rust core (`crates/snibypass-core/src/tls.rs`), which was
 * itself ported from the original Python `snibypass/tls.py`.
 *
 * Android without root has no raw sockets and no TCP sequence control, so
 * the desktop mask/ghost decoy injection is impossible here. Instead the
 * relay splits the real ClientHello into small pieces (TLS records and/or
 * TCP segments) so DPI middleboxes that do not reassemble the stream
 * cannot read the SNI hostname. This is the same family of technique that
 * patterniha's PattNG uses through Xray-core `finalmask` fragment masks.
 */
object TlsHello {
    const val TLS_HANDSHAKE: Int = 0x16
    const val HANDSHAKE_CLIENT_HELLO: Int = 0x01
    private const val EXT_SERVER_NAME: Int = 0x0000

    data class HelloInfo(
        val sni: String,
        val sniStart: Int,
        val sniEnd: Int,
        /** Length of the TLS record payload (excluding the 5-byte header). */
        val recordLen: Int,
        /** Total bytes of the first TLS record including its 5-byte header. */
        val recordTotal: Int,
    )

    private fun u16be(data: ByteArray, pos: Int): Int? {
        if (pos < 0 || pos + 1 >= data.size) return null
        return ((data[pos].toInt() and 0xFF) shl 8) or (data[pos + 1].toInt() and 0xFF)
    }

    /**
     * Parse a complete, single-record TLS ClientHello and locate its SNI.
     * Returns null when [data] is not a full ClientHello with a host_name SNI.
     */
    fun parseClientHello(data: ByteArray): HelloInfo? {
        if (data.size < 5 + 4 + 2 + 32 + 1) return null
        if ((data[0].toInt() and 0xFF) != TLS_HANDSHAKE) return null
        if ((data[1].toInt() and 0xFF) != 0x03) return null
        val recordLen = u16be(data, 3) ?: return null
        val recordEnd = 5 + recordLen
        if (recordEnd > data.size) return null
        if ((data[5].toInt() and 0xFF) != HANDSHAKE_CLIENT_HELLO) return null
        val helloLen = ((data[6].toInt() and 0xFF) shl 16) or
            ((data[7].toInt() and 0xFF) shl 8) or (data[8].toInt() and 0xFF)
        if (9 + helloLen > recordEnd) return null

        var pos = 9 + 2 + 32 // legacy_version + random
        if (pos >= recordEnd) return null
        pos += 1 + (data[pos].toInt() and 0xFF) // session id
        val cipherLen = u16be(data, pos) ?: return null
        if (pos + 2 > recordEnd) return null
        pos += 2 + cipherLen
        if (pos + 1 > recordEnd) return null
        pos += 1 + (data[pos].toInt() and 0xFF) // compression methods
        if (pos + 2 > recordEnd) return null
        val extensionsLen = u16be(data, pos) ?: return null
        val extensionsStart = pos + 2
        val extensionsEnd = minOf(extensionsStart + extensionsLen, recordEnd)
        pos = extensionsStart
        while (pos + 4 <= extensionsEnd) {
            val extType = u16be(data, pos) ?: return null
            val extLen = u16be(data, pos + 2) ?: return null
            val extBody = pos + 4
            if (extBody + extLen > extensionsEnd) return null
            if (extType == EXT_SERVER_NAME) {
                if (extLen < 5) return null
                val listLen = u16be(data, extBody) ?: return null
                if ((data[extBody + 2].toInt() and 0xFF) != 0 || listLen < 3) return null
                val nameLen = u16be(data, extBody + 3) ?: return null
                val nameStart = extBody + 5
                val nameEnd = nameStart + nameLen
                if (nameEnd > extBody + extLen || nameEnd > recordEnd) return null
                val sniBytes = data.copyOfRange(nameStart, nameEnd)
                if (sniBytes.any { it.toInt() !in 0x21..0x7E }) return null
                return HelloInfo(
                    sni = String(sniBytes, Charsets.US_ASCII),
                    sniStart = nameStart,
                    sniEnd = nameEnd,
                    recordLen = recordLen,
                    recordTotal = recordEnd,
                )
            }
            pos = extBody + extLen
        }
        return null
    }

    fun readSni(data: ByteArray): String? = parseClientHello(data)?.sni

    /** True when [data] starts like a TLS handshake record (maybe partial). */
    fun looksLikeTlsHandshake(data: ByteArray): Boolean =
        data.size >= 3 &&
            (data[0].toInt() and 0xFF) == TLS_HANDSHAKE &&
            (data[1].toInt() and 0xFF) == 0x03

    /**
     * Expected total size of the first TLS record once its 5-byte header is
     * known, or null if the header is incomplete / not a handshake record.
     */
    fun firstRecordTotal(header: ByteArray): Int? {
        if (header.size < 5 || !looksLikeTlsHandshake(header)) return null
        val len = u16be(header, 3) ?: return null
        if (len <= 0 || len > 18_432) return null // TLSPlaintext max + slack
        return 5 + len
    }
}

/** How the relay treats the first ClientHello. */
enum class BypassMethod(val id: String, val faLabel: String) {
    /** PattNG recipe: per-segment lengths [0,104,1] then [114,1]. */
    PATTNG("pattng", "دستور PattNG"),

    /** Split into multiple TLS records (SNI cut in the middle) + segments. */
    FRAGMENT("fragment", "تکه‌تکه TLS"),

    /** TCP segment splitting only, record bytes untouched. */
    SEGMENT("segment", "تکه‌تکه TCP"),

    /** Plain relay, no splitting (baseline / troubleshooting). */
    OFF("off", "خاموش");

    companion object {
        fun fromId(id: String?): BypassMethod =
            entries.firstOrNull { it.id == id } ?: PATTNG
    }
}

/**
 * Pure fragmentation planning: given the first chunk read from the client
 * (ideally the whole first TLS record), produce the list of byte chunks to
 * write upstream, in order. Concatenating the chunks of SEGMENT/PATTNG
 * yields the original bytes; FRAGMENT inserts extra TLS record headers, so
 * the handshake payload is preserved but record framing changes (legal TLS:
 * a handshake message may span multiple records).
 */
object FragmentPlan {

    /**
     * PattNG / patterniha anti-DPI recipe, as two finalmask fragment masks:
     * first `tlshello` with per-segment lengths [0,104,1], then `1-1` with
     * lengths [114,1]. A leading 0 means "no forced cut at the very start";
     * composing both masks gives cut points after bytes 104, 105, 114, 115
     * of the ClientHello stream, i.e. segment sizes [104, 1, 9, 1, rest].
     * The SNI (which typically starts around byte ~110-130 in a browser /
     * Xray ClientHello) is therefore split across several tiny segments.
     */
    val PATTNG_STAGE1: List<Int> = listOf(0, 104, 1)
    val PATTNG_STAGE2: List<Int> = listOf(114, 1)

    /** Segment sizes for the composed PattNG recipe (last = remainder). */
    fun pattngSegmentSizes(
        stage1: List<Int> = PATTNG_STAGE1,
        stage2: List<Int> = PATTNG_STAGE2,
    ): List<Int> {
        val cuts = sortedSetOf<Int>()
        for (stage in listOf(stage1, stage2)) {
            var acc = 0
            for (len in stage) {
                acc += len
                if (acc > 0) cuts.add(acc)
            }
        }
        val sizes = mutableListOf<Int>()
        var prev = 0
        for (cut in cuts) {
            sizes.add(cut - prev)
            prev = cut
        }
        return sizes // caller appends the remainder
    }

    /** Split [data] into chunks of the given [sizes]; remainder is last. */
    fun splitBySizes(data: ByteArray, sizes: List<Int>): List<ByteArray> {
        if (data.isEmpty()) return emptyList()
        val out = mutableListOf<ByteArray>()
        var pos = 0
        for (size in sizes) {
            if (pos >= data.size) break
            if (size <= 0) continue
            val end = minOf(pos + size, data.size)
            out.add(data.copyOfRange(pos, end))
            pos = end
        }
        if (pos < data.size) out.add(data.copyOfRange(pos, data.size))
        return out
    }

    /** Split [data] into fixed-size chunks of at most [size] bytes. */
    fun splitFixed(data: ByteArray, size: Int): List<ByteArray> {
        require(size > 0) { "fragment size must be positive" }
        if (data.isEmpty()) return emptyList()
        val out = mutableListOf<ByteArray>()
        var pos = 0
        while (pos < data.size) {
            val end = minOf(pos + size, data.size)
            out.add(data.copyOfRange(pos, end))
            pos = end
        }
        return out
    }

    /**
     * Re-frame the first TLS record as several records, cutting the
     * handshake payload at [payloadCuts] (offsets inside the record payload,
     * i.e. relative to byte 5). Returns null if [data] is not a complete
     * first record. Bytes after the first record are returned as a final
     * untouched chunk.
     */
    fun splitTlsRecord(data: ByteArray, payloadCuts: List<Int>): List<ByteArray>? {
        val total = TlsHello.firstRecordTotal(data) ?: return null
        if (data.size < total) return null
        val versionMajor = data[1]
        val versionMinor = data[2]
        val payload = data.copyOfRange(5, total)
        val cuts = payloadCuts.filter { it in 1 until payload.size }.distinct().sorted()
        if (cuts.isEmpty()) return listOf(data)
        val out = mutableListOf<ByteArray>()
        var prev = 0
        for (cut in cuts + payload.size) {
            val piece = payload.copyOfRange(prev, cut)
            val header = byteArrayOf(
                TlsHello.TLS_HANDSHAKE.toByte(), versionMajor, versionMinor,
                ((piece.size shr 8) and 0xFF).toByte(), (piece.size and 0xFF).toByte(),
            )
            out.add(header + piece)
            prev = cut
        }
        if (data.size > total) out.add(data.copyOfRange(total, data.size))
        return out
    }

    /**
     * Build the write plan for the first client chunk.
     *
     * @param fragmentSize chunk size for SEGMENT / FRAGMENT modes
     * @param pattngSizes editable per-segment sizes for PATTNG mode
     *   (remainder appended automatically)
     */
    fun plan(
        data: ByteArray,
        method: BypassMethod,
        fragmentSize: Int = 64,
        pattngSizes: List<Int> = pattngSegmentSizes(),
    ): List<ByteArray> {
        if (data.isEmpty()) return emptyList()
        return when (method) {
            BypassMethod.OFF -> listOf(data)
            BypassMethod.PATTNG -> splitBySizes(data, pattngSizes)
            BypassMethod.SEGMENT -> splitFixed(data, fragmentSize.coerceAtLeast(1))
            BypassMethod.FRAGMENT -> {
                val info = TlsHello.parseClientHello(data)
                if (info == null) {
                    // Not a parseable ClientHello: fall back to TCP splitting.
                    splitFixed(data, fragmentSize.coerceAtLeast(1))
                } else {
                    // Cut inside the SNI hostname and once before it, so no
                    // single TLS record contains the full hostname.
                    val sniMidPayload = (info.sniStart + info.sniEnd) / 2 - 5
                    val beforeSniPayload = info.sniStart - 5
                    val records = splitTlsRecord(
                        data,
                        listOf(beforeSniPayload, sniMidPayload),
                    ) ?: return splitFixed(data, fragmentSize.coerceAtLeast(1))
                    // Also segment-split each record so a DPI that only
                    // looks at the first TCP segment sees a partial hello.
                    records.flatMap { splitFixed(it, fragmentSize.coerceAtLeast(1)) }
                }
            }
        }
    }

    /** Parse an editable lengths field like "104,1,9,1" (spaces ok). */
    fun parseSizes(text: String): List<Int>? {
        val parts = text.split(',', ' ', ';').map { it.trim() }.filter { it.isNotEmpty() }
        if (parts.isEmpty()) return null
        val sizes = parts.map { it.toIntOrNull() ?: return null }
        if (sizes.any { it < 0 || it > 4096 }) return null
        return sizes
    }
}

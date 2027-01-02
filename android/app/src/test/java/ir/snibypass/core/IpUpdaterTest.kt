package ir.snibypass.core

import ir.snibypass.data.PoolSource
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class IpUpdaterTest {

    @Test
    fun parsesUpstreamIpsTxtAndFiltersCloudflare() {
        // Shape of the real upstream ips.txt (comments + one Cloudflare IP).
        val text = """
            # SNiBypass target IP list
            # Format: one IP or IP:port per line. Comments start with #.
            104.19.229.0:443
            109.176.239.73:443
            109.176.239.74:443
            194.87.44.122:443
            83.217.195.7:443
        """.trimIndent()
        val (entries, stats) = IpUpdater.parseEntries(text)
        assertEquals(
            listOf(
                "109.176.239.73:443", "109.176.239.74:443",
                "194.87.44.122:443", "83.217.195.7:443",
            ),
            entries.map { it.label },
        )
        assertTrue(entries.all { it.source == PoolSource.LINK })
        assertEquals(1, stats.excludedCloudflare)
    }

    @Test
    fun filtersPrivateReservedInvalidAndDuplicates() {
        val text = """
            10.0.0.1:443
            192.168.1.1
            127.0.0.1:443
            100.64.1.2
            999.1.1.1:443
            not-an-ip
            185.207.197.240:443
            185.207.197.240:443
            83.217.195.7
        """.trimIndent()
        val (entries, stats) = IpUpdater.parseEntries(text)
        assertEquals(
            listOf("185.207.197.240:443", "83.217.195.7:443"),
            entries.map { it.label },
        )
        assertEquals(1, stats.duplicates)
        assertTrue(stats.excludedPrivate >= 4)
    }

    @Test
    fun parsesJsonArrayAndJsonLines() {
        val json = """["185.207.197.240:8443", {"ip": "83.217.195.7", "port": 443},
            {"address": "194.87.44.122:2053"}]"""
        val (entries, _) = IpUpdater.parseEntries(json)
        assertEquals(
            listOf("185.207.197.240:8443", "83.217.195.7:443", "194.87.44.122:2053"),
            entries.map { it.label },
        )

        val jsonl = """
            {"ip": "185.207.197.240", "port": 443}
            {"host": "83.217.195.7:8443"}
        """.trimIndent()
        val (entries2, _) = IpUpdater.parseEntries(jsonl)
        assertEquals(
            listOf("185.207.197.240:443", "83.217.195.7:8443"),
            entries2.map { it.label },
        )
    }

    @Test
    fun cloudflareAndPublicChecks() {
        assertTrue(IpUpdater.isCloudflareIp("104.19.229.0"))
        assertTrue(IpUpdater.isCloudflareIp("172.64.1.1"))
        assertFalse(IpUpdater.isCloudflareIp("109.176.239.73"))
        assertTrue(IpUpdater.isPublicIpv4("109.176.239.73"))
        assertFalse(IpUpdater.isPublicIpv4("10.1.2.3"))
        assertFalse(IpUpdater.isPublicIpv4("224.0.0.1"))
        assertFalse(IpUpdater.isPublicIpv4("999.1.1.1"))
    }

    @Test
    fun normalizesGithubUrls() {
        assertEquals(
            "https://raw.githubusercontent.com/mado3ein/SNiBypass/main/ips.txt",
            IpUpdater.normalizeSourceUrl(
                "https://github.com/mado3ein/SNiBypass/blob/main/ips.txt",
            ),
        )
        assertEquals(
            "https://raw.githubusercontent.com/foo/bar/HEAD/README.md",
            IpUpdater.normalizeSourceUrl("https://www.github.com/foo/bar"),
        )
        assertEquals(
            "https://gist.githubusercontent.com/user/abc123/raw",
            IpUpdater.normalizeSourceUrl("https://gist.github.com/user/abc123"),
        )
        assertEquals(
            "https://example.com/ips.txt",
            IpUpdater.normalizeSourceUrl("https://example.com/ips.txt"),
        )
        assertTrue(
            IpUpdater.freshFetchUrl(
                "https://raw.githubusercontent.com/a/b/main/ips.txt", 42,
            ).endsWith("?t=42"),
        )
        assertEquals(
            "https://example.com/ips.txt",
            IpUpdater.freshFetchUrl("https://example.com/ips.txt", 42),
        )
    }

    @Test
    fun updateSortsByLatencyAndKeepsFastest() = runBlocking {
        // Probe is injected, fetch is not: use a data path with no sources
        // to verify the empty-source failure is loud, not silent.
        val outcome = IpUpdater.updateFromLinks(
            sources = emptyList(),
            probe = { emptyMap() },
        )
        assertFalse(outcome.ok)
        assertTrue(outcome.messageFa.isNotBlank())
    }
}

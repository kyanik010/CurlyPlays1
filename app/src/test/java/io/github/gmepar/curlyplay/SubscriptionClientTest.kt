package io.github.gmepar.curlyplay

import io.github.gmepar.curlyplay.data.PlaylistRepository
import io.github.gmepar.curlyplay.data.SubscriptionError
import io.github.gmepar.curlyplay.data.XtreamClient
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.ConnectException
import java.net.SocketTimeoutException
import java.net.UnknownHostException

class SubscriptionClientTest {

    private val repo = PlaylistRepository()

    @Test
    fun normalizeServerUrl_acceptsHttpHttpsPortsAndStripsTrailingSlash() {
        assertEquals(
            "http://example.com:8080",
            XtreamClient.normalizeServerUrl("  http://example.com:8080/  ")
        )
        assertEquals(
            "https://iptv.example.net",
            XtreamClient.normalizeServerUrl("https://iptv.example.net///")
        )
        assertEquals(
            "http://panel.example.org:25461",
            XtreamClient.normalizeServerUrl("http://panel.example.org:25461/player_api.php?username=a&password=b")
        )
        assertNull(XtreamClient.normalizeServerUrl("ftp://example.com:21"))
        assertNull(XtreamClient.normalizeServerUrl("example.com:8080"))
        assertNull(XtreamClient.normalizeServerUrl("http://bad host.com:8080"))
        assertNull(XtreamClient.normalizeServerUrl(""))
    }

    @Test
    fun parseAuthResponse_acceptsActiveAccountAndExtractsMetadata() {
        val futureEpoch = (System.currentTimeMillis() / 1000L) + 86_400L * 30L
        val json = """
            {
              "user_info": {
                "auth": 1,
                "status": "Active",
                "exp_date": "$futureEpoch",
                "is_trial": "0",
                "active_cons": "1",
                "max_connections": "3"
              }
            }
        """.trimIndent()

        val result = XtreamClient.parseAuthResponse(json, "http://example.com:8080")
        assertTrue(result is XtreamClient.AuthParseResult.Ok)
        val info = (result as XtreamClient.AuthParseResult.Ok).accountInfo
        assertEquals("Active", info.status)
        assertEquals(futureEpoch, info.expDateEpochSec)
        assertEquals("1", info.activeConnections)
        assertEquals("3", info.maxConnections)
    }

    @Test
    fun parseAuthResponse_rejectsInvalidAuthExpiredAndMalformedJson() {
        val wrongCreds = XtreamClient.parseAuthResponse(
            """{"user_info":{"auth":0,"status":"Active"}}""",
            "http://example.com:8080"
        )
        assertEquals(
            SubscriptionError.INVALID_CREDENTIALS,
            (wrongCreds as XtreamClient.AuthParseResult.Err).error
        )

        val expiredStatus = XtreamClient.parseAuthResponse(
            """{"user_info":{"auth":1,"status":"Expired"}}""",
            "http://example.com:8080"
        )
        assertEquals(
            SubscriptionError.SUBSCRIPTION_EXPIRED,
            (expiredStatus as XtreamClient.AuthParseResult.Err).error
        )

        val pastDate = XtreamClient.parseAuthResponse(
            """{"user_info":{"auth":1,"status":"Active","exp_date":"1600000000"}}""",
            "http://example.com:8080"
        )
        assertEquals(
            SubscriptionError.SUBSCRIPTION_EXPIRED,
            (pastDate as XtreamClient.AuthParseResult.Err).error
        )

        val malformed = XtreamClient.parseAuthResponse(
            "<html>200 OK Not JSON</html>",
            "http://example.com:8080"
        )
        assertEquals(
            SubscriptionError.UNEXPECTED_RESPONSE,
            (malformed as XtreamClient.AuthParseResult.Err).error
        )

        val missingUserInfo = XtreamClient.parseAuthResponse(
            """{"status":"ok"}""",
            "http://example.com:8080"
        )
        assertEquals(
            SubscriptionError.UNEXPECTED_RESPONSE,
            (missingUserInfo as XtreamClient.AuthParseResult.Err).error
        )
    }

    @Test
    fun parseM3uWithMeta_extractsHeaderEpgHandlesBomAndLargePlaylists() {
        val sb = StringBuilder()
        sb.append("\uFEFF#EXTM3U url-tvg=\"https://epg.example.com/guide.xml.gz\"\n")
        for (i in 1..1500) {
            sb.append("#EXTINF:-1 tvg-id=\"ch$i\" tvg-logo=\"https://logo.example.com/$i.png\" group-title=\"Group ${i % 10}\",Channel $i\n")
            sb.append("https://stream.example.com/live/ch$i.m3u8?token=abc$i&type=hls\n")
        }

        val parsed = repo.parseM3uWithMeta(sb.toString())
        assertEquals("https://epg.example.com/guide.xml.gz", parsed.epgUrl)
        assertEquals(1500, parsed.channels.size)
        assertEquals("Channel 1", parsed.channels[0].name)
        assertEquals("Group 1", parsed.channels[0].category)
        assertEquals("ch1", parsed.channels[0].epgId)
        assertEquals("https://logo.example.com/1.png", parsed.channels[0].logo)
        assertEquals("https://stream.example.com/live/ch1.m3u8?token=abc1&type=hls", parsed.channels[0].url)
    }

    @Test
    fun parseM3uWithMeta_returnsEmptyForCorruptContent() {
        val parsed = repo.parseM3uWithMeta("not a playlist at all\njust plain text")
        assertTrue(parsed.channels.isEmpty())
        assertNull(parsed.epgUrl)
    }

    @Test
    fun getFallbackChannels_returnsEmptyList_noGeorgianDefaults() {
        assertTrue(repo.getFallbackChannels().isEmpty())
    }

    @Test
    fun subscriptionError_mapsNetworkExceptionsAccurately() {
        assertEquals(
            SubscriptionError.DNS_FAILURE,
            SubscriptionError.fromThrowable(UnknownHostException("no host"))
        )
        assertEquals(
            SubscriptionError.TIMEOUT,
            SubscriptionError.fromThrowable(SocketTimeoutException("timed out"))
        )
        assertEquals(
            SubscriptionError.SERVER_UNREACHABLE,
            SubscriptionError.fromThrowable(ConnectException("refused"))
        )
    }
}

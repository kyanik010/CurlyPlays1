package io.github.gmepar.curlyplay.data

import io.github.gmepar.curlyplay.AppConfig
import io.github.gmepar.curlyplay.model.Channel
import java.io.BufferedReader
import java.io.InputStreamReader
import java.io.StringReader
import java.net.HttpURLConnection
import java.net.URL

/**
 * Loads and parses ONLY the user's own IPTV subscriptions (Xtream Codes API and M3U/M3U8 URLs).
 * Built-in Georgian default channels and automatic fallbacks have been completely removed from
 * the application runtime.
 */
class PlaylistRepository {

    data class FetchResult(
        val channels: List<Channel>,
        val epgUrls: List<String>,
        val fromNetwork: Boolean,
        val errors: List<ProfileLoadError> = emptyList(),
        val accountUpdates: Map<String, XtreamClient.AccountInfo> = emptyMap(),
        val profileEpgUrls: Map<String, String> = emptyMap(),
        val syncedProfileIds: Set<String> = emptySet()
    )

    data class ParsedM3u(
        val channels: List<Channel>,
        val epgUrl: String? = null
    )

    sealed class M3uFetchResult {
        data class Success(
            val channels: List<Channel>,
            val epgUrl: String? = null
        ) : M3uFetchResult()

        data class Failure(
            val error: SubscriptionError,
            val httpCode: Int = 0
        ) : M3uFetchResult()
    }

    fun fetchPlaylistBundle(
        primaryJsonUrl: String = "",
        userM3uUrls: List<String> = emptyList(),
        customChannels: List<Channel> = emptyList(),
        extraProfiles: List<PlaylistProfileManager.PlaylistProfile> = emptyList(),
        activeProfileId: String = PlaylistProfileManager.ACTIVE_ALL
    ): FetchResult {
        val mergedChannels = ArrayList<Channel>()
        val seenUrls = HashSet<String>()
        val epgUrls = LinkedHashSet<String>()
        val errors = ArrayList<ProfileLoadError>()
        val accountUpdates = HashMap<String, XtreamClient.AccountInfo>()
        val profileEpgUrls = HashMap<String, String>()
        val syncedProfileIds = HashSet<String>()
        var anyNetworkSuccess = false

        val profilesToFetch = when (activeProfileId) {
            PlaylistProfileManager.ACTIVE_ALL,
            PlaylistProfileManager.ACTIVE_PRIMARY -> extraProfiles.filter { it.enabled }
            else -> extraProfiles.filter { it.id == activeProfileId }
        }

        val xtreamClient = XtreamClient()
        for (profile in profilesToFetch) {
            when (profile.type) {
                PlaylistProfileManager.TYPE_M3U -> {
                    when (val res = fetchM3uWithResult(profile.url)) {
                        is M3uFetchResult.Success -> {
                            anyNetworkSuccess = true
                            syncedProfileIds.add(profile.id)
                            res.epgUrl?.takeIf { it.isNotBlank() }?.let {
                                epgUrls.add(it)
                                profileEpgUrls[profile.id] = it
                            }
                            for (ch in res.channels) {
                                if (seenUrls.add(ch.url)) {
                                    mergedChannels.add(
                                        ch.copy(category = "${profile.name} · ${ch.category}")
                                    )
                                }
                            }
                        }
                        is M3uFetchResult.Failure -> {
                            errors.add(
                                ProfileLoadError(
                                    profileId = profile.id,
                                    profileName = profile.name,
                                    error = res.error,
                                    httpCode = res.httpCode
                                )
                            )
                        }
                    }
                }
                PlaylistProfileManager.TYPE_XTREAM -> {
                    when (val res = xtreamClient.authenticateAndFetch(profile)) {
                        is XtreamClient.XtreamResult.Success -> {
                            anyNetworkSuccess = true
                            syncedProfileIds.add(profile.id)
                            accountUpdates[profile.id] = res.accountInfo
                            if (res.epgUrl.isNotBlank()) {
                                epgUrls.add(res.epgUrl)
                                profileEpgUrls[profile.id] = res.epgUrl
                            }
                            for (ch in res.channels) {
                                if (seenUrls.add(ch.url)) {
                                    mergedChannels.add(ch)
                                }
                            }
                        }
                        is XtreamClient.XtreamResult.Failure -> {
                            errors.add(
                                ProfileLoadError(
                                    profileId = profile.id,
                                    profileName = profile.name,
                                    error = res.error,
                                    httpCode = res.httpCode
                                )
                            )
                        }
                    }
                }
            }
        }

        // Legacy user-added M3U URLs (only those explicitly added by the user)
        if (activeProfileId == PlaylistProfileManager.ACTIVE_ALL ||
            activeProfileId == PlaylistProfileManager.ACTIVE_PRIMARY
        ) {
            for (userUrl in userM3uUrls) {
                val trimmed = userUrl.trim()
                if (trimmed.isEmpty()) continue
                when (val res = fetchM3uWithResult(trimmed)) {
                    is M3uFetchResult.Success -> {
                        anyNetworkSuccess = true
                        res.epgUrl?.takeIf { it.isNotBlank() }?.let { epgUrls.add(it) }
                        for (ch in res.channels) {
                            if (seenUrls.add(ch.url)) {
                                mergedChannels.add(ch)
                            }
                        }
                    }
                    is M3uFetchResult.Failure -> {
                        errors.add(
                            ProfileLoadError(
                                profileId = "legacy_m3u",
                                profileName = "M3U",
                                error = res.error,
                                httpCode = res.httpCode
                            )
                        )
                    }
                }
            }

            // User-added custom individual channels (never built-in defaults)
            for (custom in customChannels) {
                if (seenUrls.add(custom.url)) {
                    mergedChannels.add(custom)
                }
            }
        }

        return FetchResult(
            channels = mergedChannels,
            epgUrls = epgUrls.toList(),
            fromNetwork = anyNetworkSuccess && mergedChannels.isNotEmpty(),
            errors = errors,
            accountUpdates = accountUpdates,
            profileEpgUrls = profileEpgUrls,
            syncedProfileIds = syncedProfileIds
        )
    }

    /**
     * Downloads and parses an M3U/M3U8 playlist URL in streaming fashion with typed error mapping.
     * Supports long URLs with query parameters, HTTP & HTTPS, redirects, and large playlists.
     */
    fun fetchM3uWithResult(requestUrl: String): M3uFetchResult {
        val initial = requestUrl.trim()
        if (initial.isEmpty()) {
            return M3uFetchResult.Failure(SubscriptionError.INVALID_URL)
        }
        val schemeValid = initial.startsWith("http://", ignoreCase = true) ||
            initial.startsWith("https://", ignoreCase = true)
        if (!schemeValid) {
            return M3uFetchResult.Failure(SubscriptionError.INVALID_URL)
        }
        if (!UrlSecurityValidator.isSafeExternalPlaylistUrl(initial)) {
            return M3uFetchResult.Failure(SubscriptionError.SECURITY_BLOCKED)
        }

        var currentUrl = initial
        for (hop in 0..MAX_REDIRECT_HOPS) {
            if (!UrlSecurityValidator.isSafeExternalPlaylistUrl(currentUrl)) {
                return M3uFetchResult.Failure(SubscriptionError.SECURITY_BLOCKED)
            }
            var connection: HttpURLConnection? = null
            try {
                val url = URL(currentUrl)
                connection = (url.openConnection() as HttpURLConnection).apply {
                    requestMethod = "GET"
                    connectTimeout = CONNECT_TIMEOUT_MS
                    readTimeout = READ_TIMEOUT_MS
                    useCaches = false
                    instanceFollowRedirects = false
                    setRequestProperty("Cache-Control", "no-cache, no-store")
                    setRequestProperty("Pragma", "no-cache")
                    setRequestProperty("User-Agent", AppConfig.XTREAM_USER_AGENT)
                    setRequestProperty("Accept", "*/*")
                }

                val code = connection.responseCode
                if (code == HttpURLConnection.HTTP_MOVED_PERM ||
                    code == HttpURLConnection.HTTP_MOVED_TEMP ||
                    code == HttpURLConnection.HTTP_SEE_OTHER ||
                    code == 307 ||
                    code == 308
                ) {
                    val location = connection.getHeaderField("Location")?.trim()
                    if (location.isNullOrEmpty() || hop == MAX_REDIRECT_HOPS) {
                        return M3uFetchResult.Failure(SubscriptionError.M3U_REQUEST_FAILED, code)
                    }
                    currentUrl = URL(url, location).toString()
                    continue
                }

                if (code == HttpURLConnection.HTTP_UNAUTHORIZED || code == HttpURLConnection.HTTP_FORBIDDEN) {
                    return M3uFetchResult.Failure(SubscriptionError.INVALID_CREDENTIALS, code)
                }
                if (code !in 200..299) {
                    return M3uFetchResult.Failure(SubscriptionError.M3U_REQUEST_FAILED, code)
                }

                val parsed = BufferedReader(
                    InputStreamReader(connection.inputStream, Charsets.UTF_8),
                    16 * 1024
                ).use { reader ->
                    parseM3uStream(reader)
                }

                if (parsed.channels.isEmpty()) {
                    return M3uFetchResult.Failure(SubscriptionError.M3U_EMPTY_OR_CORRUPT, code)
                }
                return M3uFetchResult.Success(
                    channels = parsed.channels,
                    epgUrl = parsed.epgUrl
                )
            } catch (t: Throwable) {
                return M3uFetchResult.Failure(SubscriptionError.fromThrowable(t, isM3u = true))
            } finally {
                connection?.disconnect()
            }
        }
        return M3uFetchResult.Failure(SubscriptionError.M3U_REQUEST_FAILED)
    }

    fun parseM3u(rawM3u: String): List<Channel> {
        return parseM3uWithMeta(rawM3u).channels
    }

    fun parseM3uWithMeta(rawM3u: String): ParsedM3u {
        if (rawM3u.isBlank()) return ParsedM3u(emptyList(), null)
        return BufferedReader(StringReader(rawM3u)).use { reader ->
            parseM3uStream(reader)
        }
    }

    fun parseM3uStream(reader: BufferedReader): ParsedM3u {
        val channels = ArrayList<Channel>()
        var headerEpgUrl: String? = null
        var pendingName: String? = null
        var pendingCategory: String? = null
        var pendingLogo: String? = null
        var pendingEpgId: String? = null
        var pendingUserAgent: String? = null
        var pendingReferer: String? = null
        var pendingCatchupType: String? = null
        var pendingCatchupSource: String? = null
        var pendingCatchupDays = 0
        var totalChars = 0
        var isFirstLine = true

        while (true) {
            val rawLine = reader.readLine() ?: break
            totalChars += rawLine.length + 1
            if (totalChars > MAX_M3U_CHARS) break

            val line = if (isFirstLine) {
                isFirstLine = false
                rawLine.removePrefix("\uFEFF").trim()
            } else {
                rawLine.trim()
            }
            if (line.isEmpty()) continue

            when {
                line.startsWith("#EXTM3U", ignoreCase = true) -> {
                    val urlTvg = extractM3uAttribute(line, "url-tvg")
                        ?: extractM3uAttribute(line, "x-tvg-url")
                    if (!urlTvg.isNullOrBlank()) {
                        val firstEpg = urlTvg.split(',').firstOrNull()?.trim().orEmpty()
                        if (UrlSecurityValidator.isSafeExternalPlaylistUrl(firstEpg)) {
                            headerEpgUrl = firstEpg
                        }
                    }
                }
                line.startsWith("#EXTINF", ignoreCase = true) -> {
                    pendingCategory = extractM3uAttribute(line, "group-title")
                    pendingLogo = extractM3uAttribute(line, "tvg-logo")
                    pendingEpgId = extractM3uAttribute(line, "tvg-id")
                    pendingCatchupType = extractM3uAttribute(line, "catchup")
                    pendingCatchupSource = extractM3uAttribute(line, "catchup-source")
                    pendingCatchupDays = extractM3uAttribute(line, "catchup-days")?.toIntOrNull()?.coerceAtLeast(0) ?: 0
                    val commaIdx = line.lastIndexOf(',')
                    pendingName = if (commaIdx >= 0 && commaIdx + 1 < line.length) {
                        line.substring(commaIdx + 1).trim()
                    } else {
                        null
                    }
                }
                line.startsWith("#EXTGRP:", ignoreCase = true) -> {
                    val grp = line.substringAfter(":", "").trim()
                    if (grp.isNotEmpty() && pendingCategory.isNullOrBlank()) {
                        pendingCategory = grp
                    }
                }
                line.startsWith("#EXTVLCOPT:", ignoreCase = true) -> {
                    val opt = line.substringAfter(":", "").trim()
                    val eqIdx = opt.indexOf('=')
                    if (eqIdx > 0) {
                        val key = opt.substring(0, eqIdx).trim().lowercase()
                        val value = opt.substring(eqIdx + 1).trim()
                        if (value.isNotEmpty()) {
                            when (key) {
                                "http-user-agent" -> pendingUserAgent = value
                                "http-referrer", "http-referer" -> pendingReferer = value
                            }
                        }
                    }
                }
                line.startsWith("#") -> {
                    // Other directive/comment
                }
                else -> {
                    var streamUrl = line
                    var ua = pendingUserAgent
                    var ref = pendingReferer

                    val pipeIdx = line.indexOf('|')
                    if (pipeIdx > 0) {
                        streamUrl = line.substring(0, pipeIdx).trim()
                        val params = line.substring(pipeIdx + 1).split('&')
                        for (param in params) {
                            val eq = param.indexOf('=')
                            if (eq > 0) {
                                val k = param.substring(0, eq).trim().lowercase()
                                val v = param.substring(eq + 1).trim()
                                if (v.isNotEmpty()) {
                                    when (k) {
                                        "user-agent" -> ua = v
                                        "referer", "referrer" -> ref = v
                                    }
                                }
                            }
                        }
                    }

                    if (channels.size < MAX_M3U_CHANNELS && UrlSecurityValidator.isSafeExternalPlaylistUrl(streamUrl)) {
                        val name = pendingName?.takeIf { it.isNotBlank() } ?: streamUrl
                        val category = pendingCategory?.takeIf { it.isNotBlank() } ?: DEFAULT_M3U_CATEGORY
                        val safeLogo = pendingLogo?.takeIf {
                            it.isNotBlank() && UrlSecurityValidator.isSafeExternalPlaylistUrl(it)
                        }
                        val safeReferer = ref?.takeIf { UrlSecurityValidator.isSafeExternalPlaylistUrl(it) }
                        channels.add(
                            Channel(
                                name = name,
                                category = category,
                                url = streamUrl,
                                userAgent = ua,
                                referer = safeReferer,
                                logo = safeLogo,
                                epgId = pendingEpgId?.takeIf { it.isNotBlank() },
                                catchupType = pendingCatchupType,
                                catchupSource = pendingCatchupSource,
                                catchupDays = pendingCatchupDays
                            )
                        )
                    }

                    pendingName = null
                    pendingCategory = null
                    pendingLogo = null
                    pendingEpgId = null
                    pendingUserAgent = null
                    pendingReferer = null
                    pendingCatchupType = null
                    pendingCatchupSource = null
                    pendingCatchupDays = 0
                }
            }
        }
        return ParsedM3u(channels = channels, epgUrl = headerEpgUrl)
    }

    private fun extractM3uAttribute(extinfLine: String, attrName: String): String? {
        val pattern = M3U_ATTR_REGEX_CACHE[attrName] ?: Regex("""(?i)\b${Regex.escape(attrName)}\s*=\s*"([^"]*)"""")
        val match = pattern.find(extinfLine) ?: return null
        return match.groupValues[1].trim().ifEmpty { null }
    }

    /**
     * Built-in Georgian fallback channels have been permanently removed.
     * The app displays only channels provided by the user's own IPTV subscriptions.
     */
    fun getFallbackChannels(): List<Channel> = emptyList()

    companion object {
        private const val MAX_REDIRECT_HOPS = 4
        const val PERIODIC_PLAYLIST_SYNC_INTERVAL_MS = 3L * 60L * 60L * 1000L

        private const val CONNECT_TIMEOUT_MS = 10_000
        private const val READ_TIMEOUT_MS = 30_000
        private const val MAX_M3U_CHARS = 32 * 1024 * 1024
        private const val MAX_M3U_CHANNELS = 50_000
        private val M3U_ATTR_REGEX_CACHE: Map<String, Regex> = listOf(
            "group-title", "tvg-logo", "tvg-id", "catchup", "catchup-source", "catchup-days", "url-tvg", "x-tvg-url"
        ).associateWith { attr -> Regex("""(?i)\b${Regex.escape(attr)}\s*=\s*"([^"]*)"""") }
        private const val DEFAULT_M3U_CATEGORY = "M3U"
    }
}

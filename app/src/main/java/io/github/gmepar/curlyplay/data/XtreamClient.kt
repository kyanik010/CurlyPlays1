package io.github.gmepar.curlyplay.data

import io.github.gmepar.curlyplay.AppConfig
import io.github.gmepar.curlyplay.model.Channel
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.util.Locale

/**
 * Pure-Kotlin Xtream Codes API client (HttpURLConnection + org.json, zero third-party deps).
 * Authenticates via `player_api.php` (never trusting HTTP 200 alone), parses account status
 * and expiry metadata, and fetches playable Live TV + VOD streams with typed Arabic errors.
 * Sensitive credentials are never logged.
 */
class XtreamClient {

    data class AccountInfo(
        val status: String = "",
        val expDateEpochSec: Long = 0L,
        val isTrial: Boolean = false,
        val activeConnections: String = "",
        val maxConnections: String = "",
        val normalizedServerUrl: String = ""
    )

    sealed class XtreamResult {
        data class Success(
            val channels: List<Channel>,
            val accountInfo: AccountInfo,
            val epgUrl: String
        ) : XtreamResult()

        data class Failure(
            val error: SubscriptionError,
            val httpCode: Int = 0
        ) : XtreamResult()
    }

    private sealed class HttpTextResult {
        data class Ok(val body: String) : HttpTextResult()
        data class Err(val error: SubscriptionError, val httpCode: Int = 0) : HttpTextResult()
    }

    fun fetchProfileChannels(profile: PlaylistProfileManager.PlaylistProfile): List<Channel> {
        return when (val result = authenticateAndFetch(profile)) {
            is XtreamResult.Success -> result.channels
            is XtreamResult.Failure -> emptyList()
        }
    }

    fun authenticateAndFetch(
        profile: PlaylistProfileManager.PlaylistProfile,
        onProgress: ((stage: ProgressStage) -> Unit)? = null
    ): XtreamResult {
        return validateAndFetch(
            profileName = profile.name,
            rawServerUrl = profile.url,
            username = profile.username,
            password = profile.password,
            onProgress = onProgress
        )
    }

    fun validateAndFetch(
        profileName: String,
        rawServerUrl: String,
        username: String,
        password: String,
        onProgress: ((stage: ProgressStage) -> Unit)? = null
    ): XtreamResult {
        val base = normalizeServerUrl(rawServerUrl)
            ?: return XtreamResult.Failure(SubscriptionError.INVALID_URL)
        if (!UrlSecurityValidator.isSafeExternalPlaylistUrl(base)) {
            return XtreamResult.Failure(SubscriptionError.SECURITY_BLOCKED)
        }
        val cleanUser = username.trim()
        val cleanPass = password.trim()
        if (cleanUser.isEmpty() || cleanPass.isEmpty()) {
            return XtreamResult.Failure(SubscriptionError.INVALID_CREDENTIALS)
        }

        val encUser = encodeParam(cleanUser)
        val encPass = encodeParam(cleanPass)
        val apiBase = "$base/player_api.php?username=$encUser&password=$encPass"
        val displayName = profileName.trim().ifEmpty { "Xtream" }

        // Step 1: Authenticate against player_api.php and inspect user_info
        onProgress?.invoke(ProgressStage.AUTHENTICATING)
        val authInfo = when (val authRes = fetchHttpText(apiBase, MAX_AUTH_RESPONSE_CHARS)) {
            is HttpTextResult.Err -> return XtreamResult.Failure(authRes.error, authRes.httpCode)
            is HttpTextResult.Ok -> {
                when (val parsed = parseAuthResponse(authRes.body, base)) {
                    is AuthParseResult.Err -> return XtreamResult.Failure(parsed.error)
                    is AuthParseResult.Ok -> parsed.accountInfo
                }
            }
        }

        val results = ArrayList<Channel>()
        val seenUrls = HashSet<String>()

        // Step 2: Live categories + live streams
        onProgress?.invoke(ProgressStage.LOADING_LIVE)
        val liveCatNames = fetchCategoryMap("$apiBase&action=get_live_categories")
        when (val liveRes = fetchHttpText("$apiBase&action=get_live_streams", MAX_RESPONSE_CHARS)) {
            is HttpTextResult.Ok -> {
                val liveArr = parseJsonArrayOrNull(liveRes.body)
                if (liveArr != null) {
                    val maxLive = liveArr.length().coerceAtMost(MAX_LIVE_STREAMS)
                    for (i in 0 until maxLive) {
                        val obj = liveArr.optJSONObject(i) ?: continue
                        val streamId = obj.optString("stream_id", "").trim()
                            .ifEmpty { obj.optInt("stream_id", 0).takeIf { it > 0 }?.toString().orEmpty() }
                        val name = obj.optString("name", "").trim()
                        if (streamId.isEmpty() || name.isEmpty()) continue

                        val catId = obj.optString("category_id", "").trim()
                        val rawCat = liveCatNames[catId]?.takeIf { it.isNotBlank() } ?: "Live"
                        val category = "$displayName · $rawCat"
                        val hlsUrl = "$base/live/$encUser/$encPass/$streamId.m3u8"
                        val tsUrl = "$base/live/$encUser/$encPass/$streamId.ts"
                        if (!seenUrls.add(hlsUrl)) continue

                        val logo = obj.optString("stream_icon", "").trim().takeIf {
                            UrlSecurityValidator.isSafeExternalPlaylistUrl(it)
                        }
                        val epgId = obj.optString("epg_channel_id", "").trim().ifEmpty { null }
                        val hasArchive = obj.optInt("tv_archive", 0) == 1
                        val archiveDays = obj.optInt("tv_archive_duration", 0).coerceAtLeast(0)

                        results.add(
                            Channel(
                                name = name,
                                category = category,
                                url = hlsUrl,
                                logo = logo,
                                epgId = epgId,
                                backupUrls = listOf(tsUrl),
                                catchupType = if (hasArchive) "xc" else null,
                                catchupDays = if (hasArchive) archiveDays.coerceAtLeast(1) else 0
                            )
                        )
                    }
                }
            }
            is HttpTextResult.Err -> {
                // Continue to try VOD; fail cleanly below if nothing loaded
            }
        }

        // Step 3: VOD categories + VOD movies (integrates automatically with VodResumeManager)
        onProgress?.invoke(ProgressStage.LOADING_VOD)
        val vodCatNames = fetchCategoryMap("$apiBase&action=get_vod_categories")
        when (val vodRes = fetchHttpText("$apiBase&action=get_vod_streams", MAX_RESPONSE_CHARS)) {
            is HttpTextResult.Ok -> {
                val vodArr = parseJsonArrayOrNull(vodRes.body)
                if (vodArr != null) {
                    val maxVod = vodArr.length().coerceAtMost(MAX_VOD_STREAMS)
                    for (i in 0 until maxVod) {
                        val obj = vodArr.optJSONObject(i) ?: continue
                        val streamId = obj.optString("stream_id", "").trim()
                            .ifEmpty { obj.optInt("stream_id", 0).takeIf { it > 0 }?.toString().orEmpty() }
                        val name = obj.optString("name", "").trim()
                        if (streamId.isEmpty() || name.isEmpty()) continue

                        val ext = obj.optString("container_extension", "mp4").trim()
                            .lowercase(Locale.ROOT)
                            .filter { it.isLetterOrDigit() }
                            .ifEmpty { "mp4" }
                        val catId = obj.optString("category_id", "").trim()
                        val rawCat = vodCatNames[catId]?.takeIf { it.isNotBlank() } ?: "VOD"
                        val category = "$displayName · $rawCat"
                        val movieUrl = "$base/movie/$encUser/$encPass/$streamId.$ext"
                        if (!seenUrls.add(movieUrl)) continue

                        val logo = obj.optString("stream_icon", "").trim().takeIf {
                            UrlSecurityValidator.isSafeExternalPlaylistUrl(it)
                        }

                        results.add(
                            Channel(
                                name = name,
                                category = category,
                                url = movieUrl,
                                logo = logo
                            )
                        )
                    }
                }
            }
            is HttpTextResult.Err -> {
                // Non-fatal if live streams loaded
            }
        }

        if (results.isEmpty()) {
            return XtreamResult.Failure(SubscriptionError.NO_CHANNELS)
        }

        val epgUrl = "$base/xmltv.php?username=$encUser&password=$encPass"
        return XtreamResult.Success(
            channels = results,
            accountInfo = authInfo,
            epgUrl = epgUrl
        )
    }

    enum class ProgressStage {
        AUTHENTICATING,
        LOADING_LIVE,
        LOADING_VOD
    }

    internal sealed class AuthParseResult {
        data class Ok(val accountInfo: AccountInfo) : AuthParseResult()
        data class Err(val error: SubscriptionError) : AuthParseResult()
    }

    private fun fetchCategoryMap(requestUrl: String): Map<String, String> {
        val res = fetchHttpText(requestUrl, MAX_CATEGORY_RESPONSE_CHARS)
        val arr = (res as? HttpTextResult.Ok)?.let { parseJsonArrayOrNull(it.body) } ?: return emptyMap()
        val limit = arr.length().coerceAtMost(MAX_CATEGORIES)
        val map = HashMap<String, String>(limit)
        for (i in 0 until limit) {
            val obj = arr.optJSONObject(i) ?: continue
            val id = obj.optString("category_id", "").trim()
            val name = obj.optString("category_name", "").trim()
            if (id.isNotEmpty() && name.isNotEmpty()) {
                map[id] = name
            }
        }
        return map
    }

    private fun parseJsonArrayOrNull(raw: String): JSONArray? {
        val trimmed = raw.trim().removePrefix("\uFEFF")
        if (!trimmed.startsWith("[")) return null
        return try {
            JSONArray(trimmed)
        } catch (_: Exception) {
            null
        }
    }

    private fun fetchHttpText(requestUrl: String, maxChars: Int): HttpTextResult {
        var currentUrl = requestUrl
        for (hop in 0..MAX_REDIRECT_HOPS) {
            if (!UrlSecurityValidator.isSafeExternalPlaylistUrl(currentUrl)) {
                return HttpTextResult.Err(SubscriptionError.SECURITY_BLOCKED)
            }
            var conn: HttpURLConnection? = null
            try {
                val parsed = URL(currentUrl)
                conn = (parsed.openConnection() as HttpURLConnection).apply {
                    requestMethod = "GET"
                    connectTimeout = CONNECT_TIMEOUT_MS
                    readTimeout = READ_TIMEOUT_MS
                    useCaches = false
                    instanceFollowRedirects = false
                    setRequestProperty("User-Agent", AppConfig.XTREAM_USER_AGENT)
                    setRequestProperty("Accept", "application/json, text/plain, */*")
                }
                val code = conn.responseCode
                if (code == HttpURLConnection.HTTP_MOVED_PERM ||
                    code == HttpURLConnection.HTTP_MOVED_TEMP ||
                    code == HttpURLConnection.HTTP_SEE_OTHER ||
                    code == 307 ||
                    code == 308
                ) {
                    val location = conn.getHeaderField("Location")?.trim()
                    if (location.isNullOrEmpty() || hop == MAX_REDIRECT_HOPS) {
                        return HttpTextResult.Err(SubscriptionError.SERVER_UNREACHABLE, code)
                    }
                    currentUrl = URL(parsed, location).toString()
                    continue
                }
                if (code == HttpURLConnection.HTTP_UNAUTHORIZED || code == HttpURLConnection.HTTP_FORBIDDEN) {
                    return HttpTextResult.Err(SubscriptionError.INVALID_CREDENTIALS, code)
                }
                if (code !in 200..299) {
                    return HttpTextResult.Err(SubscriptionError.SERVER_UNREACHABLE, code)
                }
                val text = BufferedReader(InputStreamReader(conn.inputStream, Charsets.UTF_8)).use { reader ->
                    val sb = StringBuilder()
                    val buf = CharArray(8192)
                    var total = 0
                    while (true) {
                        val n = reader.read(buf)
                        if (n <= 0) break
                        total += n
                        if (total > maxChars) {
                            return HttpTextResult.Err(SubscriptionError.UNEXPECTED_RESPONSE, code)
                        }
                        sb.append(buf, 0, n)
                    }
                    sb.toString().trim().removePrefix("\uFEFF")
                }
                return HttpTextResult.Ok(text)
            } catch (t: Throwable) {
                return HttpTextResult.Err(SubscriptionError.fromThrowable(t, isM3u = false))
            } finally {
                conn?.disconnect()
            }
        }
        return HttpTextResult.Err(SubscriptionError.SERVER_UNREACHABLE)
    }

    private fun encodeParam(raw: String): String {
        return try {
            URLEncoder.encode(raw, "UTF-8")
        } catch (_: Exception) {
            raw
        }
    }

    companion object {
        private const val CONNECT_TIMEOUT_MS = 10_000
        private const val READ_TIMEOUT_MS = 25_000
        private const val MAX_REDIRECT_HOPS = 4
        private const val MAX_AUTH_RESPONSE_CHARS = 1 * 1024 * 1024
        private const val MAX_CATEGORY_RESPONSE_CHARS = 4 * 1024 * 1024
        private const val MAX_RESPONSE_CHARS = 32 * 1024 * 1024
        private const val MAX_CATEGORIES = 2_000
        private const val MAX_LIVE_STREAMS = 20_000
        private const val MAX_VOD_STREAMS = 20_000

        /**
         * Normalizes an Xtream server URL: trims whitespace, removes trailing slashes and
         * accidental `/player_api.php` suffix, validates http/https scheme and host,
         * and preserves custom ports (never assuming a fixed port).
         */
        fun normalizeServerUrl(raw: String): String? {
            var candidate = raw.trim()
            if (candidate.isEmpty()) return null
            if (candidate.contains(' ') || candidate.contains('\n') || candidate.contains('\r')) {
                return null
            }
            // Reject unsupported schemes explicitly
            val schemeSep = candidate.indexOf("://")
            if (schemeSep < 0) return null
            val scheme = candidate.substring(0, schemeSep).lowercase(Locale.ROOT)
            if (scheme != "http" && scheme != "https") return null

            // Strip query/fragment if a user pasted a full player_api.php link
            val qIdx = candidate.indexOf('?')
            if (qIdx >= 0) candidate = candidate.substring(0, qIdx)
            val hashIdx = candidate.indexOf('#')
            if (hashIdx >= 0) candidate = candidate.substring(0, hashIdx)

            candidate = candidate.trimEnd('/')
            if (candidate.lowercase(Locale.ROOT).endsWith("/player_api.php")) {
                candidate = candidate.substring(0, candidate.length - "/player_api.php".length).trimEnd('/')
            }
            if (candidate.lowercase(Locale.ROOT).endsWith("/get.php")) {
                candidate = candidate.substring(0, candidate.length - "/get.php".length).trimEnd('/')
            }

            return try {
                val parsed = URL(candidate)
                val host = parsed.host?.trim().orEmpty()
                if (host.isEmpty()) return null
                if (parsed.port != -1 && parsed.port !in 1..65535) return null
                candidate
            } catch (_: Exception) {
                null
            }
        }

        /**
         * Strictly parses Xtream `player_api.php` response JSON.
         * Never treats HTTP 200 alone as valid authentication.
         */
        internal fun parseAuthResponse(rawJson: String, normalizedServerUrl: String): AuthParseResult {
            val trimmed = rawJson.trim().removePrefix("\uFEFF")
            if (!trimmed.startsWith("{")) {
                return AuthParseResult.Err(SubscriptionError.UNEXPECTED_RESPONSE)
            }
            val root = try {
                JSONObject(trimmed)
            } catch (_: Exception) {
                return AuthParseResult.Err(SubscriptionError.UNEXPECTED_RESPONSE)
            }
            val userInfo = root.optJSONObject("user_info")
                ?: return AuthParseResult.Err(SubscriptionError.UNEXPECTED_RESPONSE)

            val authRaw = userInfo.opt("auth")
            val isAuthenticated = when (authRaw) {
                is Number -> authRaw.toInt() == 1
                is Boolean -> authRaw
                is String -> authRaw.trim() == "1" || authRaw.trim().equals("true", ignoreCase = true)
                else -> false
            }
            if (!isAuthenticated) {
                return AuthParseResult.Err(SubscriptionError.INVALID_CREDENTIALS)
            }

            val status = userInfo.optString("status", "").trim()
            val statusLower = status.lowercase(Locale.ROOT)
            if (statusLower == "expired") {
                return AuthParseResult.Err(SubscriptionError.SUBSCRIPTION_EXPIRED)
            }
            if (statusLower == "banned" || statusLower == "disabled") {
                return AuthParseResult.Err(SubscriptionError.INVALID_CREDENTIALS)
            }

            val expDateRaw = userInfo.optString("exp_date", "").trim()
            val expEpochSec = expDateRaw.toLongOrNull()?.coerceAtLeast(0L) ?: 0L
            val nowSec = System.currentTimeMillis() / 1000L
            if (expEpochSec in 1 until nowSec) {
                return AuthParseResult.Err(SubscriptionError.SUBSCRIPTION_EXPIRED)
            }

            val isTrial = userInfo.optString("is_trial", "0").trim() == "1" ||
                userInfo.optInt("is_trial", 0) == 1
            val activeCons = userInfo.optString("active_cons", "").trim()
            val maxCons = userInfo.optString("max_connections", "").trim()

            return AuthParseResult.Ok(
                AccountInfo(
                    status = status.ifEmpty { "Active" },
                    expDateEpochSec = expEpochSec,
                    isTrial = isTrial,
                    activeConnections = activeCons,
                    maxConnections = maxCons,
                    normalizedServerUrl = normalizedServerUrl
                )
            )
        }
    }
}

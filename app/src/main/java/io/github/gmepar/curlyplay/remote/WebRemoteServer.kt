package io.github.gmepar.curlyplay.remote

import io.github.gmepar.curlyplay.data.UrlSecurityValidator
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.net.Inet4Address
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.net.URI
import java.net.URLDecoder
import java.security.MessageDigest
import java.security.SecureRandom
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

class WebRemoteServer(
    private val controller: Controller,
    private val port: Int = DEFAULT_PORT
) {

    interface Controller {
        fun buildStateJson(): JSONObject
        fun buildNowPlayingJson(): JSONObject
        fun getAppIconPngBytes(): ByteArray?
        fun onRemoteCommand(action: String)
        fun onPlayChannelByUrl(url: String): Boolean
        fun onCastStreamUrl(
            url: String,
            title: String?,
            subtitleFileName: String? = null,
            subtitleDisplayName: String? = null
        ): Boolean
        fun onAddCustomChannel(name: String, category: String, url: String, referer: String?): Boolean
        fun onAddCustomM3u(url: String): Boolean
        fun onToggleFavoriteByUrl(url: String): Boolean
        fun onUpdateChannelOrder(
            pinnedUrls: List<String>?,
            customOrder: List<String>?,
            favoritesOrder: List<String>?
        ): Boolean
        fun onSetVisibility(type: String, target: String, hidden: Boolean): Boolean
        fun onExportBackupJson(): JSONObject
        fun onImportBackupJson(backup: JSONObject): Boolean
        fun onVoiceQuery(query: String, lang: String): JSONObject
        fun onKeyboardInput(text: String, submit: Boolean): JSONObject
        fun buildEpgNowJson(categoryFilter: String): JSONObject
        fun buildEpgChannelJson(channelIdOrUrl: String): JSONObject
        fun buildPlaylistsJson(): JSONObject
        fun onAddPlaylistProfile(
            name: String,
            type: String,
            url: String,
            username: String,
            password: String
        ): JSONObject
        fun onPlaylistAction(id: String, action: String): JSONObject
        fun buildVodQueueJson(): JSONObject
        fun onAddVodQueueItem(
            url: String,
            title: String?,
            subtitleFileName: String?,
            subtitleDisplayName: String?,
            playNow: Boolean
        ): JSONObject
        fun onDeleteVodQueueItem(id: String?): JSONObject
        fun onUploadSubtitleSrt(
            fileName: String,
            contentBytes: ByteArray,
            attachCurrent: Boolean
        ): JSONObject
        fun onAdjustSubtitleOffset(deltaMs: Int?, offsetMs: Int?, reset: Boolean): JSONObject
        fun getLastCrashReport(): String?
        fun buildUpdateStatusJson(): JSONObject
        fun onTriggerAppUpdateInstall(): JSONObject
    }

    private val secureRandom = SecureRandom()
    @Volatile
    var sessionToken: String = generateToken256()
        private set
    @Volatile
    var sessionPin: String = generatePin4()
        private set

    private data class RateWindow(var windowStartMs: Long, var count: Int)
    private data class PinFailWindow(var windowStartMs: Long, var failedAttempts: Int, var lockedUntilMs: Long)

    private val activeSessions = ConcurrentHashMap<String, Long>()
    private val rateLimits = ConcurrentHashMap<String, RateWindow>()
    private val mutationRateLimits = ConcurrentHashMap<String, RateWindow>()
    private val pinFailures = ConcurrentHashMap<String, PinFailWindow>()
    private val running = AtomicBoolean(false)

    private fun generateToken256(): String {
        val tokenBytes = ByteArray(32)
        secureRandom.nextBytes(tokenBytes)
        val sb = StringBuilder(64)
        for (b in tokenBytes) {
            sb.append(String.format(Locale.US, "%02x", b))
        }
        return sb.toString()
    }

    private fun generatePin4(): String = String.format(Locale.US, "%04d", secureRandom.nextInt(10_000))

    private fun issueSessionToken(): String {
        val now = System.currentTimeMillis()
        val iter = activeSessions.entries.iterator()
        while (iter.hasNext()) {
            if (iter.next().value <= now) iter.remove()
        }
        while (activeSessions.size >= MAX_ACTIVE_SESSIONS) {
            val oldest = activeSessions.entries.minByOrNull { it.value } ?: break
            activeSessions.remove(oldest.key)
        }
        val token = generateToken256()
        activeSessions[token] = now + SESSION_TTL_MS
        return token
    }

    /**
     * Immediately invalidates all issued phone remote sessions and rotates the QR token + 4-digit PIN.
     * Returns the newly generated 4-digit PIN.
     */
    fun revokeAllSessionsAndRotatePin(): String {
        activeSessions.clear()
        pinFailures.clear()
        sessionToken = generateToken256()
        sessionPin = generatePin4()
        return sessionPin
    }

    @Volatile
    private var serverSocket: ServerSocket? = null
    @Volatile
    private var cachedIconPng: ByteArray? = null
    private var acceptThread: Thread? = null
    private var workerPool: ExecutorService? = null

    fun isRunning(): Boolean = running.get()

    fun start() {
        if (!running.compareAndSet(false, true)) return
        workerPool = ThreadPoolExecutor(
            2,
            MAX_CONCURRENT_SOCKETS,
            30L,
            TimeUnit.SECONDS,
            ArrayBlockingQueue(MAX_SOCKET_QUEUE),
            ThreadPoolExecutor.AbortPolicy()
        ).apply {
            allowCoreThreadTimeOut(true)
        }
        acceptThread = Thread({
            try {
                val socket = ServerSocket().apply {
                    reuseAddress = true
                    bind(InetSocketAddress(port))
                }
                serverSocket = socket
                while (running.get() && !socket.isClosed) {
                    try {
                        val client = socket.accept()
                        val pool = workerPool
                        if (pool == null) {
                            try { client.close() } catch (_: Exception) { }
                        } else {
                            try {
                                pool.execute { handleClient(client) }
                            } catch (_: Throwable) {
                                try { client.close() } catch (_: Exception) { }
                            }
                        }
                    } catch (_: Exception) {
                        if (!running.get()) break
                    }
                }
            } catch (_: Exception) {
                running.set(false)
            }
        }, "CurlyPlay-WebRemote").apply {
            isDaemon = true
            start()
        }
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        try {
            serverSocket?.close()
        } catch (_: Exception) {
            // Ignore close errors
        }
        serverSocket = null
        workerPool?.shutdownNow()
        workerPool = null
        acceptThread = null
        activeSessions.clear()
        rateLimits.clear()
        mutationRateLimits.clear()
        pinFailures.clear()
    }

    private fun checkRateLimitRetryAfterSeconds(remoteIp: String): Int {
        return checkWindowRateLimit(rateLimits, remoteIp, RATE_WINDOW_MS, RATE_MAX_REQUESTS)
    }

    private fun checkMutationRateLimitRetryAfterSeconds(remoteIp: String): Int {
        return checkWindowRateLimit(mutationRateLimits, remoteIp, RATE_WINDOW_MS, MUTATION_RATE_MAX_REQUESTS)
    }

    private fun checkWindowRateLimit(
        bucketMap: ConcurrentHashMap<String, RateWindow>,
        remoteIp: String,
        windowMs: Long,
        maxRequests: Int
    ): Int {
        val now = System.currentTimeMillis()
        if (bucketMap.size > MAX_TRACKED_RATE_IPS) {
            val iter = bucketMap.entries.iterator()
            while (iter.hasNext()) {
                if (now - iter.next().value.windowStartMs > windowMs) iter.remove()
            }
        }
        val entry = bucketMap.getOrPut(remoteIp) { RateWindow(now, 0) }
        synchronized(entry) {
            if (now - entry.windowStartMs > windowMs) {
                entry.windowStartMs = now
                entry.count = 1
                return 0
            }
            entry.count++
            if (entry.count <= maxRequests) return 0
            val remainingMs = (entry.windowStartMs + windowMs) - now
            return ((remainingMs + 999L) / 1000L).toInt().coerceAtLeast(1)
        }
    }

    private fun getPinThrottleRemainingSeconds(remoteIp: String): Int {
        val entry = pinFailures[remoteIp] ?: return 0
        val now = System.currentTimeMillis()
        synchronized(entry) {
            if (entry.lockedUntilMs > now) {
                return ((entry.lockedUntilMs - now + 999L) / 1000L).toInt().coerceAtLeast(1)
            }
            if (entry.lockedUntilMs > 0L) {
                entry.lockedUntilMs = 0L
                entry.failedAttempts = 0
                entry.windowStartMs = now
            }
            return 0
        }
    }

    private fun recordPinFailure(remoteIp: String): Int {
        val now = System.currentTimeMillis()
        val entry = pinFailures.getOrPut(remoteIp) { PinFailWindow(now, 0, 0L) }
        synchronized(entry) {
            if (entry.lockedUntilMs > now) {
                return ((entry.lockedUntilMs - now + 999L) / 1000L).toInt().coerceAtLeast(1)
            }
            if (now - entry.windowStartMs > PIN_FAIL_WINDOW_MS) {
                entry.windowStartMs = now
                entry.failedAttempts = 0
                entry.lockedUntilMs = 0L
            }
            entry.failedAttempts++
            if (entry.failedAttempts >= PIN_MAX_FAILED_ATTEMPTS) {
                entry.lockedUntilMs = now + PIN_COOLDOWN_MS
                return (PIN_COOLDOWN_MS / 1000L).toInt().coerceAtLeast(1)
            }
            return 0
        }
    }

    private fun resetPinFailures(remoteIp: String) {
        pinFailures.remove(remoteIp)
    }

    private fun isValidSessionToken(providedToken: String?): Boolean {
        val clean = providedToken?.trim() ?: return false
        if (clean.length != 64) return false
        val providedBytes = clean.toByteArray(Charsets.UTF_8)
        // Check QR bootstrap token in constant time
        if (MessageDigest.isEqual(providedBytes, sessionToken.toByteArray(Charsets.UTF_8))) {
            return true
        }
        // Check active PIN-issued 24h sessions (capped at 10 entries)
        val now = System.currentTimeMillis()
        var matched = false
        val iter = activeSessions.entries.iterator()
        while (iter.hasNext()) {
            val entry = iter.next()
            if (entry.value <= now) {
                iter.remove()
                continue
            }
            if (MessageDigest.isEqual(providedBytes, entry.key.toByteArray(Charsets.UTF_8))) {
                matched = true
            }
        }
        return matched
    }

    private fun isValidPin(providedPin: String?): Boolean {
        return verifyPinConstantTime(providedPin, sessionPin)
    }

    private fun writeRateLimitResponse(output: BufferedOutputStream, retryAfterSeconds: Int) {
        val secs = retryAfterSeconds.coerceAtLeast(1)
        val payload = JSONObject()
            .put("ok", false)
            .put("error", "rate_limit")
            .put("retryAfterSeconds", secs)
            .put("message", "محاولات كثيرة جداً — أعد المحاولة خلال $secs ثانية")
            .toString()
        writeResponse(
            output = output,
            status = 429,
            contentType = "application/json; charset=utf-8",
            body = payload.toByteArray(Charsets.UTF_8),
            extraHeaders = "Retry-After: $secs\r\n"
        )
    }

    private fun handleClient(socket: Socket) {
        try {
            socket.soTimeout = SOCKET_TIMEOUT_MS
            val remoteAddr = socket.inetAddress
            val clientIp = remoteAddr?.hostAddress ?: "unknown"
            val output = BufferedOutputStream(socket.getOutputStream())
            if (!isPrivateLanInetAddress(remoteAddr)) {
                writeResponse(
                    output,
                    403,
                    "application/json; charset=utf-8",
                    """{"ok":false,"error":"lan_only"}""".toByteArray(Charsets.UTF_8)
                )
                output.flush()
                return
            }
            val input = BufferedInputStream(socket.getInputStream())

            val generalRetrySecs = checkRateLimitRetryAfterSeconds(clientIp)
            if (generalRetrySecs > 0) {
                writeRateLimitResponse(output, generalRetrySecs)
                output.flush()
                return
            }

            val requestLine = readLine(input) ?: return
            var totalHeaderBytes = requestLine.length + 2
            if (totalHeaderBytes > MAX_TOTAL_HEADER_BYTES) {
                writeResponse(output, 413, "application/json; charset=utf-8", """{"ok":false,"error":"headers_too_large"}""".toByteArray(Charsets.UTF_8))
                output.flush()
                return
            }
            val parts = requestLine.trim().split(Regex("\\s+"))
            if (parts.size < 2) return
            val method = parts[0].uppercase(Locale.ROOT)
            val fullTarget = parts[1]
            val rawPath = fullTarget.substringBefore("?")
            val queryString = fullTarget.substringAfter("?", "")
            val maxAllowedBytes = maxBodyBytesForPath(rawPath)

            var contentLength = 0
            var contentTypeHeader = ""
            var transferEncodingHeader = ""
            var hostHeader: String? = null
            var originHeader: String? = null
            var authTokenHeader: String? = null
            var subtitleFilenameHeader: String? = null
            var headerCount = 0
            while (true) {
                val headerLine = readLine(input) ?: break
                if (headerLine.isEmpty()) break
                headerCount++
                totalHeaderBytes += headerLine.length + 2
                if (headerCount > MAX_HEADER_COUNT || totalHeaderBytes > MAX_TOTAL_HEADER_BYTES) {
                    writeResponse(output, 413, "application/json; charset=utf-8", """{"ok":false,"error":"headers_too_large"}""".toByteArray(Charsets.UTF_8))
                    output.flush()
                    return
                }
                val colon = headerLine.indexOf(':')
                if (colon > 0) {
                    val key = headerLine.substring(0, colon).trim().lowercase(Locale.ROOT)
                    val value = headerLine.substring(colon + 1).trim()
                    when (key) {
                        "content-length" -> {
                            val parsedLen = value.toIntOrNull() ?: -1
                            if (parsedLen < 0 || parsedLen > maxAllowedBytes) {
                                writeResponse(output, 413, "application/json; charset=utf-8", """{"ok":false,"error":"payload_too_large"}""".toByteArray(Charsets.UTF_8))
                                output.flush()
                                return
                            }
                            contentLength = parsedLen
                        }
                        "content-type" -> contentTypeHeader = value
                        "transfer-encoding" -> transferEncodingHeader = value
                        "host" -> hostHeader = value
                        "origin" -> originHeader = value
                        "x-auth-token" -> authTokenHeader = value
                        "x-subtitle-filename" -> subtitleFilenameHeader = value
                        "authorization" -> {
                            if (value.startsWith("Bearer ", ignoreCase = true)) {
                                authTokenHeader = value.substring(7).trim()
                            }
                        }
                    }
                }
            }

            // Reject unbounded chunked uploads on state-changing requests before reading into memory
            if ((method == "POST" || method == "PUT") &&
                transferEncodingHeader.contains("chunked", ignoreCase = true)
            ) {
                writeResponse(
                    output,
                    413,
                    "application/json; charset=utf-8",
                    """{"ok":false,"error":"payload_too_large"}""".toByteArray(Charsets.UTF_8)
                )
                output.flush()
                return
            }

            val queryToken = extractQueryParam(queryString, "token")
            val candidateAuth = authTokenHeader ?: queryToken

            val bodyBytes = if (contentLength > 0) {
                val buf = ByteArray(contentLength)
                var readTotal = 0
                while (readTotal < contentLength) {
                    val n = input.read(buf, readTotal, contentLength - readTotal)
                    if (n <= 0) break
                    readTotal += n
                }
                if (readTotal == contentLength) buf else buf.copyOf(readTotal)
            } else {
                ByteArray(0)
            }
            val bodyString = if (
                bodyBytes.isNotEmpty() &&
                (rawPath != "/api/subtitle/upload" || contentTypeHeader.lowercase(Locale.ROOT).contains("json"))
            ) {
                String(bodyBytes, Charsets.UTF_8)
            } else {
                ""
            }

            if (method == "OPTIONS") {
                writeResponse(output, 204, "text/plain", ByteArray(0))
                output.flush()
                return
            }

            // DNS Rebinding, CSRF & mutation rate-limit guard on all state-changing API requests
            if ((method == "POST" || method == "PUT" || method == "DELETE") && rawPath.startsWith("/api/")) {
                if (!isAllowedHostHeader(hostHeader) || !isAllowedOriginHeader(originHeader)) {
                    writeResponse(
                        output,
                        403,
                        "application/json; charset=utf-8",
                        """{"ok":false,"error":"forbidden_origin"}""".toByteArray(Charsets.UTF_8)
                    )
                    output.flush()
                    return
                }
                val mutationRetrySecs = checkMutationRateLimitRetryAfterSeconds(clientIp)
                if (mutationRetrySecs > 0) {
                    writeRateLimitResponse(output, mutationRetrySecs)
                    output.flush()
                    return
                }
            }

            if (method == "GET" && (rawPath == "/" || rawPath == "/index.html")) {
                writeResponse(output, 200, "text/html; charset=utf-8", WEB_UI_HTML.toByteArray(Charsets.UTF_8))
                output.flush()
                return
            }

            // Public static PWA assets only (required by iOS Safari / Android Chrome Home Screen install)
            if (method == "GET" && rawPath == "/manifest.json") {
                writeResponse(
                    output = output,
                    status = 200,
                    contentType = "application/manifest+json; charset=utf-8",
                    body = PWA_MANIFEST_JSON.toByteArray(Charsets.UTF_8),
                    cacheControl = "public, max-age=86400"
                )
                output.flush()
                return
            }

            if (method == "GET" && rawPath == "/icon.png") {
                val png = cachedIconPng ?: controller.getAppIconPngBytes()?.also { cachedIconPng = it }
                if (png != null && png.isNotEmpty()) {
                    writeResponse(
                        output = output,
                        status = 200,
                        contentType = "image/png",
                        body = png,
                        cacheControl = "public, max-age=86400"
                    )
                } else {
                    writeResponse(output, 404, "text/plain; charset=utf-8", "Not Found".toByteArray(Charsets.UTF_8))
                }
                output.flush()
                return
            }

            // Dedicated PIN -> Session Token exchange endpoint (unauthenticated entry)
            if (method == "POST" && rawPath == "/api/auth") {
                val lockedSecs = getPinThrottleRemainingSeconds(clientIp)
                if (lockedSecs > 0) {
                    writeRateLimitResponse(output, lockedSecs)
                    output.flush()
                    return
                }
                val submittedPin = extractPinFromRequest(bodyString, contentTypeHeader, queryString, authTokenHeader)
                if (isValidPin(submittedPin)) {
                    resetPinFailures(clientIp)
                    val issuedToken = issueSessionToken()
                    val okResp = JSONObject()
                        .put("ok", true)
                        .put("token", issuedToken)
                        .toString()
                    writeResponse(output, 200, "application/json; charset=utf-8", okResp.toByteArray(Charsets.UTF_8))
                } else {
                    val newLockSecs = recordPinFailure(clientIp)
                    if (newLockSecs > 0) {
                        writeRateLimitResponse(output, newLockSecs)
                    } else {
                        val errResp = JSONObject()
                            .put("ok", false)
                            .put("error", "invalid_pin")
                            .put("message", "رمز PIN غير صحيح")
                            .toString()
                        writeResponse(output, 401, "application/json; charset=utf-8", errResp.toByteArray(Charsets.UTF_8))
                    }
                }
                output.flush()
                return
            }

            // All other /api/* endpoints strictly require valid session token (or unlocked PIN)
            if (rawPath.startsWith("/api/")) {
                val authorizedByToken = isValidSessionToken(candidateAuth)
                val authorizedByPin = !authorizedByToken &&
                    getPinThrottleRemainingSeconds(clientIp) == 0 &&
                    isValidPin(candidateAuth)
                if (authorizedByToken || authorizedByPin) {
                    resetPinFailures(clientIp)
                } else {
                    val errResp = JSONObject()
                        .put("ok", false)
                        .put("error", "unauthorized")
                        .put("message", "انتهت الجلسة — أدخل رمز PIN")
                        .toString()
                    writeResponse(output, 401, "application/json; charset=utf-8", errResp.toByteArray(Charsets.UTF_8))
                    output.flush()
                    return
                }
            }

            try {
                when {
                    method == "GET" && rawPath == "/api/state" -> {
                        val json = controller.buildStateJson().toString()
                        writeResponse(output, 200, "application/json; charset=utf-8", json.toByteArray(Charsets.UTF_8))
                    }
                    method == "GET" && rawPath == "/api/now-playing" -> {
                        val json = controller.buildNowPlayingJson().toString()
                        writeResponse(output, 200, "application/json; charset=utf-8", json.toByteArray(Charsets.UTF_8))
                    }
                    method == "GET" && rawPath == "/api/last-crash" -> {
                        val report = controller.getLastCrashReport() ?: "No crash recorded.\n"
                        writeResponse(output, 200, "text/plain; charset=utf-8", report.toByteArray(Charsets.UTF_8))
                    }
                    method == "GET" && rawPath == "/api/crash-log" -> {
                        val report = controller.getLastCrashReport()?.takeIf { it.isNotBlank() }
                        if (report == null) {
                            writeResponse(output, 204, "text/plain; charset=utf-8", ByteArray(0))
                        } else {
                            writeResponse(
                                output = output,
                                status = 200,
                                contentType = "text/plain; charset=utf-8",
                                body = report.toByteArray(Charsets.UTF_8),
                                extraHeaders = "Content-Disposition: attachment; filename=\"curlyplay-last-crash.txt\"\r\n"
                            )
                        }
                    }
                    method == "GET" && rawPath == "/api/backup" -> {
                        val dateStamp = SimpleDateFormat("yyyyMMdd", Locale.US).format(Date())
                        val filename = "curlyplay-backup-$dateStamp.json"
                        val json = controller.onExportBackupJson().toString(2)
                        writeResponse(
                            output = output,
                            status = 200,
                            contentType = "application/json; charset=utf-8",
                            body = json.toByteArray(Charsets.UTF_8),
                            extraHeaders = "Content-Disposition: attachment; filename=\"$filename\"\r\n"
                        )
                    }
                    method == "POST" && rawPath == "/api/restore" -> {
                        val req = parseJsonObjectStrict(bodyString)
                        val ok = req != null && controller.onImportBackupJson(req)
                        val resp = JSONObject()
                            .put("ok", ok)
                            .put(
                                "message",
                                if (ok) "تمت استعادة النسخة الاحتياطية بنجاح"
                                else "تنسيق الملف غير صالح أو تالف"
                            )
                            .toString()
                        writeResponse(output, if (ok) 200 else 400, "application/json; charset=utf-8", resp.toByteArray(Charsets.UTF_8))
                    }
                    method == "POST" && rawPath == "/api/cmd" -> {
                        val req = parseJsonObject(bodyString)
                        val action = req.optString("action", "").trim()
                        if (action in ALLOWED_COMMANDS) {
                            controller.onRemoteCommand(action)
                            writeJsonOk(output, true)
                        } else {
                            writeJsonOk(output, false)
                        }
                    }
                    method == "POST" && rawPath == "/api/play" -> {
                        val req = parseJsonObject(bodyString)
                        val url = req.optString("url", "").trim()
                        val ok = isSafeExternalStreamUrl(url) && controller.onPlayChannelByUrl(url)
                        writeJsonOk(output, ok)
                    }
                    method == "POST" && rawPath == "/api/cast" -> {
                        val req = parseJsonObject(bodyString)
                        val url = req.optString("url", "").trim()
                        val title = sanitizeText(req.optString("title", ""), 80).ifEmpty { null }
                        val subFile = sanitizeSafeFileName(req.optString("subtitleFileName", ""))
                        val subLabel = sanitizeText(req.optString("subtitleDisplayName", ""), 60).ifEmpty { null }
                        val ok = isSafeExternalStreamUrl(url) &&
                            controller.onCastStreamUrl(url, title, subFile, subLabel)
                        writeJsonOk(output, ok)
                    }
                    method == "POST" && rawPath == "/api/favorite" -> {
                        val req = parseJsonObject(bodyString)
                        val url = req.optString("url", "").trim()
                        val ok = isSafeExternalStreamUrl(url) && controller.onToggleFavoriteByUrl(url)
                        writeJsonOk(output, ok)
                    }
                    method == "POST" && rawPath == "/api/order" -> {
                        val req = parseJsonObject(bodyString)
                        val pinned = parseSafeUrlList(req.optJSONArray("pinnedUrls"))
                        val customOrder = parseSafeUrlList(req.optJSONArray("customOrder"))
                        val favOrder = parseSafeUrlList(req.optJSONArray("favoritesOrder"))
                        val ok = (pinned != null || customOrder != null || favOrder != null) &&
                            controller.onUpdateChannelOrder(pinned, customOrder, favOrder)
                        writeJsonOk(output, ok)
                    }
                    method == "POST" && rawPath == "/api/visibility" -> {
                        val req = parseJsonObject(bodyString)
                        val type = req.optString("type", "").trim()
                        val hidden = req.optBoolean("hidden", false)
                        val ok = when (type) {
                            "channel" -> {
                                val url = req.optString("target", "").trim()
                                isSafeExternalStreamUrl(url) && controller.onSetVisibility("channel", url, hidden)
                            }
                            "category" -> {
                                val cat = sanitizeText(req.optString("target", ""), 60)
                                cat.isNotEmpty() && controller.onSetVisibility("category", cat, hidden)
                            }
                            else -> false
                        }
                        writeJsonOk(output, ok)
                    }
                    method == "POST" && rawPath == "/api/channel/add" -> {
                        val req = parseJsonObject(bodyString)
                        val name = sanitizeText(req.optString("name", ""), 80)
                        val category = sanitizeText(req.optString("category", ""), 40).ifEmpty { "ქართული" }
                        val url = req.optString("url", "").trim()
                        val refererRaw = req.optString("referer", "").trim()
                        val referer = if (refererRaw.isNotEmpty() && isSafeExternalStreamUrl(refererRaw)) refererRaw else null
                        val ok = name.isNotEmpty() && isSafeExternalStreamUrl(url) &&
                            controller.onAddCustomChannel(name, category, url, referer)
                        writeJsonOk(output, ok)
                    }
                    method == "POST" && rawPath == "/api/voice" -> {
                        val req = parseJsonObject(bodyString)
                        val query = sanitizeText(req.optString("query", ""), 120)
                        val rawLang = req.optString("lang", "ka-GE").trim()
                        val lang = when (rawLang) {
                            "ka-GE", "ru-RU", "en-US" -> rawLang
                            else -> "ka-GE"
                        }
                        if (query.isEmpty()) {
                            val emptyResp = JSONObject()
                                .put("ok", false)
                                .put("type", "empty")
                                .put("message", "الطلب فارغ")
                                .toString()
                            writeResponse(output, 400, "application/json; charset=utf-8", emptyResp.toByteArray(Charsets.UTF_8))
                        } else {
                            val result = controller.onVoiceQuery(query, lang).toString()
                            writeResponse(output, 200, "application/json; charset=utf-8", result.toByteArray(Charsets.UTF_8))
                        }
                    }
                    method == "POST" && rawPath == "/api/m3u/add" -> {
                        val req = parseJsonObject(bodyString)
                        val url = req.optString("url", "").trim()
                        val ok = isSafeExternalStreamUrl(url) && controller.onAddCustomM3u(url)
                        writeJsonOk(output, ok)
                    }
                    method == "POST" && rawPath == "/api/keyboard" -> {
                        val req = parseJsonObject(bodyString)
                        val text = sanitizeText(req.optString("text", ""), 200)
                        val submit = req.optBoolean("submit", false)
                        val result = controller.onKeyboardInput(text, submit)
                        val status = if (result.optBoolean("ok", false)) 200 else 400
                        writeResponse(output, status, "application/json; charset=utf-8", result.toString().toByteArray(Charsets.UTF_8))
                    }
                    method == "GET" && rawPath == "/api/epg/now" -> {
                        val cat = sanitizeText(extractQueryParam(queryString, "cat") ?: "all", 24).lowercase(Locale.ROOT)
                        val json = controller.buildEpgNowJson(cat).toString()
                        writeResponse(output, 200, "application/json; charset=utf-8", json.toByteArray(Charsets.UTF_8))
                    }
                    method == "GET" && rawPath == "/api/epg/channel" -> {
                        val key = (extractQueryParam(queryString, "id")
                            ?: extractQueryParam(queryString, "url")
                            ?: "").trim().take(2048)
                        if (key.isEmpty()) {
                            val err = JSONObject()
                                .put("ok", false)
                                .put("error", "missing_channel")
                                .toString()
                            writeResponse(output, 400, "application/json; charset=utf-8", err.toByteArray(Charsets.UTF_8))
                        } else {
                            val json = controller.buildEpgChannelJson(key).toString()
                            writeResponse(output, 200, "application/json; charset=utf-8", json.toByteArray(Charsets.UTF_8))
                        }
                    }
                    method == "GET" && rawPath == "/api/playlists" -> {
                        val json = controller.buildPlaylistsJson().toString()
                        writeResponse(output, 200, "application/json; charset=utf-8", json.toByteArray(Charsets.UTF_8))
                    }
                    method == "POST" && rawPath == "/api/playlists" -> {
                        val req = parseJsonObject(bodyString)
                        val name = sanitizeText(req.optString("name", ""), 60)
                        val type = req.optString("type", "m3u").trim().lowercase(Locale.ROOT)
                        val url = req.optString("url", "").trim()
                        val username = sanitizeText(req.optString("username", ""), 80)
                        val password = sanitizeSecret(req.optString("password", ""), 120)
                        if (!isSafeExternalStreamUrl(url) || (type != "m3u" && type != "xtream")) {
                            val err = JSONObject()
                                .put("ok", false)
                                .put("message", "الرابط أو نوع الملف غير صالح")
                                .toString()
                            writeResponse(output, 400, "application/json; charset=utf-8", err.toByteArray(Charsets.UTF_8))
                        } else {
                            val result = controller.onAddPlaylistProfile(name, type, url, username, password)
                            val status = if (result.optBoolean("ok", false)) 200 else 400
                            writeResponse(output, status, "application/json; charset=utf-8", result.toString().toByteArray(Charsets.UTF_8))
                        }
                    }
                    method == "DELETE" && rawPath == "/api/playlists" -> {
                        val req = parseJsonObject(bodyString)
                        val id = sanitizeId(extractQueryParam(queryString, "id") ?: req.optString("id", ""))
                        val result = if (id.isEmpty()) {
                            JSONObject().put("ok", false).put("message", "لم يتم العثور على الملف")
                        } else {
                            controller.onPlaylistAction(id, "delete")
                        }
                        val status = if (result.optBoolean("ok", false)) 200 else 400
                        writeResponse(output, status, "application/json; charset=utf-8", result.toString().toByteArray(Charsets.UTF_8))
                    }
                    method == "POST" && rawPath == "/api/playlists/action" -> {
                        val req = parseJsonObject(bodyString)
                        val id = sanitizeId(req.optString("id", ""))
                        val action = req.optString("action", "").trim().lowercase(Locale.ROOT)
                        val result = if (id.isEmpty() || action !in setOf("activate", "toggle", "delete")) {
                            JSONObject().put("ok", false).put("message", "طلب غير صالح")
                        } else {
                            controller.onPlaylistAction(id, action)
                        }
                        val status = if (result.optBoolean("ok", false)) 200 else 400
                        writeResponse(output, status, "application/json; charset=utf-8", result.toString().toByteArray(Charsets.UTF_8))
                    }
                    method == "GET" && rawPath == "/api/vod/queue" -> {
                        val json = controller.buildVodQueueJson().toString()
                        writeResponse(output, 200, "application/json; charset=utf-8", json.toByteArray(Charsets.UTF_8))
                    }
                    method == "POST" && rawPath == "/api/vod/queue" -> {
                        val req = parseJsonObject(bodyString)
                        val url = req.optString("url", "").trim()
                        val title = sanitizeText(req.optString("title", ""), 80).ifEmpty { null }
                        val subFile = sanitizeSafeFileName(req.optString("subtitleFileName", ""))
                        val subLabel = sanitizeText(req.optString("subtitleDisplayName", ""), 60).ifEmpty { null }
                        val playNow = req.optBoolean("playNow", false)
                        if (!isSafeExternalStreamUrl(url)) {
                            val err = JSONObject()
                                .put("ok", false)
                                .put("message", "رابط غير صالح أو محظور")
                                .toString()
                            writeResponse(output, 400, "application/json; charset=utf-8", err.toByteArray(Charsets.UTF_8))
                        } else {
                            val result = controller.onAddVodQueueItem(url, title, subFile, subLabel, playNow)
                            val status = if (result.optBoolean("ok", false)) 200 else 400
                            writeResponse(output, status, "application/json; charset=utf-8", result.toString().toByteArray(Charsets.UTF_8))
                        }
                    }
                    method == "DELETE" && rawPath == "/api/vod/queue" -> {
                        val req = parseJsonObject(bodyString)
                        val rawId = extractQueryParam(queryString, "id") ?: req.optString("id", "")
                        val cleanId = sanitizeId(rawId).ifEmpty { null }
                        val result = controller.onDeleteVodQueueItem(cleanId)
                        val status = if (result.optBoolean("ok", false)) 200 else 400
                        writeResponse(output, status, "application/json; charset=utf-8", result.toString().toByteArray(Charsets.UTF_8))
                    }
                    method == "POST" && rawPath == "/api/subtitle/upload" -> {
                        val lowerType = contentTypeHeader.lowercase(Locale.ROOT)
                        val fileName: String
                        val rawSrtBytes: ByteArray
                        val attachCurrent: Boolean
                        if (lowerType.contains("json")) {
                            val req = parseJsonObjectStrict(bodyString)
                            if (req == null) {
                                val err = JSONObject().put("ok", false).put("message", "طلب JSON غير صالح").toString()
                                writeResponse(output, 400, "application/json; charset=utf-8", err.toByteArray(Charsets.UTF_8))
                                output.flush()
                                return
                            }
                            fileName = sanitizeText(req.optString("filename", "subtitle.srt"), 80).ifEmpty { "subtitle.srt" }
                            rawSrtBytes = req.optString("content", "").toByteArray(Charsets.UTF_8)
                            attachCurrent = req.optBoolean("attachCurrent", false)
                        } else {
                            fileName = sanitizeText(
                                extractQueryParam(queryString, "filename")
                                    ?: subtitleFilenameHeader
                                    ?: "subtitle.srt",
                                80
                            ).ifEmpty { "subtitle.srt" }
                            rawSrtBytes = bodyBytes
                            val attParam = extractQueryParam(queryString, "attachCurrent")
                            attachCurrent = attParam == "1" || attParam.equals("true", ignoreCase = true)
                        }
                        if (rawSrtBytes.isEmpty() || rawSrtBytes.size > MAX_SUBTITLE_BODY_BYTES) {
                            val err = JSONObject()
                                .put("ok", false)
                                .put("message", "ملف الترجمة فارغ أو يتجاوز 512 KB")
                                .toString()
                            writeResponse(output, if (rawSrtBytes.size > MAX_SUBTITLE_BODY_BYTES) 413 else 400, "application/json; charset=utf-8", err.toByteArray(Charsets.UTF_8))
                        } else {
                            val result = controller.onUploadSubtitleSrt(fileName, rawSrtBytes, attachCurrent)
                            val status = if (result.optBoolean("ok", false)) 200 else 400
                            writeResponse(output, status, "application/json; charset=utf-8", result.toString().toByteArray(Charsets.UTF_8))
                        }
                    }
                    method == "POST" && rawPath == "/api/subtitle/offset" -> {
                        val req = parseJsonObject(bodyString)
                        val deltaMs = if (req.has("deltaMs")) req.optInt("deltaMs", 0) else null
                        val offsetMs = if (req.has("offsetMs")) req.optInt("offsetMs", 0) else null
                        val reset = req.optBoolean("reset", false)
                        val result = controller.onAdjustSubtitleOffset(deltaMs, offsetMs, reset)
                        val status = if (result.optBoolean("ok", false)) 200 else 400
                        writeResponse(output, status, "application/json; charset=utf-8", result.toString().toByteArray(Charsets.UTF_8))
                    }
                    method == "GET" && rawPath == "/api/update/status" -> {
                        val json = controller.buildUpdateStatusJson().toString()
                        writeResponse(output, 200, "application/json; charset=utf-8", json.toByteArray(Charsets.UTF_8))
                    }
                    method == "POST" && rawPath == "/api/update/install" -> {
                        val result = controller.onTriggerAppUpdateInstall()
                        val status = if (result.optBoolean("ok", false)) 200 else 400
                        writeResponse(output, status, "application/json; charset=utf-8", result.toString().toByteArray(Charsets.UTF_8))
                    }
                    else -> {
                        writeResponse(output, 404, "text/plain; charset=utf-8", "Not Found".toByteArray(Charsets.UTF_8))
                    }
                }
            } catch (_: Exception) {
                val errResp = JSONObject()
                    .put("ok", false)
                    .put("error", "server_error")
                    .put("message", "خطأ في الخادم")
                    .toString()
                writeResponse(output, 500, "application/json; charset=utf-8", errResp.toByteArray(Charsets.UTF_8))
            }
            output.flush()
        } catch (_: Exception) {
            // Ignore dropped client sockets
        } finally {
            try {
                socket.close()
            } catch (_: Exception) {
                // Ignore
            }
        }
    }

    private fun parseSafeUrlList(arr: JSONArray?): List<String>? {
        if (arr == null) return null
        val out = ArrayList<String>(arr.length().coerceAtMost(500))
        for (i in 0 until arr.length().coerceAtMost(500)) {
            val u = arr.optString(i, "").trim()
            if (isSafeExternalStreamUrl(u) && !out.contains(u)) {
                out.add(u)
            }
        }
        return out
    }

    private fun decodeUrlComponent(raw: String): String {
        return try {
            URLDecoder.decode(raw, "UTF-8")
        } catch (_: Exception) {
            raw
        }
    }

    private fun extractQueryParam(query: String, name: String): String? {
        if (query.isBlank()) return null
        for (pair in query.split('&')) {
            val eq = pair.indexOf('=')
            if (eq > 0 && pair.substring(0, eq) == name) {
                return decodeUrlComponent(pair.substring(eq + 1)).trim().ifEmpty { null }
            }
        }
        return null
    }

    private fun extractPinFromRequest(
        body: String,
        contentType: String,
        queryString: String,
        authHeader: String?
    ): String? {
        val trimmedBody = body.trim()
        if (trimmedBody.isNotEmpty()) {
            val lowerType = contentType.lowercase(Locale.ROOT)
            if (trimmedBody.startsWith("{") || lowerType.contains("json")) {
                val obj = parseJsonObjectStrict(trimmedBody)
                if (obj != null && obj.has("pin")) {
                    val jsonPin = obj.optString("pin", "").trim()
                    if (jsonPin.isNotEmpty()) return jsonPin
                }
            }
            if (lowerType.contains("application/x-www-form-urlencoded") || trimmedBody.contains("=")) {
                val formPin = extractQueryParam(trimmedBody, "pin")
                if (!formPin.isNullOrEmpty()) return formPin
            }
        }
        return extractQueryParam(queryString, "pin")
            ?: authHeader?.trim()?.ifEmpty { null }
    }

    private fun parseJsonObject(raw: String): JSONObject {
        return try {
            if (raw.isBlank()) JSONObject() else JSONObject(raw)
        } catch (_: Exception) {
            JSONObject()
        }
    }

    private fun parseJsonObjectStrict(raw: String): JSONObject? {
        return try {
            if (raw.isBlank()) null else JSONObject(raw)
        } catch (_: Exception) {
            null
        }
    }

    private fun writeJsonOk(output: BufferedOutputStream, ok: Boolean) {
        val resp = JSONObject().put("ok", ok).toString()
        writeResponse(output, if (ok) 200 else 400, "application/json; charset=utf-8", resp.toByteArray(Charsets.UTF_8))
    }

    private fun writeResponse(
        output: BufferedOutputStream,
        status: Int,
        contentType: String,
        body: ByteArray,
        extraHeaders: String = "",
        cacheControl: String = "no-store"
    ) {
        val reason = when (status) {
            200 -> "OK"
            204 -> "No Content"
            400 -> "Bad Request"
            401 -> "Unauthorized"
            403 -> "Forbidden"
            413 -> "Payload Too Large"
            429 -> "Too Many Requests"
            500 -> "Internal Server Error"
            else -> "Not Found"
        }
        val headers = buildString {
            append("HTTP/1.1 ").append(status).append(' ').append(reason).append("\r\n")
            append("Content-Type: ").append(contentType).append("\r\n")
            append("Content-Length: ").append(body.size).append("\r\n")
            append("X-Content-Type-Options: nosniff\r\n")
            append("X-Frame-Options: DENY\r\n")
            append("Referrer-Policy: no-referrer\r\n")
            append("Content-Security-Policy: ").append(STRICT_CSP).append("\r\n")
            append("Cache-Control: ").append(cacheControl).append("\r\n")
            if (extraHeaders.isNotEmpty()) append(extraHeaders)
            append("Connection: close\r\n\r\n")
        }
        output.write(headers.toByteArray(Charsets.US_ASCII))
        if (body.isNotEmpty()) {
            output.write(body)
        }
    }

    private fun readLine(input: BufferedInputStream): String? {
        val out = ByteArrayOutputStream()
        var stored = 0
        var drained = 0
        var sawAny = false
        while (true) {
            val b = input.read()
            if (b == -1) {
                return if (!sawAny) null else out.toString("UTF-8")
            }
            sawAny = true
            if (b == '\n'.code) break
            if (b != '\r'.code) {
                if (stored < MAX_HEADER_LINE_BYTES) {
                    out.write(b)
                    stored++
                }
                drained++
                if (drained > MAX_HEADER_DRAIN_BYTES) {
                    throw IOException("HTTP header line too long")
                }
            }
        }
        return out.toString("UTF-8")
    }

    companion object {
        const val DEFAULT_PORT = 8787
        private const val SOCKET_TIMEOUT_MS = 8_000
        private const val MAX_CONCURRENT_SOCKETS = 8
        private const val MAX_SOCKET_QUEUE = 16
        internal const val MAX_TOTAL_HEADER_BYTES = 16 * 1024
        private const val STRICT_CSP =
            "default-src 'self'; img-src 'self' data: blob: https:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'"
        internal const val MAX_BODY_BYTES = 16 * 1024
        internal const val MAX_ORDER_BODY_BYTES = 64 * 1024
        internal const val MAX_RESTORE_BODY_BYTES = 128 * 1024
        internal const val MAX_SUBTITLE_BODY_BYTES = 512 * 1024
        internal const val MAX_HEADER_LINE_BYTES = 4 * 1024
        private const val MAX_HEADER_DRAIN_BYTES = 16 * 1024
        internal const val MAX_HEADER_COUNT = 64

        internal fun maxBodyBytesForPath(path: String): Int = when (path) {
            "/api/subtitle/upload" -> MAX_SUBTITLE_BODY_BYTES
            "/api/restore" -> MAX_RESTORE_BODY_BYTES
            "/api/order" -> MAX_ORDER_BODY_BYTES
            else -> MAX_BODY_BYTES
        }
        private const val RATE_WINDOW_MS = 10_000L
        private const val RATE_MAX_REQUESTS = 60
        private const val MUTATION_RATE_MAX_REQUESTS = 25
        private const val MAX_TRACKED_RATE_IPS = 64
        private const val PIN_FAIL_WINDOW_MS = 60_000L
        private const val PIN_MAX_FAILED_ATTEMPTS = 5
        private const val PIN_COOLDOWN_MS = 60_000L
        private const val SESSION_TTL_MS = 24L * 60L * 60L * 1000L
        private const val MAX_ACTIVE_SESSIONS = 10

        internal fun verifyPinConstantTime(providedPin: String?, expectedPin: String): Boolean {
            val clean = providedPin?.trim() ?: return false
            val target = expectedPin.trim()
            if (clean.isEmpty() || target.isEmpty()) return false
            return MessageDigest.isEqual(
                clean.toByteArray(Charsets.UTF_8),
                target.toByteArray(Charsets.UTF_8)
            )
        }

        private fun isPrivateLanInetAddress(addr: InetAddress?): Boolean {
            if (addr == null) return false
            if (addr.isLoopbackAddress || addr.isSiteLocalAddress || addr.isLinkLocalAddress) return true
            if (addr is Inet6Address) {
                val b0 = addr.address.firstOrNull()?.toInt()?.and(0xFF) ?: return false
                if ((b0 and 0xFE) == 0xFC) return true // IPv6 Unique Local (fc00::/7)
            }
            return isPrivateLanAddress(addr.hostAddress)
        }

        internal fun isPrivateLanAddress(rawIp: String?): Boolean {
            val clean = rawIp?.trim()?.lowercase(Locale.ROOT)?.substringBefore('%')?.trim('[', ']')
                ?: return false
            if (clean.isEmpty()) return false
            if (clean == "::1" || clean == "localhost") return true
            if (clean.startsWith("fe80:") || clean.startsWith("fc") || clean.startsWith("fd")) {
                return clean.contains(':')
            }
            val ipv4 = if (clean.startsWith("::ffff:")) clean.removePrefix("::ffff:") else clean
            val octets = ipv4.split('.')
            if (octets.size != 4) return false
            val a = octets[0].toIntOrNull() ?: return false
            val b = octets[1].toIntOrNull() ?: return false
            val c = octets[2].toIntOrNull() ?: return false
            val d = octets[3].toIntOrNull() ?: return false
            if (a !in 0..255 || b !in 0..255 || c !in 0..255 || d !in 0..255) return false
            return a == 10 ||
                a == 127 ||
                (a == 192 && b == 168) ||
                (a == 172 && b in 16..31) ||
                (a == 169 && b == 254)
        }

        internal fun isAllowedHostHeader(rawHost: String?): Boolean {
            val trimmed = rawHost?.trim()?.lowercase(Locale.ROOT) ?: return false
            if (trimmed.isEmpty() || trimmed.length > 255 || trimmed.contains('/') || trimmed.contains('@')) {
                return false
            }
            val hostOnly = if (trimmed.startsWith("[")) {
                val close = trimmed.indexOf(']')
                if (close <= 1) return false
                val rest = trimmed.substring(close + 1)
                if (rest.isNotEmpty()) {
                    if (!rest.startsWith(":")) return false
                    val port = rest.substring(1).toIntOrNull() ?: return false
                    if (port !in 1..65535) return false
                }
                trimmed.substring(1, close)
            } else {
                val colon = trimmed.lastIndexOf(':')
                if (colon >= 0) {
                    val port = trimmed.substring(colon + 1).toIntOrNull() ?: return false
                    if (port !in 1..65535) return false
                    trimmed.substring(0, colon)
                } else {
                    trimmed
                }
            }
            if (hostOnly == "localhost" || hostOnly == MdnsAdvertiser.LOCAL_HOSTNAME) return true
            return isPrivateLanAddress(hostOnly)
        }

        internal fun isAllowedOriginHeader(rawOrigin: String?): Boolean {
            if (rawOrigin.isNullOrBlank()) return true
            val trimmed = rawOrigin.trim()
            if (trimmed.equals("null", ignoreCase = true) || trimmed.length > 512) return false
            return try {
                val uri = URI(trimmed)
                val scheme = uri.scheme?.lowercase(Locale.ROOT) ?: return false
                if (scheme != "http" && scheme != "https") return false
                val host = uri.host?.lowercase(Locale.ROOT)?.trim('[', ']') ?: return false
                host == "localhost" || host == MdnsAdvertiser.LOCAL_HOSTNAME || isPrivateLanAddress(host)
            } catch (_: Exception) {
                false
            }
        }

        private val ALLOWED_COMMANDS = setOf(
            "ch_up", "ch_down", "play_pause", "live", "recall",
            "audio_only", "vol_up", "vol_down", "mute",
            "aspect", "night", "warm_filter", "night_audio", "low_internet",
            "quick_bar", "epg_grid", "on_now",
            "dpad_up", "dpad_down", "dpad_left", "dpad_right",
            "dpad_ok", "dpad_back", "dpad_menu", "dpad_long_ok"
        )

        fun sanitizeText(raw: String, maxLen: Int): String {
            val cleaned = buildString(raw.length) {
                for (ch in raw.trim()) {
                    if (ch >= ' ' && ch != '<' && ch != '>' && ch != '"' && ch != '\'') {
                        append(ch)
                    }
                }
            }
            return if (cleaned.length > maxLen) cleaned.substring(0, maxLen) else cleaned
        }

        private fun sanitizeSecret(raw: String, maxLen: Int): String {
            val cleaned = buildString(raw.length) {
                for (ch in raw.trim()) {
                    if (ch >= ' ' && ch != '\u007F') append(ch)
                }
            }
            return if (cleaned.length > maxLen) cleaned.substring(0, maxLen) else cleaned
        }

        private fun sanitizeId(raw: String?): String {
            val s = raw?.trim() ?: return ""
            val cleaned = buildString(s.length.coerceAtMost(64)) {
                for (ch in s) {
                    if (ch in 'a'..'z' || ch in 'A'..'Z' || ch in '0'..'9' || ch == '_' || ch == '-') {
                        append(ch)
                    }
                }
            }
            return cleaned.take(64)
        }

        internal fun sanitizeSafeFileName(raw: String?): String? {
            val s = raw?.trim() ?: return null
            if (s.isEmpty() || s.length > 80) return null
            if (s.contains("..") || s.contains('/') || s.contains('\\')) return null
            for (ch in s) {
                val ok = ch in 'a'..'z' || ch in 'A'..'Z' || ch in '0'..'9' || ch == '.' || ch == '_' || ch == '-'
                if (!ok) return null
            }
            return s
        }

        fun isSafeExternalStreamUrl(rawUrl: String): Boolean {
            return UrlSecurityValidator.isSafeExternalPlaylistUrl(rawUrl)
        }

        /**
         * Returns the active local LAN IPv4 address across both wired Ethernet (eth*, en*, usb*, rndis*)
         * and Wi-Fi (wlan*, wl*), skipping loopback, link-local (169.254.x.x), virtual, and VPN tunnels.
         */
        fun getLocalIpAddress(): String? {
            var bestIp: String? = null
            var bestScore = Int.MIN_VALUE
            try {
                val interfaces = NetworkInterface.getNetworkInterfaces() ?: return null
                while (interfaces.hasMoreElements()) {
                    val iface = interfaces.nextElement()
                    if (!iface.isUp || iface.isLoopback || iface.isVirtual) continue
                    val name = iface.name.lowercase(Locale.ROOT)
                    if (isIgnoredNetworkInterfaceName(name)) continue
                    val addrs = iface.inetAddresses
                    while (addrs.hasMoreElements()) {
                        val addr = addrs.nextElement()
                        if (addr !is Inet4Address ||
                            addr.isLoopbackAddress ||
                            addr.isLinkLocalAddress ||
                            addr.isMulticastAddress ||
                            addr.isAnyLocalAddress
                        ) {
                            continue
                        }
                        val ip = addr.hostAddress ?: continue
                        val score = scoreLanInterface(name, addr.isSiteLocalAddress)
                        if (score > bestScore) {
                            bestScore = score
                            bestIp = ip
                        }
                    }
                }
            } catch (_: Throwable) {
                return null
            }
            return bestIp
        }

        /**
         * Returns active multicast-capable IPv4 LAN interfaces (wired Ethernet + Wi-Fi)
         * for mDNS discovery on Android TV / Google TV / Fire TV boxes.
         */
        fun getActiveLanMulticastInterfaces(): List<NetworkInterface> {
            val result = ArrayList<NetworkInterface>(4)
            try {
                val interfaces = NetworkInterface.getNetworkInterfaces() ?: return result
                while (interfaces.hasMoreElements()) {
                    val iface = interfaces.nextElement()
                    if (!iface.isUp || iface.isLoopback || iface.isVirtual) continue
                    val supportsMulti = try {
                        iface.supportsMulticast()
                    } catch (_: Throwable) {
                        false
                    }
                    if (!supportsMulti) continue
                    val name = iface.name.lowercase(Locale.ROOT)
                    if (isIgnoredNetworkInterfaceName(name)) continue
                    var hasIpv4 = false
                    val addrs = iface.inetAddresses
                    while (addrs.hasMoreElements()) {
                        val addr = addrs.nextElement()
                        if (addr is Inet4Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress) {
                            hasIpv4 = true
                            break
                        }
                    }
                    if (hasIpv4) {
                        result.add(iface)
                    }
                }
            } catch (_: Throwable) {
                // Return best-effort subset
            }
            return result
        }

        private fun isIgnoredNetworkInterfaceName(lowerName: String): Boolean {
            return lowerName.startsWith("lo") ||
                lowerName.startsWith("tun") ||
                lowerName.startsWith("tap") ||
                lowerName.startsWith("ppp") ||
                lowerName.startsWith("rmnet") ||
                lowerName.startsWith("ccmni") ||
                lowerName.startsWith("dummy") ||
                lowerName.startsWith("p2p") ||
                lowerName.startsWith("docker") ||
                lowerName.startsWith("veth")
        }

        private fun scoreLanInterface(lowerName: String, isSiteLocal: Boolean): Int {
            var score = if (isSiteLocal) 100 else 10
            score += when {
                lowerName.startsWith("eth") || lowerName.startsWith("en") -> 50
                lowerName.startsWith("wlan") || lowerName.startsWith("wl") -> 45
                lowerName.startsWith("usb") || lowerName.startsWith("rndis") -> 35
                lowerName.startsWith("br") -> 25
                else -> 5
            }
            return score
        }

        private val PWA_MANIFEST_JSON = """
{
  "name": "ريموت CurlyPlay",
  "short_name": "CurlyPlay",
  "lang": "ar",
  "dir": "rtl",
  "display": "standalone",
  "start_url": "/",
  "theme_color": "#111115",
  "background_color": "#111115",
  "icons": [
    {
      "src": "/icon.png",
      "sizes": "192x192",
      "type": "image/png",
      "purpose": "any maskable"
    }
  ]
}
        """.trimIndent()

        private val WEB_UI_HTML = """
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,maximum-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#111115">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<meta name="apple-mobile-web-app-title" content="CurlyPlay">
<link rel="manifest" href="/manifest.json">
<link rel="apple-touch-icon" href="/icon.png">
<link rel="icon" type="image/png" href="/icon.png">
<title>ريموت CurlyPlay</title>
<style>
:root{--bg:#111115;--card:rgba(20,20,27,.92);--card2:rgba(30,30,40,.9);--border:rgba(255,255,255,.12);--border-strong:rgba(255,255,255,.26);--accent:#fff;--text:#fff;--sub:#a6a6b0;--muted:#6e6e78;--red:#ff5252;--red-bg:rgba(255,82,82,.16);--green:#34d399;--green-bg:rgba(52,211,153,.14)}
*{box-sizing:border-box;margin:0;padding:0;-webkit-tap-highlight-color:transparent;font-family:'Noto Sans Arabic','Cairo','Tajawal',-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif}
body{background:radial-gradient(circle at top,#191924 0%,#111115 58%);color:var(--text);min-height:100vh;padding:calc(16px + env(safe-area-inset-top)) 14px calc(98px + env(safe-area-inset-bottom));max-width:560px;margin:0 auto;direction:rtl;text-align:start}
.hdr{display:flex;align-items:center;justify-content:space-between;padding-block-start:4px;padding-block-end:14px;padding-inline:2px}
.brand-wrap{display:flex;align-items:center;gap:10px}
.logo-mark{width:30px;height:30px;border-radius:9px;background:#1e1e26;border:1px solid var(--border-strong);display:flex;align-items:center;justify-content:center}
.brand{font-size:19px;font-weight:700;letter-spacing:.2px}
.badge{font-size:11px;font-weight:600;color:var(--sub);background:rgba(255,255,255,.08);border:1px solid var(--border);padding:4px 10px;border-radius:999px}
.card{background:var(--card);border:1px solid var(--border);border-radius:20px;padding:15px;margin-bottom:12px}
.card-hdr{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:10px}
.now-top{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:8px}
.now-lbl{font-size:11px;font-weight:700;color:var(--muted)}
.live-pill{display:inline-flex;align-items:center;gap:6px;background:var(--red-bg);border:1px solid rgba(255,82,82,.35);color:var(--red);font-size:10px;font-weight:700;padding:3px 9px;border-radius:999px;letter-spacing:.4px}
.live-dot{width:6px;height:6px;border-radius:50%;background:var(--red)}
.now-title-row{display:flex;align-items:center;gap:8px}
.now-num{font-size:11px;font-weight:700;color:var(--sub);background:rgba(255,255,255,.08);border:1px solid var(--border);padding:2px 8px;border-radius:999px;flex-shrink:0;direction:ltr}
.now-name{font-size:20px;font-weight:700;line-height:1.35;word-break:break-word}
.now-cat{font-size:12px;color:var(--sub);margin-top:3px}
.now-epg{margin-top:10px;padding-top:10px;border-top:1px solid var(--border);display:none}
.now-epg-row{display:flex;align-items:center;justify-content:space-between;gap:8px}
.now-epg-title{font-size:13px;font-weight:600;color:var(--text);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1}
.now-epg-time{font-size:11px;color:var(--sub);font-family:monospace;flex-shrink:0;direction:ltr}
.epg-track{height:3px;width:100%;background:rgba(255,255,255,.12);border-radius:999px;overflow:hidden;margin-top:7px}
.epg-fill{height:100%;width:0%;background:#fff;border-radius:999px;transition:width .3s ease}
.now-pills{display:flex;flex-wrap:wrap;gap:6px;margin-top:9px}
.micro-pill{font-size:10px;font-weight:700;color:var(--sub);background:rgba(255,255,255,.08);border:1px solid var(--border);padding:3px 8px;border-radius:999px}
.micro-pill.warn{color:#fbbf24;border-color:rgba(251,191,36,.35);background:rgba(251,191,36,.12)}
.micro-pill.ok{color:var(--green);border-color:rgba(52,211,153,.35);background:var(--green-bg)}
.ltr{direction:ltr;text-align:left;unicode-bidi:plaintext}
.grid{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin-bottom:12px}
.btn{background:var(--card2);color:var(--text);border:1px solid var(--border);border-radius:15px;padding:14px 10px;font-size:13px;font-weight:600;cursor:pointer;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:5px;transition:transform .12s cubic-bezier(.2,.8,.2,1),background .12s,border-color .12s;touch-action:manipulation}
.btn:active{transform:scale(.95);background:rgba(255,255,255,.16);border-color:var(--accent)}
.btn-primary{background:#fff;color:#111115;border-color:#fff}
.btn-primary:active{background:#e4e4ec}
.btn-live{color:var(--red);border-color:rgba(255,82,82,.32);background:var(--red-bg)}
.btn-row{display:grid;grid-template-columns:repeat(2,1fr);gap:8px}
.btn-row-3{display:grid;grid-template-columns:repeat(3,1fr);gap:8px}
.chip{background:rgba(255,255,255,.07);border:1px solid var(--border);color:var(--text);border-radius:14px;padding:11px 8px;font-size:12px;font-weight:600;text-align:center;cursor:pointer;transition:transform .12s,background .12s}
.chip:active{transform:scale(.96);background:rgba(255,255,255,.18);border-color:#fff}
.section-lbl{font-size:12px;font-weight:700;color:var(--muted);margin-block:2px 10px;margin-inline:2px;text-align:start}
input[type="text"],input[type="tel"],input[type="password"],input:not([type]){width:100%;background:#111118;color:var(--text);border:1px solid var(--border);border-radius:14px;padding-block:12px;padding-inline:14px;font-size:14px;margin-bottom:10px;outline:none;transition:border-color .15s;text-align:start}
input[dir="ltr"]{direction:ltr;text-align:left}
input:focus{border-color:#fff}
input::placeholder{color:var(--muted)}
.bar-row{display:flex;align-items:center;gap:8px;margin-bottom:10px}
.bar-row input{margin-bottom:0;flex:1}
.mode-btn{white-space:nowrap;padding-block:11px;padding-inline:13px;border-radius:14px;font-size:12px;font-weight:700;background:rgba(255,255,255,.08);border:1px solid var(--border);color:var(--text);cursor:pointer}
.mode-btn.on{background:#fff;color:#111115;border-color:#fff}
.seg-grp{display:inline-flex;background:rgba(255,255,255,.06);border:1px solid var(--border);border-radius:999px;padding:3px;gap:3px}
.seg-btn{border:none;background:transparent;color:var(--sub);border-radius:999px;padding:5px 11px;font-size:11px;font-weight:700;cursor:pointer}
.seg-btn.active{background:#fff;color:#111115}
.dpad-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;max-width:290px;margin:4px auto 12px;direction:ltr}
.dpad-btn{height:54px;border-radius:16px;background:var(--card2);border:1px solid var(--border);color:#fff;font-size:17px;font-weight:700;cursor:pointer;display:flex;align-items:center;justify-content:center;touch-action:manipulation;transition:transform .1s,background .12s}
.dpad-btn:active{transform:scale(.94);background:rgba(255,255,255,.18);border-color:#fff}
.dpad-btn.ok{background:#fff;color:#111115;border-color:#fff;font-size:14px;letter-spacing:.4px}
.dpad-empty{visibility:hidden}
.trackpad{height:204px;border-radius:18px;background:radial-gradient(circle at center,rgba(255,255,255,.08) 0%,rgba(14,14,20,.95) 78%);border:1px solid var(--border-strong);position:relative;touch-action:none;user-select:none;-webkit-user-select:none;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:6px;margin-bottom:10px;overflow:hidden;transition:border-color .15s,background .15s}
.trackpad.flash{border-color:#fff;background:radial-gradient(circle at center,rgba(255,255,255,.18) 0%,rgba(20,20,30,.95) 78%)}
.tp-dir{font-size:20px;font-weight:700;color:#fff;min-height:26px}
.tp-hint{font-size:11px;color:var(--sub);text-align:center;line-height:1.55;padding-inline:16px}
.tabs{display:flex;gap:7px;overflow-x:auto;padding-bottom:10px;margin-bottom:6px;scrollbar-width:none}
.tabs::-webkit-scrollbar{display:none}
.tab{white-space:nowrap;padding-block:8px;padding-inline:13px;border-radius:999px;font-size:12px;font-weight:600;background:rgba(255,255,255,.07);border:1px solid var(--border);color:var(--sub);cursor:pointer;display:inline-flex;align-items:center;gap:6px}
.tab.active{background:#fff;color:#111115;border-color:#fff}
.tab.hidden-cat{opacity:.45;text-decoration:line-through}
.tab-cnt{font-size:10px;opacity:.72}
.list{display:flex;flex-direction:column;gap:8px}
.ch{display:flex;align-items:center;justify-content:space-between;background:var(--card);border:1px solid var(--border);border-radius:16px;padding-block:11px;padding-inline:13px;text-align:start;color:var(--text);cursor:pointer;transition:transform .12s,border-color .12s,background .12s;gap:8px}
.ch:active{transform:scale(.99)}
.ch.playing{border-color:#fff;background:rgba(255,255,255,.12)}
.ch.is-hidden{opacity:.46}
.ch.drag-over{border-color:#4da3ff;background:rgba(77,163,255,.15)}
.ch-main{flex:1;min-width:0;text-align:start}
.ch-name{font-size:14px;font-weight:600;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.ch-cat{font-size:11px;color:var(--sub);margin-top:2px}
.ch-dot{width:8px;height:8px;border-radius:50%;background:#fff;flex-shrink:0}
.ch-num{font-size:11px;font-weight:700;color:var(--sub);background:rgba(255,255,255,.08);padding:3px 7px;border-radius:999px;flex-shrink:0;direction:ltr}
.act-grp{display:flex;align-items:center;gap:5px;flex-shrink:0}
.mini{background:rgba(255,255,255,.08);border:1px solid var(--border);color:var(--text);border-radius:9px;padding:6px 9px;font-size:11px;font-weight:700;cursor:pointer;min-width:30px;text-align:center}
.mini.on{background:#fff;color:#111115;border-color:#fff}
.mini.danger{color:var(--red);border-color:rgba(255,82,82,.32);background:var(--red-bg)}
.mini:active{transform:scale(.94)}
.epg-card{background:var(--card);border:1px solid var(--border);border-radius:16px;padding:13px;display:flex;flex-direction:column;gap:6px;text-align:start}
.epg-card.is-live{border-color:rgba(255,255,255,.32);background:rgba(28,28,38,.96)}
.epg-meta{display:flex;align-items:center;justify-content:space-between;gap:8px}
.epg-ch{font-size:12px;font-weight:700;color:var(--sub);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.epg-tm{font-size:11px;font-weight:700;color:var(--sub);font-family:monospace;flex-shrink:0;direction:ltr}
.epg-title{font-size:14px;font-weight:700;line-height:1.45;color:#fff}
.epg-desc{font-size:12px;color:var(--sub);line-height:1.55;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;cursor:pointer}
.epg-desc.expanded{-webkit-line-clamp:unset;display:block}
.epg-acts{display:flex;align-items:center;gap:8px;margin-top:4px}
.epg-act-btn{flex:1;padding:9px 10px;border-radius:12px;font-size:12px;font-weight:700;cursor:pointer;border:1px solid var(--border);background:rgba(255,255,255,.08);color:#fff;text-align:center}
.epg-act-btn.primary{background:#fff;color:#111115;border-color:#fff}
.epg-act-btn:active{transform:scale(.97)}
.sub-box{background:rgba(255,255,255,.05);border:1px dashed var(--border-strong);border-radius:14px;padding:11px 12px;margin-bottom:10px}
.sub-row{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}
.full-btn{width:100%;padding:13px 16px;border-radius:14px;font-size:14px;font-weight:700;cursor:pointer;border:1px solid var(--border);background:var(--card2);color:#fff;transition:transform .12s}
.full-btn.primary{background:#fff;color:#111115;border-color:#fff}
.full-btn:active{transform:scale(.97)}
.btn-pair{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:8px}
.prof-card{display:flex;align-items:center;justify-content:space-between;gap:8px;background:rgba(255,255,255,.05);border:1px solid var(--border);border-radius:14px;padding:10px 12px}
.prof-card.active{border-color:#fff;background:rgba(255,255,255,.11)}
.empty-msg{font-size:13px;color:var(--sub);text-align:center;padding:20px 12px;background:var(--card);border:1px solid var(--border);border-radius:16px}
details{background:var(--card);border:1px solid var(--border);border-radius:20px;padding:14px 16px;margin-bottom:12px}
summary{font-size:14px;font-weight:600;cursor:pointer;color:var(--text);list-style:none;display:flex;align-items:center;justify-content:space-between}
.form{margin-top:12px}
.page{display:none}
.page.active{display:block}
.bnav{position:fixed;bottom:calc(12px + env(safe-area-inset-bottom));inset-inline:0;margin-inline:auto;width:calc(100% - 24px);max-width:536px;background:rgba(18,18,24,.96);border:1px solid var(--border-strong);border-radius:999px;padding:5px;display:grid;grid-template-columns:repeat(4,1fr);gap:4px;box-shadow:0 12px 32px rgba(0,0,0,.55);z-index:20}
.nav-btn{border:none;background:transparent;color:var(--sub);border-radius:999px;padding:10px 6px;font-size:12px;font-weight:700;cursor:pointer;display:flex;align-items:center;justify-content:center;gap:4px;transition:background .15s,color .15s,transform .12s}
.nav-btn.active{background:#fff;color:#111115}
.nav-btn:active{transform:scale(.96)}
.pin-box{background:var(--card);border:1px solid var(--border-strong);border-radius:22px;padding:24px 20px;text-align:center;margin-top:48px;display:none}
.voice-top{display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:10px;flex-wrap:wrap}
.lang-grp{display:flex;gap:5px}
.lang-pill{background:rgba(255,255,255,.07);border:1px solid var(--border);color:var(--sub);border-radius:999px;padding:4px 9px;font-size:11px;font-weight:700;cursor:pointer}
.lang-pill.active{background:#fff;color:#111115;border-color:#fff}
.mic-row{display:flex;align-items:center;gap:8px}
.mic-btn{display:inline-flex;align-items:center;justify-content:center;gap:7px;background:#fff;color:#111115;border:1px solid #fff;border-radius:14px;padding-block:11px;padding-inline:14px;font-size:13px;font-weight:700;cursor:pointer;white-space:nowrap;flex-shrink:0;transition:transform .12s,background .15s}
.mic-btn.listening{background:var(--red);color:#fff;border-color:var(--red)}
.mic-btn:active{transform:scale(.96)}
.mic-row input{margin-bottom:0;flex:1;padding-block:11px;padding-inline:12px;font-size:13px}
.voice-status{font-size:12px;color:var(--sub);margin-top:8px;line-height:1.5;min-height:16px;text-align:start}
.voice-res{display:flex;flex-direction:column;gap:6px;margin-top:8px}
.voice-item{display:flex;align-items:center;justify-content:space-between;gap:8px;background:rgba(255,255,255,.06);border:1px solid var(--border);border-radius:13px;padding-block:9px;padding-inline:12px;cursor:pointer}
.voice-item:active{background:rgba(255,255,255,.15);border-color:#fff}
.voice-tag{font-size:10px;font-weight:700;padding:3px 7px;border-radius:999px;background:rgba(255,255,255,.1);color:var(--sub);flex-shrink:0;direction:ltr}
.voice-tag.live{background:var(--red-bg);color:var(--red);border:1px solid rgba(255,82,82,.35)}
.toast{position:fixed;top:16px;inset-inline:0;margin-inline:auto;width:fit-content;max-width:calc(100% - 32px);text-align:center;background:#1c1c25;border:1px solid var(--border-strong);color:#fff;padding:10px 18px;border-radius:999px;font-size:13px;font-weight:600;display:none;z-index:40;box-shadow:0 8px 24px rgba(0,0,0,.5)}
svg{width:17px;height:17px;stroke:currentColor;fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round;flex-shrink:0}
</style>
</head>
<body>
<div class="hdr">
  <div class="brand-wrap">
    <div class="logo-mark"><svg viewBox="0 0 24 24"><polygon points="8,5 19,12 8,19" stroke="#fff" stroke-dasharray="6 3"/></svg></div>
    <div class="brand">CurlyPlay</div>
  </div>
  <div class="badge" id="hdrStatus">ريموت Wi-Fi</div>
</div>

<div class="pin-box" id="pinBox">
  <div style="font-size:18px;font-weight:700;margin-bottom:8px">أدخل رمز PIN المكوّن من 4 أرقام</div>
  <div style="font-size:13px;color:var(--sub);margin-bottom:16px">يظهر رمز PIN داخل نافذة ريموت Wi-Fi على التلفزيون</div>
  <input id="pinInput" dir="ltr" type="tel" inputmode="numeric" pattern="[0-9]*" autocomplete="one-time-code" maxlength="4" placeholder="0000" onkeydown="if(event.key==='Enter')submitPin()" oninput="clearPinError()" style="text-align:center;font-size:24px;letter-spacing:8px">
  <div id="pinError" style="font-size:13px;color:var(--red);margin:-2px 0 12px;min-height:18px;font-weight:600"></div>
  <button class="full-btn primary" id="btnPinSubmit" onclick="submitPin()">دخول</button>
</div>

<div id="appBox" style="display:none">
  <!-- TAB 1: REMOTE (NOW PLAYING + D-PAD / TRACKPAD + LIVE KEYBOARD + VOICE + QUICK) -->
  <div id="pageRemote" class="page active">
    <div class="card" id="updateCard" style="display:none;border-color:rgba(52,211,153,.38);background:linear-gradient(145deg,rgba(24,36,34,.95),rgba(18,22,30,.96))">
      <div class="card-hdr" style="margin-bottom:6px">
        <span class="micro-pill ok">يتوفر تحديث</span>
        <span class="micro-pill ltr" id="updVerPill">v—</span>
      </div>
      <div style="font-size:13px;color:var(--text);font-weight:600;margin-bottom:4px" id="updNotes"></div>
      <div class="epg-track" id="updProgressWrap" style="display:none;margin-bottom:10px"><div class="epg-fill" id="updProgressBar" style="background:var(--green)"></div></div>
      <div style="font-size:12px;color:var(--sub);margin-bottom:10px" id="updStatusTxt"></div>
      <button class="full-btn primary" id="btnTriggerUpdate" onclick="triggerTvUpdate()">تحديث على التلفزيون (نقرة واحدة)</button>
    </div>

    <div class="card">
      <div class="now-top">
        <div style="display:flex;align-items:center;gap:8px">
          <span class="live-pill" id="liveBadge"><span class="live-dot"></span><span id="liveBadgeTxt">LIVE</span></span>
          <span class="now-lbl">يُعرض الآن على التلفزيون</span>
        </div>
        <span style="font-size:12px;color:var(--sub)" id="nowState">قيد المشاهدة</span>
      </div>
      <div class="now-title-row">
        <span class="now-num" id="nowNum" style="display:none"></span>
        <div class="now-name" id="nowName">—</div>
      </div>
      <div class="now-cat" id="nowCat"></div>
      <div class="now-epg" id="nowEpgBox">
        <div class="now-epg-row">
          <div class="now-epg-title" id="nowEpgTitle"></div>
          <div class="now-epg-time" id="nowEpgTime"></div>
        </div>
        <div class="epg-track"><div class="epg-fill" id="nowEpgBar"></div></div>
      </div>
      <div class="now-pills" id="nowPills" style="display:none"></div>
    </div>

    <div class="card">
      <div class="card-hdr">
        <div class="section-lbl" style="margin:0">التنقّل</div>
        <div class="seg-grp">
          <button class="seg-btn active" id="navModeDpad" onclick="setNavMode('dpad')">الأزرار</button>
          <button class="seg-btn" id="navModePad" onclick="setNavMode('trackpad')">لوحة اللمس</button>
        </div>
      </div>
      <div id="dpadPane">
        <div class="dpad-grid">
          <div class="dpad-empty"></div>
          <button class="dpad-btn" onclick="cmd('dpad_up')" aria-label="أعلى">↑</button>
          <div class="dpad-empty"></div>
          <button class="dpad-btn" onclick="cmd('dpad_left')" aria-label="يسار">←</button>
          <button class="dpad-btn ok" onclick="cmd('dpad_ok')">OK</button>
          <button class="dpad-btn" onclick="cmd('dpad_right')" aria-label="يمين">→</button>
          <div class="dpad-empty"></div>
          <button class="dpad-btn" onclick="cmd('dpad_down')" aria-label="أسفل">↓</button>
          <div class="dpad-empty"></div>
        </div>
        <div class="btn-row-3">
          <button class="chip" onclick="cmd('dpad_back')">رجوع</button>
          <button class="chip" onclick="cmd('dpad_menu')">القائمة</button>
          <button class="chip" onclick="cmd('play_pause')">تشغيل / إيقاف</button>
        </div>
      </div>
      <div id="trackpadPane" style="display:none">
        <div class="trackpad" id="touchPad">
          <div class="tp-dir" id="tpIndicator">لوحة اللمس</div>
          <div class="tp-hint">اسحب للاتجاهات · لمسة = OK · إصبعان = رجوع · ضغط مطوّل = القائمة</div>
        </div>
        <div class="btn-row-3">
          <button class="chip" onclick="cmd('dpad_back')">رجوع</button>
          <button class="chip" onclick="cmd('dpad_menu')">القائمة</button>
          <button class="chip" onclick="cmd('dpad_ok')">OK</button>
        </div>
      </div>
    </div>

    <div class="card">
      <div class="section-lbl">لوحة مفاتيح التلفزيون (كتابة فورية)</div>
      <div class="bar-row" style="margin-bottom:6px">
        <input id="tvKeyInput" placeholder="اكتب أو الصق النص للتلفزيون…" oninput="onTvKeyInput()" onkeydown="if(event.key==='Enter')sendTvKeyboard(true)">
        <button class="mode-btn on" onclick="sendTvKeyboard(true)">إرسال</button>
      </div>
      <div class="voice-status" id="tvKeyStatus" style="margin-top:2px">يُكتب النص مباشرة داخل الحقل المفتوح أو البحث على التلفزيون</div>
    </div>

    <div class="card">
      <div class="voice-top">
        <div class="section-lbl" style="margin:0">البحث والتحكم الصوتي</div>
        <div class="lang-grp">
          <button class="lang-pill active" id="langAr" onclick="setVoiceLang('ar-SA')">عربي</button>
          <button class="lang-pill" id="langEn" onclick="setVoiceLang('en-US')">ENG</button>
          <button class="lang-pill" id="langKa" onclick="setVoiceLang('ka-GE')">ქარ</button>
          <button class="lang-pill" id="langRu" onclick="setVoiceLang('ru-RU')">РУС</button>
        </div>
      </div>
      <div class="mic-row">
        <button class="mic-btn" id="btnVoiceMic" onclick="startVoiceSearch()">
          <svg viewBox="0 0 24 24"><rect x="9" y="3" width="6" height="11" rx="3"/><path d="M5 11a7 7 0 0 0 14 0"/><line x1="12" y1="18" x2="12" y2="21"/><line x1="8" y1="21" x2="16" y2="21"/></svg>
          <span id="micBtnLabel">صوت</span>
        </button>
        <input id="voiceInput" placeholder="قناة أو برنامج أو أمر صوتي…" onkeydown="if(event.key==='Enter')sendTextVoice()">
        <button class="mode-btn" onclick="sendTextVoice()">OK</button>
      </div>
      <div class="voice-status" id="voiceStatus">مثال: «قناة 1»، «القناة السابقة»، «إيقاف مؤقت»، «التعتيم الليلي»، «720p»</div>
      <div class="voice-res" id="voiceResults"></div>
    </div>

    <div class="grid">
      <button class="btn" onclick="cmd('ch_down')">CH-</button>
      <button class="btn btn-primary" onclick="cmd('recall')">القناة السابقة</button>
      <button class="btn" onclick="cmd('ch_up')">CH+</button>
      <button class="btn" onclick="cmd('vol_down')">الصوت -</button>
      <button class="btn" onclick="cmd('mute')">كتم الصوت</button>
      <button class="btn" onclick="cmd('vol_up')">الصوت +</button>
      <button class="btn btn-live" onclick="cmd('live')">LIVE</button>
      <button class="btn" onclick="cmd('audio_only')">صوت فقط</button>
      <button class="btn" onclick="cmd('quick_bar')">التحكم السريع</button>
    </div>

    <details>
      <summary><span>عناصر تحكم سريعة إضافية</span><span style="color:var(--sub)">+</span></summary>
      <div class="btn-row" style="margin-top:12px">
        <button class="chip" onclick="cmd('on_now')">يُعرض الآن (TV)</button>
        <button class="chip" onclick="cmd('epg_grid')">دليل البرامج (TV)</button>
        <button class="chip" onclick="cmd('night_audio')">الصوت الليلي</button>
        <button class="chip" onclick="cmd('warm_filter')">المرشح الدافئ</button>
        <button class="chip" onclick="cmd('low_internet')">وضع 720p</button>
        <button class="chip" onclick="cmd('night')">التعتيم الليلي</button>
        <button class="chip" onclick="cmd('aspect')">أبعاد الشاشة</button>
      </div>
    </details>
  </div>

  <!-- TAB 2: CHANNELS + DRAG/DROP ORDER & VISIBILITY -->
  <div id="pageChannels" class="page">
    <div class="bar-row">
      <input id="search" placeholder="ابحث عن قناة…" oninput="renderChannels()">
      <button class="mode-btn" id="btnManageMode" onclick="toggleManageMode()">الترتيب</button>
    </div>
    <div class="card" id="catVisCard" style="display:none;padding:12px 14px">
      <div class="section-lbl" style="margin-bottom:8px">إظهار / إخفاء التصنيفات</div>
      <div class="tabs" id="catVisTabs" style="padding-bottom:2px;margin-bottom:0"></div>
    </div>
    <div class="tabs" id="catTabs"></div>
    <div class="list" id="chList"></div>
  </div>

  <!-- TAB 3: FULL PHONE EPG & ON NOW + 48H SCHEDULE -->
  <div id="pageEpg" class="page">
    <div id="epgNowView">
      <div class="bar-row">
        <input id="epgSearch" placeholder="ابحث عن برنامج أو قناة…" oninput="renderEpgNowList()">
        <button class="mode-btn" onclick="loadEpgNow(true)">تحديث</button>
      </div>
      <div class="tabs" id="epgCatTabs">
        <button class="tab active" id="epgTabAll" onclick="setEpgCat('all')">الكل</button>
        <button class="tab" id="epgTabMovies" onclick="setEpgCat('movies')">أفلام</button>
        <button class="tab" id="epgTabDocs" onclick="setEpgCat('docs')">وثائقيات</button>
        <button class="tab" id="epgTabSports" onclick="setEpgCat('sports')">رياضة</button>
      </div>
      <div class="list" id="epgNowList"></div>
    </div>

    <div id="epgScheduleView" style="display:none">
      <div class="card">
        <div class="card-hdr" style="margin-bottom:6px">
          <button class="mini" onclick="closeChannelSchedule()">رجوع →</button>
          <button class="mini on" id="btnSchedTune" onclick="tuneScheduleChannel()">تشغيل على التلفزيون</button>
        </div>
        <div class="now-name" id="schedChannelName" style="font-size:18px">—</div>
        <div class="now-cat" id="schedChannelSub">جدول 48 ساعة</div>
      </div>
      <div class="list" id="epgSchedList"></div>
    </div>
  </div>

  <!-- TAB 4: MEDIA & TOOLS (VOD CAST + SRT + QUEUE + PLAYLISTS/XTREAM + BACKUP) -->
  <div id="pageMedia" class="page">
    <div class="card">
      <div class="section-lbl">البث المباشر وقائمة انتظار VOD</div>
      <div style="font-size:12px;color:var(--sub);margin-bottom:10px;line-height:1.55">الصق رابط بث http/https (مثل .m3u8 أو .mp4 أو .mkv)، ويمكنك إرفاق ملف ترجمة .srt اختيارياً (بحد أقصى 512 KB).</div>
      <input id="castUrl" dir="ltr" placeholder="https://example.com/movie.mp4">
      <input id="castTitle" placeholder="العنوان (اختياري)">
      <div class="sub-box">
        <div class="sub-row" style="margin-bottom:8px">
          <span style="font-size:12px;font-weight:700">ملف الترجمة (.srt)</span>
          <span class="micro-pill" id="srtBadge">لم يتم الاختيار</span>
        </div>
        <input id="srtFile" type="file" accept=".srt,text/plain" onchange="uploadSrtSelected(false)" style="width:100%;font-size:12px;color:var(--sub);margin-bottom:8px">
        <div class="btn-pair" style="margin-top:0">
          <button class="mini" onclick="attachSrtToCurrent()">ربط بالتشغيل الحالي</button>
          <button class="mini" onclick="clearStagedSrt()">مسح</button>
        </div>
        <div class="sub-row" style="margin-top:10px;padding-top:8px;border-top:1px solid var(--border)">
          <span style="font-size:11px;color:var(--sub)">مزامنة الترجمة:</span>
          <div class="act-grp">
            <button class="mini ltr" onclick="adjustSubOffset(-500)">-0.5 ث</button>
            <span class="micro-pill ltr" id="srtOffsetVal">0.0 ث</span>
            <button class="mini ltr" onclick="adjustSubOffset(500)">+0.5 ث</button>
            <button class="mini" onclick="resetSubOffset()">0</button>
          </div>
        </div>
      </div>
      <div class="btn-pair" style="margin-top:0">
        <button class="full-btn primary" onclick="castUrl()">تشغيل على التلفزيون</button>
        <button class="full-btn" onclick="addToVodQueue()">إضافة لقائمة الانتظار</button>
      </div>
    </div>

    <div class="card">
      <div class="card-hdr">
        <div class="section-lbl" style="margin:0">قائمة انتظار VOD (<span id="vodQueueCount">0</span>)</div>
        <button class="mini danger" onclick="clearVodQueue()">مسح الكل</button>
      </div>
      <div class="list" id="vodQueueList"></div>
    </div>

    <div class="card">
      <div class="card-hdr">
        <div class="section-lbl" style="margin:0">قوائم التشغيل وXtream Codes</div>
        <button class="mini" onclick="loadPlaylists()">تحديث</button>
      </div>
      <div class="list" id="playlistList" style="margin-bottom:10px"></div>
      <details style="margin-bottom:0;background:rgba(255,255,255,.04)">
        <summary><span>+ ملف M3U / Xtream جديد</span><span style="color:var(--sub)">+</span></summary>
        <div class="form">
          <div class="seg-grp" style="margin-bottom:10px">
            <button class="seg-btn active" id="plTypeM3u" onclick="setPlaylistFormType('m3u')">رابط M3U</button>
            <button class="seg-btn" id="plTypeXtream" onclick="setPlaylistFormType('xtream')">Xtream Codes</button>
          </div>
          <input id="plName" placeholder="اسم الملف (مثال: My IPTV)">
          <input id="plUrl" dir="ltr" placeholder="https://example.com/playlist.m3u">
          <div id="plXtreamFields" style="display:none">
            <input id="plUser" dir="ltr" placeholder="اسم المستخدم (Username)">
            <input id="plPass" dir="ltr" type="password" placeholder="كلمة المرور (Password)">
          </div>
          <button class="full-btn primary" onclick="addPlaylistProfile()">إضافة وتحديث</button>
        </div>
      </details>
    </div>

    <div class="card">
      <div class="section-lbl">النسخ الاحتياطي والاستعادة v2</div>
      <div style="font-size:12px;color:var(--sub);margin-bottom:10px;line-height:1.55">احفظ أو استعد المفضلة، وترتيب القنوات، ومزامنة الصوت والصورة، والأزرار الملونة، والترجمة، وروابط M3U، وتقدّم المشاهدة بصيغة (.json). لا تُحفظ كلمات مرور Xtream في النسخة الاحتياطية لدواعي الأمان.</div>
      <button class="full-btn" onclick="downloadBackup()">تنزيل النسخة الاحتياطية (.json)</button>
      <div style="margin-top:12px;padding-top:12px;border-top:1px solid var(--border)">
        <input id="restoreFile" type="file" accept=".json,application/json" style="width:100%;font-size:12px;color:var(--sub);margin-bottom:8px">
        <button class="full-btn primary" onclick="uploadRestore()">استعادة النسخة على التلفزيون</button>
      </div>
      <div style="margin-top:12px;padding-top:12px;border-top:1px solid var(--border)">
        <button class="full-btn" onclick="downloadCrashLog()">آخر سجل أعطال (.txt)</button>
      </div>
    </div>

    <details>
      <summary><span>+ إضافة قناة جديدة إلى القائمة</span><span style="color:var(--sub)">+</span></summary>
      <div class="form">
        <input id="cName" placeholder="اسم القناة">
        <input id="cCat" placeholder="التصنيف (اختياري)">
        <input id="cUrl" dir="ltr" placeholder="رابط البث (http/https)">
        <input id="cRef" dir="ltr" placeholder="Referer (اختياري)">
        <button class="full-btn" onclick="addChannel()">حفظ القناة</button>
      </div>
    </details>
  </div>

  <!-- BOTTOM NAVIGATION (4 TABS) -->
  <nav class="bnav">
    <button class="nav-btn active" id="navRemote" onclick="switchTab('remote')">الريموت</button>
    <button class="nav-btn" id="navChannels" onclick="switchTab('channels')">القنوات</button>
    <button class="nav-btn" id="navEpg" onclick="switchTab('epg')">الدليل</button>
    <button class="nav-btn" id="navMedia" onclick="switchTab('media')">الوسائط</button>
  </nav>
</div>

<div class="toast" id="toast"></div>
<script>
const CAT_AR={
  'ქართული':'قنوات جورجية',
  'სპორტი':'الرياضة',
  'გასართობი':'الترفيه',
  'დოკუმენტური':'الوثائقيات',
  'კინო და სერიალები':'الأفلام والمسلسلات',
  'მუსიკა':'الموسيقى',
  'სიახლეები':'الأخبار',
  'ანიმაცია':'الرسوم المتحركة',
  'რუსული კინო':'أفلام روسية',
  'რუსული დოკუმენტური':'وثائقيات روسية',
  'რადიო':'الراديو',
  'რუსული':'قنوات روسية'
};
function localizeCategory(raw){const k=String(raw==null?'':raw).trim();return CAT_AR[k]||k;}
function escapeHtml(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');}
const params=new URLSearchParams(location.search);
let authToken=params.get('token')||sessionStorage.getItem('cp_token')||'';
if(params.get('token')){sessionStorage.setItem('cp_token',authToken);history.replaceState({},'',location.pathname);}
let state={channels:[],allChannels:[],categories:[],allCategories:[],favorites:[],pinnedUrls:[],hiddenChannels:[],hiddenCategories:[],currentUrl:''};
let selectedCat='ALL';
let manageMode=false;
let dragSrcUrl=null;
let toastTimer=null;
let voiceLang='ar-SA';
let activeRecognition=null;
let navMode=localStorage.getItem('cp_nav_mode')||'dpad';
let tvKeyTimer=null;
let epgCat='all';
let epgNowItems=[];
let epgLoadedOnce=false;
let activeScheduleUrl='';
let playlistFormType='m3u';
let stagedSrtFile='';
let stagedSrtLabel='';

function setNavMode(mode){
  navMode=(mode==='trackpad')?'trackpad':'dpad';
  try{localStorage.setItem('cp_nav_mode',navMode);}catch(e){}
  const dp=document.getElementById('dpadPane');
  const tp=document.getElementById('trackpadPane');
  if(dp)dp.style.display=navMode==='dpad'?'block':'none';
  if(tp)tp.style.display=navMode==='trackpad'?'block':'none';
  const b1=document.getElementById('navModeDpad');
  const b2=document.getElementById('navModePad');
  if(b1)b1.classList.toggle('active',navMode==='dpad');
  if(b2)b2.classList.toggle('active',navMode==='trackpad');
}
function flashTrackpad(label){
  const pad=document.getElementById('touchPad');
  const ind=document.getElementById('tpIndicator');
  if(ind)ind.textContent=label;
  if(pad){
    pad.classList.add('flash');
    setTimeout(()=>pad.classList.remove('flash'),160);
  }
}
function initTrackpad(){
  const pad=document.getElementById('touchPad');
  if(!pad)return;
  let startX=0,startY=0,startTime=0,maxFingers=0,longTimer=null,longFired=false,moved=false;
  pad.addEventListener('touchstart',function(e){
    e.preventDefault();
    const count=e.touches.length;
    if(count>maxFingers)maxFingers=count;
    if(count===1){
      const t=e.touches[0];
      startX=t.clientX;startY=t.clientY;startTime=Date.now();
      moved=false;longFired=false;
      clearTimeout(longTimer);
      longTimer=setTimeout(function(){
        if(!moved&&maxFingers===1){
          longFired=true;
          flashTrackpad('القائمة');
          cmd('dpad_menu');
        }
      },520);
    }else{
      clearTimeout(longTimer);
    }
  },{passive:false});
  pad.addEventListener('touchmove',function(e){
    e.preventDefault();
    if(e.touches.length!==1)return;
    const t=e.touches[0];
    if(Math.abs(t.clientX-startX)>16||Math.abs(t.clientY-startY)>16){
      moved=true;
      clearTimeout(longTimer);
    }
  },{passive:false});
  pad.addEventListener('touchend',function(e){
    e.preventDefault();
    clearTimeout(longTimer);
    if(e.touches.length>0)return;
    if(longFired){maxFingers=0;return;}
    const elapsed=Date.now()-startTime;
    if(maxFingers>=2){
      maxFingers=0;
      flashTrackpad('رجوع');
      cmd('dpad_back');
      return;
    }
    const ch=e.changedTouches&&e.changedTouches[0];
    maxFingers=0;
    if(!ch)return;
    const dx=ch.clientX-startX;
    const dy=ch.clientY-startY;
    const adx=Math.abs(dx),ady=Math.abs(dy);
    if(adx>=30||ady>=30){
      if(adx>ady){
        const act=dx>0?'dpad_right':'dpad_left';
        flashTrackpad(dx>0?'→':'←');
        cmd(act);
      }else{
        const act=dy>0?'dpad_down':'dpad_up';
        flashTrackpad(dy>0?'↓':'↑');
        cmd(act);
      }
    }else if(elapsed<420){
      flashTrackpad('OK');
      cmd('dpad_ok');
    }
  },{passive:false});
  pad.addEventListener('touchcancel',function(){
    clearTimeout(longTimer);maxFingers=0;
  });
}
function onTvKeyInput(){
  clearTimeout(tvKeyTimer);
  tvKeyTimer=setTimeout(()=>sendTvKeyboard(false),220);
}
async function sendTvKeyboard(submit){
  const inp=document.getElementById('tvKeyInput');
  const st=document.getElementById('tvKeyStatus');
  if(!inp)return;
  const txt=inp.value;
  if(submit&&!txt.trim()){showToast('اكتب نصاً أولاً');return;}
  try{
    const r=await api('/api/keyboard',{text:txt,submit:!!submit});
    if(st)st.textContent=r.message||(submit?'تم الإرسال إلى التلفزيون':'تمت المزامنة');
    if(submit){
      showToast(r.message||'تم الإرسال إلى التلفزيون');
      if(r.mode==='search')setTimeout(loadState,350);
    }
  }catch(e){
    if(st)st.textContent='خطأ في الاتصال';
  }
}
function setVoiceLang(lang){
  voiceLang=lang;
  document.getElementById('langAr').classList.toggle('active',lang==='ar-SA');
  document.getElementById('langEn').classList.toggle('active',lang==='en-US');
  document.getElementById('langKa').classList.toggle('active',lang==='ka-GE');
  document.getElementById('langRu').classList.toggle('active',lang==='ru-RU');
}
function setMicListening(on){
  const b=document.getElementById('btnVoiceMic');
  const l=document.getElementById('micBtnLabel');
  if(b)b.classList.toggle('listening',on);
  if(l)l.textContent=on?'جارٍ الاستماع…':'صوت';
}
function renderVoiceResults(items){
  const box=document.getElementById('voiceResults');
  if(!box)return;
  box.textContent='';
  if(!items||!items.length)return;
  items.forEach(item=>{
    const row=document.createElement('div');
    row.className='voice-item';
    const wrap=document.createElement('div');
    wrap.className='ch-main';
    const t=document.createElement('div');
    t.className='ch-name';
    t.textContent=item.title||item.channelName||'';
    const sub=document.createElement('div');
    sub.className='ch-cat';
    sub.textContent=item.channelName||'';
    wrap.appendChild(t);
    wrap.appendChild(sub);
    const tag=document.createElement('span');
    tag.className='voice-tag'+(item.isLive?' live':'');
    tag.textContent=item.isLive?'LIVE':(item.time||'');
    row.appendChild(wrap);
    row.appendChild(tag);
    row.onclick=()=>{if(item.url)playUrl(item.url);};
    box.appendChild(row);
  });
}
async function submitVoiceQuery(query){
  const clean=(query||'').trim();
  if(!clean)return;
  const st=document.getElementById('voiceStatus');
  if(st)st.textContent='«'+clean+'» — جارٍ المعالجة…';
  try{
    const r=await api('/api/voice',{query:clean,lang:voiceLang});
    if(st)st.textContent=r.message||(r.ok?'تم التنفيذ':'لم يتم العثور على نتائج');
    renderVoiceResults(r.results||[]);
    if(r.ok&&r.type!=='not_found'){
      showToast(r.message||'تم التنفيذ');
      setTimeout(loadState,350);
    }
  }catch(e){
    if(st)st.textContent='خطأ في الاتصال';
  }
}
function sendTextVoice(){
  const inp=document.getElementById('voiceInput');
  if(!inp)return;
  const q=inp.value.trim();
  if(!q)return;
  submitVoiceQuery(q);
}
function startVoiceSearch(){
  const SR=window.SpeechRecognition||window.webkitSpeechRecognition;
  const st=document.getElementById('voiceStatus');
  if(!SR){
    if(st)st.textContent='متصفحك لا يدعم التعرّف الصوتي — استخدم حقل النص المجاور (يُنصح بـ Chrome/Android)';
    showToast('المتصفح لا يدعم البحث الصوتي');
    return;
  }
  if(activeRecognition){
    try{activeRecognition.stop();}catch(e){}
    activeRecognition=null;
    setMicListening(false);
    return;
  }
  try{
    const rec=new SR();
    activeRecognition=rec;
    rec.lang=voiceLang;
    rec.interimResults=false;
    rec.maxAlternatives=1;
    setMicListening(true);
    if(st)st.textContent='تحدّث الآن… ('+voiceLang+')';
    rec.onresult=(ev)=>{
      const text=ev.results&&ev.results[0]&&ev.results[0][0]?ev.results[0][0].transcript:'';
      if(text){
        const inp=document.getElementById('voiceInput');
        if(inp)inp.value=text;
        submitVoiceQuery(text);
      }
    };
    rec.onerror=(ev)=>{
      if(st)st.textContent='تعذّر التعرّف الصوتي ('+(ev.error||'error')+') — يمكنك الكتابة في الحقل المجاور';
    };
    rec.onend=()=>{
      activeRecognition=null;
      setMicListening(false);
    };
    rec.start();
  }catch(e){
    activeRecognition=null;
    setMicListening(false);
    if(st)st.textContent='تم حظر الوصول إلى الميكروفون (يتطلب HTTPS أو إذن المتصفح) — استخدم حقل النص';
  }
}
function showToast(m){const t=document.getElementById('toast');t.textContent=m;t.style.display='block';clearTimeout(toastTimer);toastTimer=setTimeout(()=>t.style.display='none',2600);}
function setPinError(m){const e=document.getElementById('pinError');if(e)e.textContent=m||'';}
function clearPinError(){setPinError('');}
function showPin(errMsg){
  document.getElementById('pinBox').style.display='block';
  document.getElementById('appBox').style.display='none';
  if(typeof errMsg==='string')setPinError(errMsg);
  const inp=document.getElementById('pinInput');
  if(inp)setTimeout(()=>{try{inp.focus();}catch(e){}},60);
}
function showApp(){clearPinError();document.getElementById('pinBox').style.display='none';document.getElementById('appBox').style.display='block';}
function switchTab(t){
  ['remote','channels','epg','media'].forEach(k=>{
    const cap=k.charAt(0).toUpperCase()+k.slice(1);
    const p=document.getElementById('page'+cap);
    const n=document.getElementById('nav'+cap);
    if(p)p.classList.toggle('active',k===t);
    if(n)n.classList.toggle('active',k===t);
  });
  if(t==='epg'&&!epgLoadedOnce){loadEpgNow(false);}
  if(t==='media'){loadVodQueue();loadPlaylists();}
}
function toggleManageMode(){
  manageMode=!manageMode;
  document.getElementById('btnManageMode').classList.toggle('on',manageMode);
  document.getElementById('catVisCard').style.display=manageMode?'block':'none';
  renderCatVis();renderChannels();
}
async function api(path,body,methodOverride){
  const method=methodOverride||(body!==undefined?'POST':'GET');
  const headers={'X-Auth-Token':authToken};
  if(body!==undefined)headers['Content-Type']='application/json';
  const r=await fetch(path,{method,headers,body:body!==undefined?JSON.stringify(body):undefined});
  if(r.status===401){
    authToken='';
    sessionStorage.removeItem('cp_token');
    showPin('انتهت الجلسة — أدخل رمز PIN');
    throw new Error('auth');
  }
  if(r.status===429){
    let data={};
    try{data=await r.json();}catch(e){}
    const secs=data.retryAfterSeconds||10;
    showToast('محاولات كثيرة جداً — أعد المحاولة خلال '+secs+' ثانية');
    throw new Error('rate_limit');
  }
  let parsed={};
  try{parsed=await r.json();}catch(e){}
  if(!r.ok&&!parsed.message){
    throw new Error('http_'+r.status);
  }
  return parsed;
}
async function submitPin(){
  const inp=document.getElementById('pinInput');
  const btn=document.getElementById('btnPinSubmit');
  const pin=(inp?inp.value:'').replace(/\D/g,'').trim();
  if(pin.length<4){
    setPinError('أدخل رمز PIN المكوّن من 4 أرقام');
    if(inp)inp.focus();
    return;
  }
  clearPinError();
  if(btn)btn.disabled=true;
  try{
    const r=await fetch('/api/auth',{
      method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({pin:pin})
    });
    let data={};
    try{data=await r.json();}catch(e){}
    if(r.status===401){
      const msg=data.message||'رمز PIN غير صحيح';
      setPinError(msg);
      showToast(msg);
      if(inp){inp.focus();inp.select();}
      return;
    }
    if(r.status===429){
      const secs=data.retryAfterSeconds||30;
      const msg=data.message||('محاولات كثيرة جداً — أعد المحاولة خلال '+secs+' ثانية');
      setPinError(msg);
      showToast(msg);
      return;
    }
    if(!r.ok||!data.ok||!data.token){
      const msg=data.message||'خطأ في التحقق ('+r.status+')';
      setPinError(msg);
      showToast(msg);
      return;
    }
    authToken=data.token;
    sessionStorage.setItem('cp_token',authToken);
    if(inp)inp.value='';
    try{
      await loadState();
    }catch(stateErr){
      if(stateErr&&stateErr.message==='auth')return;
      const msg='تعذّرت قراءة البيانات من التلفزيون';
      setPinError(msg);
      showToast(msg);
    }
  }catch(e){
    const msg='تعذّر الاتصال بالتلفزيون — تحقّق من شبكة Wi-Fi';
    setPinError(msg);
    showToast(msg);
  }finally{
    if(btn)btn.disabled=false;
  }
}
async function cmd(action){try{await api('/api/cmd',{action});setTimeout(pollNowPlaying,280);}catch(e){}}
async function playUrl(url){try{await api('/api/play',{url});showToast('تم تبديل القناة');setTimeout(loadState,300);}catch(e){}}
function updateSrtBadge(){
  const b=document.getElementById('srtBadge');
  if(!b)return;
  if(stagedSrtFile){
    b.textContent=stagedSrtLabel||stagedSrtFile;
    b.className='micro-pill ok';
  }else{
    b.textContent='لم يتم الاختيار';
    b.className='micro-pill';
  }
}
function clearStagedSrt(){
  stagedSrtFile='';stagedSrtLabel='';
  const f=document.getElementById('srtFile');
  if(f)f.value='';
  updateSrtBadge();
}
async function uploadSrtSelected(attachCurrent){
  const inp=document.getElementById('srtFile');
  if(!inp||!inp.files||!inp.files[0]){
    if(attachCurrent&&stagedSrtFile){
      showToast('اختر ملف .srt مرة أخرى');
    }
    return false;
  }
  const f=inp.files[0];
  if(f.size>524288){
    showToast('حجم ملف الترجمة يتجاوز 512 KB');
    inp.value='';
    return false;
  }
  try{
    const qs='?filename='+encodeURIComponent(f.name)+'&attachCurrent='+(attachCurrent?'1':'0');
    const r=await fetch('/api/subtitle/upload'+qs,{
      method:'POST',
      headers:{'X-Auth-Token':authToken,'Content-Type':'text/plain; charset=utf-8'},
      body:f
    });
    if(r.status===401){authToken='';sessionStorage.removeItem('cp_token');showPin('انتهت الجلسة — أدخل رمز PIN');return false;}
    const data=await r.json();
    if(data.ok){
      stagedSrtFile=data.fileName||'';
      stagedSrtLabel=data.displayName||f.name;
      updateSrtBadge();
      showToast(data.message||'تم رفع الترجمة');
      return true;
    }
    showToast(data.message||'تنسيق ملف الترجمة غير صالح');
    return false;
  }catch(e){
    showToast('تعذّر رفع ملف الترجمة');
    return false;
  }
}
async function attachSrtToCurrent(){
  const inp=document.getElementById('srtFile');
  if(!inp||!inp.files||!inp.files[0]){
    showToast('اختر ملف .srt أولاً');
    return;
  }
  await uploadSrtSelected(true);
}
async function castUrl(){
  const url=document.getElementById('castUrl').value.trim();
  const title=document.getElementById('castTitle').value.trim();
  if(!url){showToast('الصق رابط البث أولاً');return;}
  try{
    const payload={url,title};
    if(stagedSrtFile){payload.subtitleFileName=stagedSrtFile;payload.subtitleDisplayName=stagedSrtLabel;}
    const r=await api('/api/cast',payload);
    if(r.ok){
      document.getElementById('castUrl').value='';
      document.getElementById('castTitle').value='';
      clearStagedSrt();
      showToast('جارٍ التشغيل على التلفزيون');
      switchTab('remote');
      setTimeout(loadState,350);
    }else{
      showToast('رابط غير صالح أو محظور');
    }
  }catch(e){}
}
async function addToVodQueue(){
  const url=document.getElementById('castUrl').value.trim();
  const title=document.getElementById('castTitle').value.trim();
  if(!url){showToast('الصق رابط البث أولاً');return;}
  try{
    const payload={url,title,playNow:false};
    if(stagedSrtFile){payload.subtitleFileName=stagedSrtFile;payload.subtitleDisplayName=stagedSrtLabel;}
    const r=await api('/api/vod/queue',payload);
    if(r.ok){
      document.getElementById('castUrl').value='';
      document.getElementById('castTitle').value='';
      clearStagedSrt();
      showToast(r.message||'تمت الإضافة إلى قائمة الانتظار');
      renderVodQueue(r.items||[]);
    }else{
      showToast(r.message||'تعذّرت الإضافة إلى قائمة الانتظار');
    }
  }catch(e){}
}
async function loadVodQueue(){
  try{
    const r=await api('/api/vod/queue');
    renderVodQueue(r.items||[]);
  }catch(e){}
}
function renderVodQueue(items){
  const el=document.getElementById('vodQueueList');
  const cnt=document.getElementById('vodQueueCount');
  if(cnt)cnt.textContent=String(items.length);
  if(!el)return;
  el.textContent='';
  if(!items.length){
    const empty=document.createElement('div');
    empty.className='empty-msg';
    empty.textContent='قائمة انتظار VOD فارغة';
    el.appendChild(empty);
    return;
  }
  items.forEach((item,idx)=>{
    const row=document.createElement('div');
    row.className='ch';
    const num=document.createElement('span');num.className='ch-num';num.textContent=String(idx+1);
    const wrap=document.createElement('div');wrap.className='ch-main';
    const nm=document.createElement('div');nm.className='ch-name';nm.textContent=item.title||item.url;
    const ct=document.createElement('div');ct.className='ch-cat';
    if(item.subtitleDisplayName){ct.textContent='SRT: '+item.subtitleDisplayName;}
    else{ct.className='ch-cat ltr';ct.textContent=item.url;}
    wrap.appendChild(nm);wrap.appendChild(ct);
    const ag=document.createElement('div');ag.className='act-grp';
    const playB=document.createElement('button');playB.className='mini on';playB.textContent='تشغيل';
    playB.onclick=async()=>{
      await api('/api/cast',{url:item.url,title:item.title,subtitleFileName:item.subtitleFileName||'',subtitleDisplayName:item.subtitleDisplayName||''});
      await api('/api/vod/queue?id='+encodeURIComponent(item.id),undefined,'DELETE');
      showToast('جارٍ التشغيل على التلفزيون');
      loadVodQueue();
      switchTab('remote');
    };
    const delB=document.createElement('button');delB.className='mini danger';delB.textContent='حذف';
    delB.onclick=async()=>{
      const r=await api('/api/vod/queue?id='+encodeURIComponent(item.id),undefined,'DELETE');
      renderVodQueue(r.items||[]);
    };
    ag.appendChild(playB);ag.appendChild(delB);
    row.appendChild(num);row.appendChild(wrap);row.appendChild(ag);
    el.appendChild(row);
  });
}
async function clearVodQueue(){
  try{
    const r=await api('/api/vod/queue',undefined,'DELETE');
    renderVodQueue(r.items||[]);
    showToast('تم مسح قائمة انتظار VOD');
  }catch(e){}
}
function setPlaylistFormType(t){
  playlistFormType=(t==='xtream')?'xtream':'m3u';
  document.getElementById('plTypeM3u').classList.toggle('active',playlistFormType==='m3u');
  document.getElementById('plTypeXtream').classList.toggle('active',playlistFormType==='xtream');
  document.getElementById('plXtreamFields').style.display=playlistFormType==='xtream'?'block':'none';
  const u=document.getElementById('plUrl');
  if(u)u.placeholder=playlistFormType==='xtream'?'http://server.example:8080':'https://example.com/playlist.m3u';
}
async function loadPlaylists(){
  try{
    const r=await api('/api/playlists');
    renderPlaylists(r);
  }catch(e){}
}
function renderPlaylists(data){
  const el=document.getElementById('playlistList');
  if(!el)return;
  el.textContent='';
  const activeId=(data&&data.activeProfileId)||'all';
  const baseRows=[
    {id:'all',name:'جميع المصادر المفعّلة',sub:'القائمة الأساسية + الملفات المفعّلة'},
    {id:'primary',name:'القائمة الأساسية فقط',sub:'ملف channels.json المدمج'}
  ];
  baseRows.forEach(b=>{
    const card=document.createElement('div');
    card.className='prof-card'+(activeId===b.id?' active':'');
    const main=document.createElement('div');main.className='ch-main';
    const nm=document.createElement('div');nm.className='ch-name';nm.textContent=b.name;
    const sb=document.createElement('div');sb.className='ch-cat';sb.textContent=b.sub;
    main.appendChild(nm);main.appendChild(sb);
    const act=document.createElement('button');
    act.className='mini'+(activeId===b.id?' on':'');
    act.textContent=activeId===b.id?'نشط':'اختيار';
    act.onclick=()=>playlistAction(b.id,'activate');
    card.appendChild(main);card.appendChild(act);
    el.appendChild(card);
  });
  const list=(data&&data.profiles)||[];
  list.forEach(p=>{
    const card=document.createElement('div');
    card.className='prof-card'+(activeId===p.id?' active':'');
    const main=document.createElement('div');main.className='ch-main';
    const nm=document.createElement('div');nm.className='ch-name';nm.textContent=p.name;
    const sb=document.createElement('div');sb.className='ch-cat';
    const kind=p.type==='xtream'?'XTREAM':'M3U';
    const cred=p.type==='xtream'&&p.username?(' · '+p.username+(p.hasPassword?' (***)':'')):'';
    sb.textContent=kind+cred+' · '+(p.enabled?'مفعّل':'معطّل');
    main.appendChild(nm);main.appendChild(sb);
    const ag=document.createElement('div');ag.className='act-grp';
    const useB=document.createElement('button');useB.className='mini'+(activeId===p.id?' on':'');useB.textContent=activeId===p.id?'نشط':'اختيار';
    useB.onclick=()=>playlistAction(p.id,'activate');
    const togB=document.createElement('button');togB.className='mini';togB.textContent=p.enabled?'تعطيل':'تفعيل';
    togB.onclick=()=>playlistAction(p.id,'toggle');
    const delB=document.createElement('button');delB.className='mini danger';delB.textContent='حذف';
    delB.onclick=()=>deletePlaylistProfile(p.id);
    ag.appendChild(useB);ag.appendChild(togB);ag.appendChild(delB);
    card.appendChild(main);card.appendChild(ag);
    el.appendChild(card);
  });
}
async function addPlaylistProfile(){
  const name=document.getElementById('plName').value.trim();
  const url=document.getElementById('plUrl').value.trim();
  const username=document.getElementById('plUser').value.trim();
  const password=document.getElementById('plPass').value;
  if(!url){showToast('أدخل رابط الخادم أو M3U');return;}
  if(playlistFormType==='xtream'&&(!username||!password)){showToast('أدخل اسم المستخدم وكلمة المرور');return;}
  try{
    const r=await api('/api/playlists',{name,type:playlistFormType,url,username,password});
    showToast(r.message||(r.ok?'تمت الإضافة':'خطأ'));
    if(r.ok){
      document.getElementById('plName').value='';
      document.getElementById('plUrl').value='';
      document.getElementById('plUser').value='';
      document.getElementById('plPass').value='';
      renderPlaylists(r);
      setTimeout(loadState,1600);
    }
  }catch(e){showToast('تعذّرت إضافة الملف');}
}
async function playlistAction(id,action){
  try{
    const r=await api('/api/playlists/action',{id,action});
    if(r.ok){
      showToast(r.message||'تم التحديث');
      renderPlaylists(r);
      setTimeout(loadState,1200);
    }else{
      showToast(r.message||'خطأ');
    }
  }catch(e){}
}
async function deletePlaylistProfile(id){
  try{
    const r=await api('/api/playlists?id='+encodeURIComponent(id),undefined,'DELETE');
    if(r.ok){
      showToast(r.message||'تم حذف الملف');
      renderPlaylists(r);
      setTimeout(loadState,1200);
    }
  }catch(e){}
}
function setEpgCat(cat){
  epgCat=cat;
  ['all','movies','docs','sports'].forEach(k=>{
    const cap=k.charAt(0).toUpperCase()+k.slice(1);
    const b=document.getElementById('epgTab'+cap);
    if(b)b.classList.toggle('active',k===cat);
  });
  loadEpgNow(true);
}
async function loadEpgNow(force){
  if(epgLoadedOnce&&!force)return;
  const el=document.getElementById('epgNowList');
  if(el&&!epgNowItems.length){
    el.textContent='';
    const m=document.createElement('div');m.className='empty-msg';m.textContent='جارٍ تحميل دليل البرامج…';
    el.appendChild(m);
  }
  try{
    const r=await api('/api/epg/now?cat='+encodeURIComponent(epgCat));
    epgLoadedOnce=true;
    epgNowItems=r.items||[];
    renderEpgNowList();
  }catch(e){
    if(el){
      el.textContent='';
      const m=document.createElement('div');m.className='empty-msg';m.textContent='تعذّر تحميل دليل البرامج';
      el.appendChild(m);
    }
  }
}
function renderEpgNowList(){
  const el=document.getElementById('epgNowList');
  if(!el)return;
  const q=(document.getElementById('epgSearch').value||'').trim().toLowerCase();
  el.textContent='';
  const list=epgNowItems.filter(it=>{
    if(!q)return true;
    const catAr=localizeCategory(it.category||'');
    const hay=((it.channelName||'')+' '+(it.title||'')+' '+(it.desc||'')+' '+(it.category||'')+' '+catAr).toLowerCase();
    return hay.includes(q);
  });
  if(!list.length){
    const m=document.createElement('div');m.className='empty-msg';
    m.textContent='لا توجد برامج حالية ضمن هذا الفلتر';
    el.appendChild(m);
    return;
  }
  list.forEach(it=>{
    const card=document.createElement('div');
    card.className='epg-card'+(it.url===state.currentUrl?' is-live':'');
    const meta=document.createElement('div');meta.className='epg-meta';
    const ch=document.createElement('div');ch.className='epg-ch';
    const numPref=(it.channelNumber&&it.channelNumber>0)?('#'+it.channelNumber+' '):'';
    ch.textContent=numPref+it.channelName+' · '+localizeCategory(it.category||'');
    const tm=document.createElement('div');tm.className='epg-tm';tm.textContent=(it.start&&it.end)?(it.start+'–'+it.end):'LIVE';
    meta.appendChild(ch);meta.appendChild(tm);
    const title=document.createElement('div');title.className='epg-title';title.textContent=it.title||'—';
    card.appendChild(meta);card.appendChild(title);
    if(it.desc){
      const d=document.createElement('div');d.className='epg-desc';d.textContent=it.desc;
      d.onclick=()=>d.classList.toggle('expanded');
      card.appendChild(d);
    }
    const tr=document.createElement('div');tr.className='epg-track';
    const fl=document.createElement('div');fl.className='epg-fill';
    fl.style.width=Math.max(0,Math.min(100,Number(it.progress)||0))+'%';
    tr.appendChild(fl);card.appendChild(tr);
    const acts=document.createElement('div');acts.className='epg-acts';
    const tuneB=document.createElement('button');tuneB.className='epg-act-btn primary';tuneB.textContent='تشغيل على التلفزيون';
    tuneB.onclick=()=>playUrl(it.url);
    const schB=document.createElement('button');schB.className='epg-act-btn';schB.textContent='جدول 48 ساعة';
    schB.onclick=()=>openChannelSchedule(it.url,it.channelName);
    acts.appendChild(tuneB);acts.appendChild(schB);
    card.appendChild(acts);
    el.appendChild(card);
  });
}
async function openChannelSchedule(url,name){
  activeScheduleUrl=url;
  switchTab('epg');
  document.getElementById('epgNowView').style.display='none';
  document.getElementById('epgScheduleView').style.display='block';
  document.getElementById('schedChannelName').textContent=name||'—';
  const el=document.getElementById('epgSchedList');
  el.textContent='';
  const loadM=document.createElement('div');loadM.className='empty-msg';loadM.textContent='جارٍ تحميل جدول 48 ساعة…';
  el.appendChild(loadM);
  try{
    const r=await api('/api/epg/channel?url='+encodeURIComponent(url));
    if(r.channelName)document.getElementById('schedChannelName').textContent=r.channelName;
    const progs=r.programs||[];
    el.textContent='';
    if(!progs.length){
      const m=document.createElement('div');m.className='empty-msg';m.textContent='لا يوجد جدول برامج متوفر لهذه القناة';
      el.appendChild(m);
      return;
    }
    progs.forEach(p=>{
      const card=document.createElement('div');
      card.className='epg-card'+(p.isLive?' is-live':'');
      const meta=document.createElement('div');meta.className='epg-meta';
      const day=document.createElement('div');day.className='epg-ch';day.textContent=(p.isLive?'مباشر · ':'')+(p.dateLabel||'');
      const tm=document.createElement('div');tm.className='epg-tm';tm.textContent=(p.start&&p.end)?(p.start+'–'+p.end):'';
      meta.appendChild(day);meta.appendChild(tm);
      const title=document.createElement('div');title.className='epg-title';title.textContent=p.title||'—';
      card.appendChild(meta);card.appendChild(title);
      if(p.desc){
        const d=document.createElement('div');d.className='epg-desc expanded';d.textContent=p.desc;
        card.appendChild(d);
      }
      if(p.isLive){
        const tr=document.createElement('div');tr.className='epg-track';
        const fl=document.createElement('div');fl.className='epg-fill';
        fl.style.width=Math.max(0,Math.min(100,Number(p.progress)||0))+'%';
        tr.appendChild(fl);card.appendChild(tr);
      }
      el.appendChild(card);
    });
  }catch(e){
    el.textContent='';
    const m=document.createElement('div');m.className='empty-msg';m.textContent='تعذّر تحميل الجدول';
    el.appendChild(m);
  }
}
function closeChannelSchedule(){
  document.getElementById('epgScheduleView').style.display='none';
  document.getElementById('epgNowView').style.display='block';
  if(!epgLoadedOnce)loadEpgNow(false);
}
function tuneScheduleChannel(){
  if(activeScheduleUrl)playUrl(activeScheduleUrl);
}
async function downloadBackup(){
  try{
    const r=await fetch('/api/backup',{headers:{'X-Auth-Token':authToken}});
    if(r.status===401){authToken='';sessionStorage.removeItem('cp_token');showPin('انتهت الجلسة — أدخل رمز PIN');return;}
    if(r.status===429){let d={};try{d=await r.json();}catch(e){}showToast('محاولات كثيرة جداً — أعد المحاولة خلال '+(d.retryAfterSeconds||10)+' ثانية');return;}
    if(!r.ok){showToast('تعذّر التنزيل');return;}
    const text=await r.text();
    const d=new Date();
    const pad=n=>String(n).padStart(2,'0');
    const fname='curlyplay-backup-'+d.getFullYear()+pad(d.getMonth()+1)+pad(d.getDate())+'.json';
    const blob=new Blob([text],{type:'application/json'});
    const objUrl=URL.createObjectURL(blob);
    const a=document.createElement('a');
    a.href=objUrl;a.download=fname;document.body.appendChild(a);a.click();a.remove();
    setTimeout(()=>URL.revokeObjectURL(objUrl),1000);
    showToast('تم تنزيل النسخة الاحتياطية');
  }catch(e){showToast('تعذّر التنزيل');}
}
async function downloadCrashLog(){
  try{
    const r=await fetch('/api/crash-log',{headers:{'X-Auth-Token':authToken}});
    if(r.status===401){authToken='';sessionStorage.removeItem('cp_token');showPin('انتهت الجلسة — أدخل رمز PIN');return;}
    if(r.status===429){let d={};try{d=await r.json();}catch(e){}showToast('محاولات كثيرة جداً — أعد المحاولة خلال '+(d.retryAfterSeconds||10)+' ثانية');return;}
    if(r.status===204){showToast('لا يوجد سجل أعطال');return;}
    if(!r.ok){showToast('تعذّر تنزيل سجل الأعطال');return;}
    const text=await r.text();
    const blob=new Blob([text],{type:'text/plain;charset=utf-8'});
    const objUrl=URL.createObjectURL(blob);
    const a=document.createElement('a');
    a.href=objUrl;a.download='curlyplay-last-crash.txt';document.body.appendChild(a);a.click();a.remove();
    setTimeout(()=>URL.revokeObjectURL(objUrl),1000);
    showToast('تم تنزيل سجل الأعطال');
  }catch(e){showToast('تعذّر تنزيل سجل الأعطال');}
}
async function uploadRestore(){
  const inp=document.getElementById('restoreFile');
  if(!inp.files||!inp.files[0]){showToast('اختر ملف .json');return;}
  const f=inp.files[0];
  if(f.size>131072){showToast('حجم الملف يتجاوز 128 KB');return;}
  try{
    const txt=await f.text();
    const parsed=JSON.parse(txt);
    const r=await api('/api/restore',parsed);
    showToast(r.message||(r.ok?'تمت الاستعادة':'خطأ'));
    if(r.ok){inp.value='';setTimeout(loadState,600);}
  }catch(e){showToast('ملف JSON غير صالح');}
}
async function toggleFav(url){
  try{await api('/api/favorite',{url});await loadState();}catch(e){}
}
async function adjustSubOffset(deltaMs){
  try{
    const r=await api('/api/subtitle/offset',{deltaMs});
    const el=document.getElementById('srtOffsetVal');
    if(el&&r.label)el.textContent=r.label;
    showToast(r.message||(r.ok?'تم تعديل توقيت الترجمة':'لا توجد ترجمة نشطة'));
  }catch(e){}
}
async function resetSubOffset(){
  try{
    const r=await api('/api/subtitle/offset',{reset:true});
    const el=document.getElementById('srtOffsetVal');
    if(el&&r.label)el.textContent=r.label;
    showToast(r.message||(r.ok?'تم تصفير توقيت الترجمة':'لا توجد ترجمة نشطة'));
  }catch(e){}
}
async function togglePin(url){
  const pinned=[...(state.pinnedUrls||[])];
  const idx=pinned.indexOf(url);
  if(idx>=0)pinned.splice(idx,1);else pinned.unshift(url);
  try{await api('/api/order',{pinnedUrls:pinned});showToast(idx>=0?'تم إلغاء التثبيت':'تم التثبيت في الأعلى');await loadState();}catch(e){}
}
async function toggleHideCh(url,currentlyHidden){
  try{await api('/api/visibility',{type:'channel',target:url,hidden:!currentlyHidden});showToast(currentlyHidden?'تم إظهار القناة':'تم إخفاء القناة');await loadState();}catch(e){}
}
async function toggleHideCat(cat,currentlyHidden){
  try{await api('/api/visibility',{type:'category',target:cat,hidden:!currentlyHidden});showToast(currentlyHidden?'تم إظهار التصنيف':'تم إخفاء التصنيف');await loadState();}catch(e){}
}
async function moveChannelInList(url,delta){
  const isFavTab=(selectedCat==='FAV');
  const srcList=isFavTab?state.channels.filter(c=>(state.favorites||[]).includes(c.url)):state.channels;
  const urls=srcList.map(c=>c.url);
  const idx=urls.indexOf(url);
  if(idx<0)return;
  const nextIdx=idx+delta;
  if(nextIdx<0||nextIdx>=urls.length)return;
  const tmp=urls[idx];urls[idx]=urls[nextIdx];urls[nextIdx]=tmp;
  const pinnedSet=new Set(state.pinnedUrls||[]);
  const newPinned=urls.filter(u=>pinnedSet.has(u));
  const payload=isFavTab?{favoritesOrder:urls,pinnedUrls:newPinned}:{customOrder:urls,pinnedUrls:newPinned};
  try{await api('/api/order',payload);await loadState();}catch(e){}
}
async function reorderByDrop(srcUrl,targetUrl){
  if(!srcUrl||!targetUrl||srcUrl===targetUrl)return;
  const isFavTab=(selectedCat==='FAV');
  const srcList=isFavTab?state.channels.filter(c=>(state.favorites||[]).includes(c.url)):state.channels;
  const urls=srcList.map(c=>c.url);
  const from=urls.indexOf(srcUrl),to=urls.indexOf(targetUrl);
  if(from<0||to<0)return;
  urls.splice(from,1);urls.splice(to,0,srcUrl);
  const pinnedSet=new Set(state.pinnedUrls||[]);
  const newPinned=urls.filter(u=>pinnedSet.has(u));
  const payload=isFavTab?{favoritesOrder:urls,pinnedUrls:newPinned}:{customOrder:urls,pinnedUrls:newPinned};
  try{await api('/api/order',payload);showToast('تم تحديث الترتيب');await loadState();}catch(e){}
}
async function addChannel(){
  const name=document.getElementById('cName').value.trim();
  const category=document.getElementById('cCat').value.trim()||'ქართული';
  const url=document.getElementById('cUrl').value.trim();
  const referer=document.getElementById('cRef').value.trim();
  if(!name||!url){showToast('أدخل اسم القناة والرابط');return;}
  try{
    const r=await api('/api/channel/add',{name,category,url,referer});
    if(r.ok){document.getElementById('cName').value='';document.getElementById('cUrl').value='';document.getElementById('cRef').value='';showToast('تم حفظ القناة');loadState();}
    else showToast('الرابط أو البيانات غير صالحة');
  }catch(e){}
}
function renderCatVis(){
  const el=document.getElementById('catVisTabs');
  el.textContent='';
  const hiddenSet=new Set(state.hiddenCategories||[]);
  (state.allCategories||state.categories||[]).forEach(cat=>{
    const isH=hiddenSet.has(cat);
    const b=document.createElement('button');
    b.className='tab'+(isH?' hidden-cat':' active');
    b.textContent=localizeCategory(cat);
    b.onclick=()=>toggleHideCat(cat,isH);
    el.appendChild(b);
  });
}
function renderTabs(){
  const el=document.getElementById('catTabs');
  const favSet=new Set(state.favorites||[]);
  const counts={ALL:state.channels.length,FAV:state.channels.filter(c=>favSet.has(c.url)).length};
  state.channels.forEach(c=>{counts[c.category]=(counts[c.category]||0)+1;});
  const cats=['ALL','FAV',...state.categories];
  el.textContent='';
  cats.forEach(c=>{
    const b=document.createElement('button');
    b.className='tab'+(selectedCat===c?' active':'');
    const lbl=document.createElement('span');lbl.textContent=c==='ALL'?'الكل':(c==='FAV'?'المفضلة':localizeCategory(c));
    const cnt=document.createElement('span');cnt.className='tab-cnt';cnt.textContent=String(counts[c]||0);
    b.appendChild(lbl);b.appendChild(cnt);
    b.onclick=()=>{selectedCat=c;renderTabs();renderChannels();};
    el.appendChild(b);
  });
}
function renderChannels(){
  const q=document.getElementById('search').value.trim().toLowerCase();
  const el=document.getElementById('chList');
  el.textContent='';
  const favSet=new Set(state.favorites||[]);
  const pinSet=new Set(state.pinnedUrls||[]);
  const hiddenSet=new Set(state.hiddenChannels||[]);
  const source=manageMode?(state.allChannels||state.channels):state.channels;
  const list=source.filter(c=>{
    if(selectedCat==='FAV'&&!favSet.has(c.url))return false;
    else if(selectedCat!=='ALL'&&selectedCat!=='FAV'&&c.category!==selectedCat)return false;
    if(q){
      const qNum=q.replace(/^#/,'');
      const numMatch=qNum&&/^\d+$/.test(qNum)&&String(c.number||'')===qNum;
      const catAr=localizeCategory(c.category).toLowerCase();
      if(!numMatch&&!c.name.toLowerCase().includes(q)&&!c.category.toLowerCase().includes(q)&&!catAr.includes(q))return false;
    }
    return true;
  });
  list.forEach((c,idx)=>{
    const row=document.createElement('div');
    const playing=c.url===state.currentUrl;
    const isH=hiddenSet.has(c.url);
    row.className='ch'+(playing?' playing':'')+(isH?' is-hidden':'');
    if(manageMode&&!isH){
      row.draggable=true;
      row.ondragstart=()=>{dragSrcUrl=c.url;};
      row.ondragover=(e)=>{e.preventDefault();row.classList.add('drag-over');};
      row.ondragleave=()=>{row.classList.remove('drag-over');};
      row.ondrop=(e)=>{e.preventDefault();row.classList.remove('drag-over');reorderByDrop(dragSrcUrl,c.url);};
    }
    const chNum=(c.number&&c.number>0)?c.number:(idx+1);
    const num=document.createElement('span');num.className='ch-num';num.textContent=String(chNum);
    const wrap=document.createElement('div');wrap.className='ch-main';
    const nm=document.createElement('div');nm.className='ch-name';nm.textContent=c.name;
    const ct=document.createElement('div');ct.className='ch-cat';ct.textContent=localizeCategory(c.category)+(pinSet.has(c.url)?' · مثبّت':'');
    wrap.appendChild(nm);wrap.appendChild(ct);
    row.appendChild(num);row.appendChild(wrap);
    if(manageMode){
      const ag=document.createElement('div');ag.className='act-grp';
      if(!isH&&(selectedCat==='ALL'||selectedCat==='FAV')){
        const up=document.createElement('button');up.className='mini';up.textContent='↑';up.onclick=(e)=>{e.stopPropagation();moveChannelInList(c.url,-1);};
        const dn=document.createElement('button');dn.className='mini';dn.textContent='↓';dn.onclick=(e)=>{e.stopPropagation();moveChannelInList(c.url,1);};
        ag.appendChild(up);ag.appendChild(dn);
      }
      const pinB=document.createElement('button');pinB.className='mini'+(pinSet.has(c.url)?' on':'');pinB.textContent='تثبيت';pinB.onclick=(e)=>{e.stopPropagation();togglePin(c.url);};
      const favB=document.createElement('button');favB.className='mini'+(favSet.has(c.url)?' on':'');favB.textContent='مفضلة';favB.onclick=(e)=>{e.stopPropagation();toggleFav(c.url);};
      const hidB=document.createElement('button');hidB.className='mini'+(isH?' on':'');hidB.textContent=isH?'إظهار':'إخفاء';hidB.onclick=(e)=>{e.stopPropagation();toggleHideCh(c.url,isH);};
      ag.appendChild(pinB);ag.appendChild(favB);ag.appendChild(hidB);
      row.appendChild(ag);
    }else{
      const ag=document.createElement('div');ag.className='act-grp';
      if(playing){const dot=document.createElement('span');dot.className='ch-dot';ag.appendChild(dot);}
      const epgB=document.createElement('button');epgB.className='mini';epgB.textContent='EPG';
      epgB.onclick=(e)=>{e.stopPropagation();openChannelSchedule(c.url,c.name);};
      ag.appendChild(epgB);
      row.appendChild(ag);
      row.onclick=()=>playUrl(c.url);
    }
    el.appendChild(row);
  });
}
function applyNowPlaying(np){
  if(!np)return;
  if(np.channelName)document.getElementById('nowName').textContent=np.channelName;
  if(typeof np.category==='string')document.getElementById('nowCat').textContent=localizeCategory(np.category);
  const numEl=document.getElementById('nowNum');
  if(numEl){
    if(np.channelNumber&&np.channelNumber>0){numEl.textContent='#'+np.channelNumber;numEl.style.display='inline-block';}
    else{numEl.style.display='none';}
  }
  const stMap={playing:'قيد المشاهدة',paused:'متوقف مؤقتاً',buffering:'جارٍ التحميل…'};
  document.getElementById('nowState').textContent=stMap[np.playbackState]||'متوقف مؤقتاً';
  document.getElementById('liveBadgeTxt').textContent=np.isCast?'CAST':'LIVE';

  const epgBox=document.getElementById('nowEpgBox');
  if(epgBox){
    if(np.epgTitle){
      document.getElementById('nowEpgTitle').textContent=np.epgTitle;
      document.getElementById('nowEpgTime').textContent=(np.epgStart&&np.epgEnd)?(np.epgStart+'–'+np.epgEnd):'';
      const pct=Math.max(0,Math.min(100,Number(np.epgProgress)||0));
      document.getElementById('nowEpgBar').style.width=pct+'%';
      epgBox.style.display='block';
    }else{
      epgBox.style.display='none';
    }
  }

  const pillsBox=document.getElementById('nowPills');
  if(pillsBox){
    pillsBox.textContent='';
    const pills=[];
    if(np.muted)pills.push({text:'الصوت مكتوم',warn:true});
    if(np.audioBoostDb&&np.audioBoostDb>0)pills.push({text:'+'+np.audioBoostDb+' dB',warn:false});
    if(np.source==='backup')pills.push({text:'مصدر احتياطي',warn:true});
    if(np.audioOnly)pills.push({text:'صوت فقط',warn:false});
    if(np.subtitleActive)pills.push({text:'SRT: '+np.subtitleActive,warn:false});
    const offEl=document.getElementById('srtOffsetVal');
    if(offEl&&typeof np.subtitleOffsetLabel==='string'&&np.subtitleOffsetLabel){
      offEl.textContent=np.subtitleOffsetLabel;
    }
    if(pills.length){
      pills.forEach(p=>{
        const sp=document.createElement('span');
        sp.className='micro-pill'+(p.warn?' warn':'');
        sp.textContent=p.text;
        pillsBox.appendChild(sp);
      });
      pillsBox.style.display='flex';
    }else{
      pillsBox.style.display='none';
    }
  }
}
async function pollNowPlaying(){
  if(!authToken||document.visibilityState!=='visible')return;
  if(document.getElementById('appBox').style.display!=='block')return;
  try{
    const np=await api('/api/now-playing');
    applyNowPlaying(np);
    if(np.channelUrl&&np.channelUrl!==state.currentUrl){
      state.currentUrl=np.channelUrl;
      if(!manageMode)renderChannels();
    }
  }catch(e){}
}
let updatePollTimer=null;
async function checkUpdateStatus(){
  if(!authToken)return;
  try{
    const u=await api('/api/update/status');
    const card=document.getElementById('updateCard');
    if(!card)return;
    if(!u||!u.updateAvailable){
      card.style.display='none';
      clearTimeout(updatePollTimer);
      return;
    }
    card.style.display='block';
    const verEl=document.getElementById('updVerPill');
    const notesEl=document.getElementById('updNotes');
    const stEl=document.getElementById('updStatusTxt');
    const barWrap=document.getElementById('updProgressWrap');
    const bar=document.getElementById('updProgressBar');
    const btn=document.getElementById('btnTriggerUpdate');
    if(verEl)verEl.textContent='v'+(u.latestVersion||'');
    if(notesEl)notesEl.textContent=u.notes||('CurlyPlay v'+(u.latestVersion||''));
    const st=u.downloadState||'idle';
    const pct=Math.max(0,Math.min(100,Number(u.progress)||0));
    if(st==='downloading'){
      if(barWrap)barWrap.style.display='block';
      if(bar)bar.style.width=pct+'%';
      if(stEl)stEl.textContent='جارٍ التنزيل على التلفزيون… '+pct+'%';
      if(btn){btn.disabled=true;btn.textContent='جارٍ التنزيل… '+pct+'%';}
      clearTimeout(updatePollTimer);
      updatePollTimer=setTimeout(checkUpdateStatus,1200);
    }else if(st==='launched'){
      if(barWrap)barWrap.style.display='block';
      if(bar)bar.style.width='100%';
      if(stEl)stEl.textContent='تم تشغيل المثبّت على التلفزيون — أكّد بالريموت';
      if(btn){btn.disabled=false;btn.textContent='إعادة التشغيل على التلفزيون';}
    }else{
      if(barWrap)barWrap.style.display='none';
      if(stEl)stEl.textContent='الحالي: v'+(u.currentVersion||'')+' ← الجديد: v'+(u.latestVersion||'');
      if(btn){btn.disabled=false;btn.textContent='تحديث على التلفزيون (نقرة واحدة)';}
    }
  }catch(e){}
}
async function triggerTvUpdate(){
  const btn=document.getElementById('btnTriggerUpdate');
  if(btn)btn.disabled=true;
  try{
    const r=await api('/api/update/install',{});
    showToast(r.message||(r.ok?'بدأ التحديث على التلفزيون':'التحديث غير متوفر'));
    setTimeout(checkUpdateStatus,600);
  }catch(e){
    if(btn)btn.disabled=false;
  }
}
async function loadState(){
  const s=await api('/api/state');
  state=s;
  showApp();
  document.getElementById('nowName').textContent=s.currentName||'—';
  document.getElementById('nowCat').textContent=localizeCategory(s.currentCategory||'');
  document.getElementById('nowState').textContent=s.isPlaying?'قيد المشاهدة':'متوقف مؤقتاً';
  document.getElementById('liveBadgeTxt').textContent=s.isCast?'CAST':'LIVE';
  document.getElementById('hdrStatus').textContent=(s.channels?s.channels.length:0)+' قناة';
  renderTabs();if(manageMode)renderCatVis();renderChannels();
  pollNowPlaying();
  checkUpdateStatus();
}
setNavMode(navMode);
initTrackpad();
if(authToken){
  loadState().catch(e=>{
    if(e&&e.message==='auth')return;
    showPin('تعذّر الاتصال بالتلفزيون — أدخل رمز PIN');
  });
}else{
  showPin('');
}
document.addEventListener('visibilitychange',()=>{
  if(document.visibilityState==='visible'&&authToken&&document.getElementById('appBox').style.display==='block'){
    pollNowPlaying();
  }
});
setInterval(()=>{pollNowPlaying();},4000);
</script>
</body>
</html>
        """.trimIndent()
    }
}

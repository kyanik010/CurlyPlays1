package io.github.gmepar.curlyplay.data

import android.content.Context
import io.github.gmepar.curlyplay.model.Channel
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

/**
 * Lightweight app-private cache for the user's parsed IPTV subscription channels
 * and EPG URLs so channels appear immediately after restart and survive temporary
 * connectivity blips. Cleared immediately whenever the user deletes the last
 * subscription.
 */
class SubscriptionCacheStore(context: Context) {

    data class CachedPlaylist(
        val activeProfileId: String,
        val savedAtEpochMs: Long,
        val channels: List<Channel>,
        val epgUrls: List<String>
    )

    private val cacheFile = File(context.applicationContext.filesDir, CACHE_FILE_NAME)

    @Synchronized
    fun save(activeProfileId: String, channels: List<Channel>, epgUrls: List<String>) {
        if (channels.isEmpty()) {
            clear()
            return
        }
        try {
            val chArr = JSONArray()
            val limit = channels.size.coerceAtMost(MAX_CACHED_CHANNELS)
            for (i in 0 until limit) {
                val ch = channels[i]
                val obj = JSONObject()
                    .put("name", ch.name)
                    .put("category", ch.category)
                    .put("url", ch.url)
                if (!ch.userAgent.isNullOrEmpty()) obj.put("ua", ch.userAgent)
                if (!ch.referer.isNullOrEmpty()) obj.put("ref", ch.referer)
                if (!ch.logo.isNullOrEmpty()) obj.put("logo", ch.logo)
                if (!ch.epgId.isNullOrEmpty()) obj.put("epgId", ch.epgId)
                if (!ch.catchupType.isNullOrEmpty()) obj.put("ct", ch.catchupType)
                if (!ch.catchupSource.isNullOrEmpty()) obj.put("cs", ch.catchupSource)
                if (ch.catchupDays > 0) obj.put("cd", ch.catchupDays)
                if (ch.backupUrls.isNotEmpty()) {
                    val bArr = JSONArray()
                    for (b in ch.backupUrls) bArr.put(b)
                    obj.put("bk", bArr)
                }
                chArr.put(obj)
            }
            val epgArr = JSONArray()
            for (u in epgUrls.distinct()) {
                if (u.isNotBlank()) epgArr.put(u.trim())
            }
            val root = JSONObject()
                .put("activeProfileId", activeProfileId)
                .put("savedAt", System.currentTimeMillis())
                .put("epgUrls", epgArr)
                .put("channels", chArr)

            val tmp = File(cacheFile.parentFile, "$CACHE_FILE_NAME.tmp")
            tmp.writeText(root.toString(), Charsets.UTF_8)
            if (!tmp.renameTo(cacheFile)) {
                cacheFile.writeText(root.toString(), Charsets.UTF_8)
                tmp.delete()
            }
        } catch (_: Throwable) {
            // Non-fatal: cache is best-effort
        }
    }

    @Synchronized
    fun load(expectedActiveProfileId: String): CachedPlaylist? {
        if (!cacheFile.exists() || !cacheFile.canRead()) return null
        return try {
            if (cacheFile.length() > MAX_CACHE_BYTES) {
                clear()
                return null
            }
            val raw = cacheFile.readText(Charsets.UTF_8)
            if (raw.isBlank()) return null
            val root = JSONObject(raw)
            val savedProfile = root.optString("activeProfileId", "")
            if (savedProfile != expectedActiveProfileId) return null

            val epgUrls = ArrayList<String>()
            root.optJSONArray("epgUrls")?.let { arr ->
                for (i in 0 until arr.length()) {
                    val u = arr.optString(i, "").trim()
                    if (u.isNotEmpty()) epgUrls.add(u)
                }
            }

            val chArr = root.optJSONArray("channels") ?: return null
            val channels = ArrayList<Channel>(chArr.length())
            for (i in 0 until chArr.length()) {
                val obj = chArr.optJSONObject(i) ?: continue
                val name = obj.optString("name", "").trim()
                val url = obj.optString("url", "").trim()
                if (name.isEmpty() || url.isEmpty()) continue
                val backups = ArrayList<String>()
                obj.optJSONArray("bk")?.let { bArr ->
                    for (j in 0 until bArr.length()) {
                        val b = bArr.optString(j, "").trim()
                        if (b.isNotEmpty()) backups.add(b)
                    }
                }
                channels.add(
                    Channel(
                        name = name,
                        category = obj.optString("category", "").trim().ifEmpty { "عام" },
                        url = url,
                        userAgent = obj.optString("ua", "").trim().ifEmpty { null },
                        referer = obj.optString("ref", "").trim().ifEmpty { null },
                        logo = obj.optString("logo", "").trim().ifEmpty { null },
                        epgId = obj.optString("epgId", "").trim().ifEmpty { null },
                        backupUrls = backups,
                        catchupType = obj.optString("ct", "").trim().ifEmpty { null },
                        catchupSource = obj.optString("cs", "").trim().ifEmpty { null },
                        catchupDays = obj.optInt("cd", 0).coerceAtLeast(0)
                    )
                )
            }
            if (channels.isEmpty()) return null
            CachedPlaylist(
                activeProfileId = savedProfile,
                savedAtEpochMs = root.optLong("savedAt", 0L),
                channels = channels,
                epgUrls = epgUrls
            )
        } catch (_: Throwable) {
            null
        }
    }

    @Synchronized
    fun clear() {
        try {
            if (cacheFile.exists()) cacheFile.delete()
            val tmp = File(cacheFile.parentFile, "$CACHE_FILE_NAME.tmp")
            if (tmp.exists()) tmp.delete()
        } catch (_: Throwable) {
            // Safe no-op
        }
    }

    companion object {
        private const val CACHE_FILE_NAME = "subscription_channels_cache.json"
        private const val MAX_CACHED_CHANNELS = 30_000
        private const val MAX_CACHE_BYTES = 24L * 1024L * 1024L
    }
}

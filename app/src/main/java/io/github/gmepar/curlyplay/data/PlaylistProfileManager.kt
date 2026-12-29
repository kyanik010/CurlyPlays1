package io.github.gmepar.curlyplay.data

import io.github.gmepar.curlyplay.remote.WebRemoteServer
import org.json.JSONArray
import org.json.JSONObject
import java.util.Locale

/**
 * Manages user-added IPTV subscription profiles (Xtream Codes API and M3U/M3U8 URLs).
 * Sensitive secrets (Xtream passwords and M3U URLs that may contain query tokens/credentials)
 * are encrypted at rest via Android Keystore (SecureCredentialStore), never exported in
 * plain-text backups, and always redacted in HTTP responses.
 */
class PlaylistProfileManager(
    private val preferencesManager: PreferencesManager
) {

    data class PlaylistProfile(
        val id: String,
        val name: String,
        val type: String,
        val url: String,
        val username: String = "",
        val password: String = "",
        val enabled: Boolean = true,
        val accountStatus: String = "",
        val expiresAtEpochSec: Long = 0L,
        val maxConnections: String = "",
        val activeConnections: String = "",
        val epgUrl: String = "",
        val lastSyncedEpochMs: Long = 0L,
        val lastError: String = ""
    )

    fun getProfiles(): List<PlaylistProfile> {
        val raw = preferencesManager.getPlaylistProfilesJson() ?: return emptyList()
        return try {
            val arr = JSONArray(raw)
            val result = ArrayList<PlaylistProfile>(arr.length().coerceAtMost(MAX_PROFILES))
            var needsEncryptionMigration = false
            for (i in 0 until arr.length().coerceAtMost(MAX_PROFILES)) {
                val obj = arr.optJSONObject(i) ?: continue
                val id = obj.optString("id", "").trim()
                val name = obj.optString("name", "").trim()
                val type = obj.optString("type", TYPE_M3U).trim().lowercase(Locale.ROOT)
                val storedUrl = obj.optString("url", "").trim()
                if (id.isEmpty() || name.isEmpty() || storedUrl.isEmpty()) continue
                if (type != TYPE_M3U && type != TYPE_XTREAM) continue

                val decodedUrl = if (type == TYPE_M3U) {
                    if (!SecureCredentialStore.isProtected(storedUrl)) {
                        needsEncryptionMigration = true
                    }
                    SecureCredentialStore.decrypt(storedUrl).trim()
                } else {
                    storedUrl
                }
                if (decodedUrl.isEmpty()) continue

                val storedPass = obj.optString("password", "").trim()
                val decodedPass = if (type == TYPE_XTREAM && storedPass.isNotEmpty()) {
                    if (!SecureCredentialStore.isProtected(storedPass)) {
                        needsEncryptionMigration = true
                    }
                    SecureCredentialStore.decrypt(storedPass)
                } else {
                    ""
                }

                val storedEpg = obj.optString("epgUrl", "").trim()
                val decodedEpg = if (storedEpg.isNotEmpty() && SecureCredentialStore.isProtected(storedEpg)) {
                    SecureCredentialStore.decrypt(storedEpg).trim()
                } else {
                    if (storedEpg.isNotEmpty()) needsEncryptionMigration = true
                    storedEpg
                }

                result.add(
                    PlaylistProfile(
                        id = id,
                        name = name,
                        type = type,
                        url = decodedUrl,
                        username = obj.optString("username", "").trim(),
                        password = decodedPass,
                        enabled = obj.optBoolean("enabled", true),
                        accountStatus = obj.optString("accountStatus", "").trim(),
                        expiresAtEpochSec = obj.optLong("expiresAtEpochSec", 0L).coerceAtLeast(0L),
                        maxConnections = obj.optString("maxConnections", "").trim(),
                        activeConnections = obj.optString("activeConnections", "").trim(),
                        epgUrl = decodedEpg,
                        lastSyncedEpochMs = obj.optLong("lastSyncedEpochMs", 0L).coerceAtLeast(0L),
                        lastError = obj.optString("lastError", "").trim()
                    )
                )
            }
            if (needsEncryptionMigration) {
                saveProfiles(result)
            }
            result
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun getProfileById(id: String): PlaylistProfile? {
        if (id.isBlank()) return null
        return getProfiles().firstOrNull { it.id == id }
    }

    fun hasAnySubscription(): Boolean = getProfiles().isNotEmpty()

    fun hasEnabledSubscription(): Boolean = getProfiles().any { it.enabled }

    fun getActiveProfileId(): String {
        val raw = preferencesManager.getActivePlaylistProfileId()
        if (raw == ACTIVE_PRIMARY) {
            preferencesManager.setActivePlaylistProfileId(ACTIVE_ALL)
            return ACTIVE_ALL
        }
        return raw
    }

    fun setActiveProfileId(profileId: String) {
        val clean = profileId.trim()
        if (clean == ACTIVE_ALL || clean == ACTIVE_PRIMARY) {
            preferencesManager.setActivePlaylistProfileId(ACTIVE_ALL)
            return
        }
        val exists = getProfiles().any { it.id == clean }
        preferencesManager.setActivePlaylistProfileId(if (exists) clean else ACTIVE_ALL)
    }

    fun addM3uProfile(
        name: String,
        url: String,
        epgUrl: String = "",
        lastSyncedEpochMs: Long = 0L
    ): PlaylistProfile? {
        val cleanUrl = url.trim()
        if (!WebRemoteServer.isSafeExternalStreamUrl(cleanUrl)) return null
        val cleanName = WebRemoteServer.sanitizeText(name, 50).ifEmpty { "قائمة M3U" }
        val existing = getProfiles().toMutableList()
        if (existing.size >= MAX_PROFILES) return null
        if (existing.any { it.type == TYPE_M3U && it.url == cleanUrl }) return null

        val profile = PlaylistProfile(
            id = "m3u_${System.currentTimeMillis()}",
            name = cleanName,
            type = TYPE_M3U,
            url = cleanUrl,
            enabled = true,
            epgUrl = epgUrl.trim(),
            lastSyncedEpochMs = lastSyncedEpochMs
        )
        existing.add(profile)
        saveProfiles(existing)
        return profile
    }

    fun addXtreamProfile(
        name: String,
        serverUrl: String,
        username: String,
        password: String,
        accountInfo: XtreamClient.AccountInfo? = null,
        epgUrl: String = "",
        lastSyncedEpochMs: Long = 0L
    ): PlaylistProfile? {
        val cleanUrl = XtreamClient.normalizeServerUrl(serverUrl) ?: serverUrl.trim().trimEnd('/')
        val cleanUser = username.trim()
        val cleanPass = password.trim()
        if (!WebRemoteServer.isSafeExternalStreamUrl(cleanUrl)) return null
        if (cleanUser.isEmpty() || cleanPass.isEmpty()) return null
        if (cleanUser.length > 160 || cleanPass.length > 160) return null
        val cleanName = WebRemoteServer.sanitizeText(name, 50).ifEmpty { "Xtream IPTV" }

        val existing = getProfiles().toMutableList()
        if (existing.size >= MAX_PROFILES) return null

        val profile = PlaylistProfile(
            id = "xtream_${System.currentTimeMillis()}",
            name = cleanName,
            type = TYPE_XTREAM,
            url = cleanUrl,
            username = cleanUser,
            password = cleanPass,
            enabled = true,
            accountStatus = accountInfo?.status.orEmpty(),
            expiresAtEpochSec = accountInfo?.expDateEpochSec ?: 0L,
            maxConnections = accountInfo?.maxConnections.orEmpty(),
            activeConnections = accountInfo?.activeConnections.orEmpty(),
            epgUrl = epgUrl.trim(),
            lastSyncedEpochMs = lastSyncedEpochMs
        )
        existing.add(profile)
        saveProfiles(existing)
        return profile
    }

    fun updateProfile(updated: PlaylistProfile): Boolean {
        val list = getProfiles().toMutableList()
        val idx = list.indexOfFirst { it.id == updated.id }
        if (idx < 0) return false
        val cleanUrl = if (updated.type == TYPE_XTREAM) {
            XtreamClient.normalizeServerUrl(updated.url) ?: updated.url.trim().trimEnd('/')
        } else {
            updated.url.trim()
        }
        if (!WebRemoteServer.isSafeExternalStreamUrl(cleanUrl)) return false
        if (updated.type == TYPE_XTREAM && (updated.username.isBlank() || updated.password.isBlank())) {
            return false
        }
        val cleanName = WebRemoteServer.sanitizeText(updated.name, 50).ifEmpty {
            if (updated.type == TYPE_XTREAM) "Xtream IPTV" else "قائمة M3U"
        }
        list[idx] = updated.copy(name = cleanName, url = cleanUrl)
        saveProfiles(list)
        return true
    }

    fun updateProfileMetadata(
        id: String,
        accountInfo: XtreamClient.AccountInfo? = null,
        epgUrl: String? = null,
        lastSyncedEpochMs: Long? = null,
        lastError: String? = null
    ) {
        val list = getProfiles().toMutableList()
        val idx = list.indexOfFirst { it.id == id }
        if (idx < 0) return
        val cur = list[idx]
        list[idx] = cur.copy(
            accountStatus = accountInfo?.status ?: cur.accountStatus,
            expiresAtEpochSec = accountInfo?.expDateEpochSec ?: cur.expiresAtEpochSec,
            maxConnections = accountInfo?.maxConnections ?: cur.maxConnections,
            activeConnections = accountInfo?.activeConnections ?: cur.activeConnections,
            epgUrl = epgUrl ?: cur.epgUrl,
            lastSyncedEpochMs = lastSyncedEpochMs ?: cur.lastSyncedEpochMs,
            lastError = lastError ?: cur.lastError
        )
        saveProfiles(list)
    }

    fun toggleProfileEnabled(id: String): Boolean {
        val list = getProfiles().toMutableList()
        val idx = list.indexOfFirst { it.id == id }
        if (idx < 0) return false
        list[idx] = list[idx].copy(enabled = !list[idx].enabled)
        saveProfiles(list)
        return true
    }

    fun deleteProfile(id: String): Boolean {
        val list = getProfiles().toMutableList()
        val removed = list.removeAll { it.id == id }
        if (!removed) return false
        saveProfiles(list)
        if (getActiveProfileId() == id) {
            setActiveProfileId(ACTIVE_ALL)
        }
        return true
    }

    fun toSafeJsonObject(): JSONObject {
        val arr = JSONArray()
        for (p in getProfiles()) {
            val safeUrl = UrlSecurityValidator.redactUrl(p.url)
            arr.put(
                JSONObject()
                    .put("id", p.id)
                    .put("name", p.name)
                    .put("type", p.type)
                    .put("url", safeUrl)
                    .put("username", if (p.type == TYPE_XTREAM) p.username else "")
                    .put("hasPassword", p.type == TYPE_XTREAM && p.password.isNotEmpty())
                    .put("enabled", p.enabled)
                    .put("accountStatus", p.accountStatus)
                    .put("expiresAtEpochSec", p.expiresAtEpochSec)
                    .put("maxConnections", p.maxConnections)
                    .put("activeConnections", p.activeConnections)
                    .put("lastSyncedEpochMs", p.lastSyncedEpochMs)
            )
        }
        return JSONObject()
            .put("ok", true)
            .put("activeProfileId", getActiveProfileId())
            .put("profiles", arr)
    }

    private fun saveProfiles(list: List<PlaylistProfile>) {
        val arr = JSONArray()
        for (p in list.take(MAX_PROFILES)) {
            val storedUrl = if (p.type == TYPE_M3U) {
                SecureCredentialStore.encrypt(p.url)
            } else {
                p.url
            }
            val obj = JSONObject()
                .put("id", p.id)
                .put("name", p.name)
                .put("type", p.type)
                .put("url", storedUrl)
                .put("enabled", p.enabled)
                .put("accountStatus", p.accountStatus)
                .put("expiresAtEpochSec", p.expiresAtEpochSec)
                .put("maxConnections", p.maxConnections)
                .put("activeConnections", p.activeConnections)
                .put("lastSyncedEpochMs", p.lastSyncedEpochMs)
                .put("lastError", p.lastError)
            if (p.epgUrl.isNotEmpty()) {
                obj.put("epgUrl", SecureCredentialStore.encrypt(p.epgUrl))
            }
            if (p.type == TYPE_XTREAM) {
                obj.put("username", p.username)
                obj.put("password", SecureCredentialStore.encrypt(p.password))
            }
            arr.put(obj)
        }
        preferencesManager.setPlaylistProfilesJson(arr.toString())
    }

    companion object {
        const val TYPE_M3U = "m3u"
        const val TYPE_XTREAM = "xtream"
        const val ACTIVE_ALL = ""
        const val ACTIVE_PRIMARY = "primary"
        const val MAX_PROFILES = 15
    }
}

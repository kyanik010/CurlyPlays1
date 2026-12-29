package io.github.gmepar.curlyplay.ui

import android.content.Context
import android.net.Uri
import android.os.Handler
import android.text.InputType
import android.view.KeyEvent
import android.view.View
import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputMethodManager
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.LinearLayout
import android.widget.TextView
import io.github.gmepar.curlyplay.R
import io.github.gmepar.curlyplay.data.PlaylistProfileManager
import io.github.gmepar.curlyplay.data.PlaylistRepository
import io.github.gmepar.curlyplay.data.SubscriptionError
import io.github.gmepar.curlyplay.data.UrlSecurityValidator
import io.github.gmepar.curlyplay.data.XtreamClient
import io.github.gmepar.curlyplay.model.Channel
import java.util.concurrent.ExecutorService

/**
 * Reusable controller for the Arabic RTL IPTV subscription login screen.
 * Supports first-run required mode, add-subscription mode, and edit-subscription mode
 * for both Xtream Codes API and M3U/M3U8 playlist URLs with full Android TV D-pad support.
 */
class SubscriptionLoginController(
    private val context: Context,
    private val rootOverlay: FrameLayout,
    private val mainHandler: Handler,
    private val networkExecutor: ExecutorService,
    private val playlistRepository: PlaylistRepository,
    private val xtreamClient: XtreamClient,
    private val onVerified: (VerifiedSubscription) -> Unit,
    private val onCancel: () -> Unit,
    private val onOpenSavedSubscriptions: () -> Unit
) {

    data class VerifiedSubscription(
        val editingProfileId: String?,
        val name: String,
        val type: String,
        val url: String,
        val username: String,
        val password: String,
        val channels: List<Channel>,
        val epgUrl: String,
        val accountInfo: XtreamClient.AccountInfo?
    )

    private val tvTitle: TextView = rootOverlay.findViewById(R.id.tvSubLoginTitle)
    private val tvSubtitle: TextView = rootOverlay.findViewById(R.id.tvSubLoginSubtitle)
    private val btnClose: TextView = rootOverlay.findViewById(R.id.btnSubClose)
    private val tabXtream: TextView = rootOverlay.findViewById(R.id.tabSubXtream)
    private val tabM3u: TextView = rootOverlay.findViewById(R.id.tabSubM3u)
    private val etName: EditText = rootOverlay.findViewById(R.id.etSubName)
    private val layoutXtreamFields: LinearLayout = rootOverlay.findViewById(R.id.layoutSubXtreamFields)
    private val etServerUrl: EditText = rootOverlay.findViewById(R.id.etSubServerUrl)
    private val etUsername: EditText = rootOverlay.findViewById(R.id.etSubUsername)
    private val etPassword: EditText = rootOverlay.findViewById(R.id.etSubPassword)
    private val btnTogglePassword: TextView = rootOverlay.findViewById(R.id.btnSubTogglePassword)
    private val layoutM3uFields: LinearLayout = rootOverlay.findViewById(R.id.layoutSubM3uFields)
    private val etM3uUrl: EditText = rootOverlay.findViewById(R.id.etSubM3uUrl)
    private val tvError: TextView = rootOverlay.findViewById(R.id.tvSubError)
    private val layoutProgress: LinearLayout = rootOverlay.findViewById(R.id.layoutSubProgress)
    private val tvProgressText: TextView = rootOverlay.findViewById(R.id.tvSubProgressText)
    private val btnSubmit: TextView = rootOverlay.findViewById(R.id.btnSubSubmit)
    private val btnOpenSaved: TextView = rootOverlay.findViewById(R.id.btnSubOpenSaved)

    private var selectedType: String = PlaylistProfileManager.TYPE_XTREAM
    private var editingProfile: PlaylistProfileManager.PlaylistProfile? = null
    private var isRequiredMode: Boolean = false
    private var isSubmitting: Boolean = false
    private var isPasswordVisible: Boolean = false
    private var requestToken: Int = 0

    init {
        tabXtream.setOnClickListener {
            if (!isSubmitting) switchMode(PlaylistProfileManager.TYPE_XTREAM)
        }
        tabM3u.setOnClickListener {
            if (!isSubmitting) switchMode(PlaylistProfileManager.TYPE_M3U)
        }
        btnTogglePassword.setOnClickListener {
            togglePasswordVisibility()
        }
        btnSubmit.setOnClickListener {
            submit()
        }
        btnClose.setOnClickListener {
            if (isRequiredMode) return@setOnClickListener
            hide()
            onCancel()
        }
        btnOpenSaved.setOnClickListener {
            if (isSubmitting) return@setOnClickListener
            onOpenSavedSubscriptions()
        }

        // Handle TV remote Enter/Done cleanly on input fields
        etPassword.setOnEditorActionListener { _, actionId, event ->
            if (actionId == EditorInfo.IME_ACTION_DONE ||
                (event != null && event.keyCode == KeyEvent.KEYCODE_ENTER && event.action == KeyEvent.ACTION_DOWN)
            ) {
                hideKeyboard(etPassword)
                submit()
                true
            } else {
                false
            }
        }
        etM3uUrl.setOnEditorActionListener { _, actionId, event ->
            if (actionId == EditorInfo.IME_ACTION_DONE ||
                (event != null && event.keyCode == KeyEvent.KEYCODE_ENTER && event.action == KeyEvent.ACTION_DOWN)
            ) {
                hideKeyboard(etM3uUrl)
                submit()
                true
            } else {
                false
            }
        }
        val clearErrOnType = View.OnKeyListener { _, keyCode, event ->
            if (event.action == KeyEvent.ACTION_DOWN && keyCode != KeyEvent.KEYCODE_DPAD_CENTER &&
                keyCode != KeyEvent.KEYCODE_ENTER && tvError.visibility == View.VISIBLE
            ) {
                tvError.visibility = View.GONE
            }
            false
        }
        listOf(etName, etServerUrl, etUsername, etPassword, etM3uUrl).forEach {
            it.setOnKeyListener(clearErrOnType)
        }
    }

    fun isShowing(): Boolean = rootOverlay.visibility == View.VISIBLE

    fun canDismissWithBack(): Boolean = !isRequiredMode

    fun show(
        required: Boolean,
        initialType: String = PlaylistProfileManager.TYPE_XTREAM,
        editProfile: PlaylistProfileManager.PlaylistProfile? = null,
        initialError: String? = null,
        hasSavedProfiles: Boolean = false
    ) {
        isRequiredMode = required
        editingProfile = editProfile
        isSubmitting = false
        requestToken++

        tvTitle.text = if (editProfile != null) {
            context.getString(R.string.sub_edit_title)
        } else {
            context.getString(R.string.sub_login_title)
        }
        tvSubtitle.text = context.getString(R.string.sub_login_subtitle)
        btnClose.visibility = if (required) View.GONE else View.VISIBLE
        btnOpenSaved.visibility = if (hasSavedProfiles && editProfile == null) View.VISIBLE else View.GONE

        isPasswordVisible = false
        applyPasswordInputType()

        if (editProfile != null) {
            etName.setText(editProfile.name)
            if (editProfile.type == PlaylistProfileManager.TYPE_XTREAM) {
                etServerUrl.setText(editProfile.url)
                etUsername.setText(editProfile.username)
                etPassword.setText("")
                etPassword.hint = context.getString(R.string.sub_hint_password_keep)
                etM3uUrl.setText("")
                switchMode(PlaylistProfileManager.TYPE_XTREAM)
            } else {
                etM3uUrl.setText(editProfile.url)
                etServerUrl.setText("")
                etUsername.setText("")
                etPassword.setText("")
                etPassword.hint = context.getString(R.string.sub_hint_password)
                switchMode(PlaylistProfileManager.TYPE_M3U)
            }
        } else {
            etPassword.hint = context.getString(R.string.sub_hint_password)
            if (required && etName.text.isNullOrBlank() && etServerUrl.text.isNullOrBlank() && etM3uUrl.text.isNullOrBlank()) {
                // Keep fresh empty fields on first run
            } else if (!required) {
                etName.setText("")
                etServerUrl.setText("")
                etUsername.setText("")
                etPassword.setText("")
                etM3uUrl.setText("")
            }
            switchMode(initialType)
        }

        setLoading(false, null)
        if (!initialError.isNullOrBlank()) {
            showError(initialError)
        } else {
            tvError.visibility = View.GONE
        }

        rootOverlay.alpha = 1f
        rootOverlay.visibility = View.VISIBLE
        rootOverlay.bringToFront()
        rootOverlay.findViewById<View>(R.id.subscriptionLoginCard)?.let { card ->
            val dm = context.resources.displayMetrics
            val maxPx = (560f * dm.density).toInt()
            val horizontalPadPx = (40f * dm.density).toInt()
            val targetWidth = if (dm.widthPixels - horizontalPadPx > maxPx) {
                maxPx
            } else {
                FrameLayout.LayoutParams.MATCH_PARENT
            }
            val lp = card.layoutParams
            if (lp.width != targetWidth) {
                lp.width = targetWidth
                card.layoutParams = lp
            }
        }
        rootOverlay.post {
            if (selectedType == PlaylistProfileManager.TYPE_XTREAM) {
                tabXtream.requestFocus()
            } else {
                tabM3u.requestFocus()
            }
        }
    }

    fun hide() {
        requestToken++
        isSubmitting = false
        hideKeyboard(rootOverlay)
        rootOverlay.visibility = View.GONE
        tvError.visibility = View.GONE
        setLoading(false, null)
    }

    private fun switchMode(type: String) {
        selectedType = if (type == PlaylistProfileManager.TYPE_M3U) {
            PlaylistProfileManager.TYPE_M3U
        } else {
            PlaylistProfileManager.TYPE_XTREAM
        }
        val isXtream = selectedType == PlaylistProfileManager.TYPE_XTREAM
        tabXtream.isSelected = isXtream
        tabM3u.isSelected = !isXtream
        layoutXtreamFields.visibility = if (isXtream) View.VISIBLE else View.GONE
        layoutM3uFields.visibility = if (isXtream) View.GONE else View.VISIBLE

        btnSubmit.text = if (editingProfile != null) {
            context.getString(R.string.sub_btn_save_and_verify)
        } else if (isXtream) {
            context.getString(R.string.sub_btn_login_xtream)
        } else {
            context.getString(R.string.sub_btn_import_m3u)
        }

        val firstFieldId = if (isXtream) R.id.etSubServerUrl else R.id.etSubM3uUrl
        val lastFieldId = if (isXtream) R.id.etSubPassword else R.id.etSubM3uUrl
        etName.nextFocusDownId = firstFieldId
        btnSubmit.nextFocusUpId = lastFieldId
        btnOpenSaved.nextFocusUpId = lastFieldId
        tvError.visibility = View.GONE
    }

    private fun togglePasswordVisibility() {
        isPasswordVisible = !isPasswordVisible
        val sel = etPassword.selectionEnd.coerceAtLeast(0)
        applyPasswordInputType()
        etPassword.setSelection(sel.coerceAtMost(etPassword.text?.length ?: 0))
    }

    private fun applyPasswordInputType() {
        etPassword.inputType = if (isPasswordVisible) {
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
        } else {
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD
        }
        btnTogglePassword.text = if (isPasswordVisible) {
            context.getString(R.string.sub_password_hide)
        } else {
            context.getString(R.string.sub_password_show)
        }
    }

    private fun submit() {
        if (isSubmitting) return
        tvError.visibility = View.GONE
        hideKeyboard(rootOverlay)

        if (selectedType == PlaylistProfileManager.TYPE_XTREAM) {
            submitXtream()
        } else {
            submitM3u()
        }
    }

    private fun submitXtream() {
        val rawServer = etServerUrl.text?.toString().orEmpty().trim()
        val username = etUsername.text?.toString().orEmpty().trim()
        val enteredPass = etPassword.text?.toString().orEmpty().trim()
        val password = if (enteredPass.isNotEmpty()) {
            enteredPass
        } else {
            editingProfile?.takeIf { it.type == PlaylistProfileManager.TYPE_XTREAM }?.password.orEmpty()
        }

        val normalizedServer = XtreamClient.normalizeServerUrl(rawServer)
        if (normalizedServer == null) {
            showError(context.getString(R.string.sub_err_invalid_url))
            etServerUrl.requestFocus()
            return
        }
        if (!UrlSecurityValidator.isSafeExternalPlaylistUrl(normalizedServer)) {
            showError(context.getString(R.string.sub_err_security_blocked))
            etServerUrl.requestFocus()
            return
        }
        if (username.isEmpty() || password.isEmpty()) {
            showError(context.getString(R.string.sub_err_missing_credentials))
            if (username.isEmpty()) etUsername.requestFocus() else etPassword.requestFocus()
            return
        }

        val fallbackLabel = try {
            Uri.parse(normalizedServer).host?.take(28)?.ifEmpty { "Xtream IPTV" } ?: "Xtream IPTV"
        } catch (_: Exception) {
            "Xtream IPTV"
        }
        val profileName = etName.text?.toString().orEmpty().trim().ifEmpty { fallbackLabel }
        val token = ++requestToken
        setLoading(true, context.getString(R.string.sub_progress_authenticating))

        networkExecutor.execute {
            val result = xtreamClient.validateAndFetch(
                profileName = profileName,
                rawServerUrl = normalizedServer,
                username = username,
                password = password,
                onProgress = { stage ->
                    mainHandler.post {
                        if (token != requestToken) return@post
                        val labelRes = when (stage) {
                            XtreamClient.ProgressStage.AUTHENTICATING -> R.string.sub_progress_authenticating
                            XtreamClient.ProgressStage.LOADING_LIVE -> R.string.sub_progress_loading_live
                            XtreamClient.ProgressStage.LOADING_VOD -> R.string.sub_progress_loading_vod
                        }
                        tvProgressText.text = context.getString(labelRes)
                    }
                }
            )
            mainHandler.post {
                if (token != requestToken) return@post
                setLoading(false, null)
                when (result) {
                    is XtreamClient.XtreamResult.Success -> {
                        val payload = VerifiedSubscription(
                            editingProfileId = editingProfile?.id,
                            name = profileName,
                            type = PlaylistProfileManager.TYPE_XTREAM,
                            url = result.accountInfo.normalizedServerUrl.ifEmpty { normalizedServer },
                            username = username,
                            password = password,
                            channels = result.channels,
                            epgUrl = result.epgUrl,
                            accountInfo = result.accountInfo
                        )
                        etPassword.setText("")
                        onVerified(payload)
                    }
                    is XtreamClient.XtreamResult.Failure -> {
                        showError(formatSubscriptionError(result.error, result.httpCode))
                    }
                }
            }
        }
    }

    private fun submitM3u() {
        val rawUrl = etM3uUrl.text?.toString().orEmpty().trim()
        if (rawUrl.isEmpty() ||
            (!rawUrl.startsWith("http://", ignoreCase = true) && !rawUrl.startsWith("https://", ignoreCase = true))
        ) {
            showError(context.getString(R.string.sub_err_invalid_url))
            etM3uUrl.requestFocus()
            return
        }
        if (!UrlSecurityValidator.isSafeExternalPlaylistUrl(rawUrl)) {
            showError(context.getString(R.string.sub_err_security_blocked))
            etM3uUrl.requestFocus()
            return
        }

        val fallbackLabel = try {
            Uri.parse(rawUrl).host?.take(28)?.ifEmpty { "قائمة M3U" } ?: "قائمة M3U"
        } catch (_: Exception) {
            "قائمة M3U"
        }
        val profileName = etName.text?.toString().orEmpty().trim().ifEmpty { fallbackLabel }
        val token = ++requestToken
        setLoading(true, context.getString(R.string.sub_progress_importing_m3u))

        networkExecutor.execute {
            val result = playlistRepository.fetchM3uWithResult(rawUrl)
            mainHandler.post {
                if (token != requestToken) return@post
                setLoading(false, null)
                when (result) {
                    is PlaylistRepository.M3uFetchResult.Success -> {
                        val prefixedChannels = result.channels.map { ch ->
                            ch.copy(category = "$profileName · ${ch.category}")
                        }
                        onVerified(
                            VerifiedSubscription(
                                editingProfileId = editingProfile?.id,
                                name = profileName,
                                type = PlaylistProfileManager.TYPE_M3U,
                                url = rawUrl,
                                username = "",
                                password = "",
                                channels = prefixedChannels,
                                epgUrl = result.epgUrl.orEmpty(),
                                accountInfo = null
                            )
                        )
                    }
                    is PlaylistRepository.M3uFetchResult.Failure -> {
                        showError(formatSubscriptionError(result.error, result.httpCode))
                    }
                }
            }
        }
    }

    private fun formatSubscriptionError(error: SubscriptionError, httpCode: Int): String {
        val base = context.getString(error.messageResId)
        return if (httpCode >= 400) "$base (HTTP $httpCode)" else base
    }

    private fun setLoading(loading: Boolean, message: String?) {
        isSubmitting = loading
        layoutProgress.visibility = if (loading) View.VISIBLE else View.GONE
        if (!message.isNullOrBlank()) {
            tvProgressText.text = message
        }
        tabXtream.isEnabled = !loading
        tabM3u.isEnabled = !loading
        etName.isEnabled = !loading
        etServerUrl.isEnabled = !loading
        etUsername.isEnabled = !loading
        etPassword.isEnabled = !loading
        etM3uUrl.isEnabled = !loading
        btnTogglePassword.isEnabled = !loading
        btnSubmit.isEnabled = !loading
        btnSubmit.alpha = if (loading) 0.55f else 1f
        btnClose.isEnabled = !loading
        btnOpenSaved.isEnabled = !loading
    }

    private fun showError(message: String) {
        tvError.text = message
        tvError.visibility = View.VISIBLE
    }

    private fun hideKeyboard(view: View) {
        try {
            val imm = context.getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
            imm?.hideSoftInputFromWindow(view.windowToken, 0)
        } catch (_: Throwable) {
            // Safe no-op on TVs without soft keyboard
        }
    }
}

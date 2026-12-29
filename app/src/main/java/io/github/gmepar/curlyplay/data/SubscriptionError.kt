package io.github.gmepar.curlyplay.data

import io.github.gmepar.curlyplay.R
import java.io.InterruptedIOException
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.SocketException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import javax.net.ssl.SSLException

/**
 * Typed error categories for IPTV subscription authentication, playlist fetching,
 * and parsing. Maps directly to clear Arabic string resources without leaking raw
 * server URLs, usernames, or passwords.
 */
enum class SubscriptionError(val messageResId: Int) {
    INVALID_URL(R.string.sub_err_invalid_url),
    INVALID_CREDENTIALS(R.string.sub_err_invalid_credentials),
    SERVER_UNREACHABLE(R.string.sub_err_server_unreachable),
    TIMEOUT(R.string.sub_err_timeout),
    DNS_FAILURE(R.string.sub_err_dns_failure),
    UNEXPECTED_RESPONSE(R.string.sub_err_unexpected_response),
    SUBSCRIPTION_EXPIRED(R.string.sub_err_subscription_expired),
    NO_CHANNELS(R.string.sub_err_no_channels),
    M3U_REQUEST_FAILED(R.string.sub_err_m3u_request_failed),
    M3U_EMPTY_OR_CORRUPT(R.string.sub_err_m3u_empty_or_corrupt),
    NETWORK_LOST(R.string.sub_err_network_lost),
    SECURITY_BLOCKED(R.string.sub_err_security_blocked);

    companion object {
        fun fromThrowable(error: Throwable, isM3u: Boolean = false): SubscriptionError {
            return when (error) {
                is UnknownHostException -> DNS_FAILURE
                is SocketTimeoutException, is InterruptedIOException -> TIMEOUT
                is ConnectException, is NoRouteToHostException -> SERVER_UNREACHABLE
                is SocketException -> NETWORK_LOST
                is SSLException -> SERVER_UNREACHABLE
                else -> if (isM3u) M3U_REQUEST_FAILED else SERVER_UNREACHABLE
            }
        }
    }
}

data class ProfileLoadError(
    val profileId: String,
    val profileName: String,
    val error: SubscriptionError,
    val httpCode: Int = 0
)

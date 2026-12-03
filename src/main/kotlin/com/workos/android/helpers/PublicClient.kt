// @oagen-ignore-file
package com.workos.android.helpers

import com.workos.android.BadRequestException
import com.workos.android.Configuration
import com.workos.android.NetworkException
import com.workos.android.RequestNotSentException
import com.workos.android.RequestOptions
import com.workos.android.RequestOutcomeUnknownException
import com.workos.android.WorkOSClient
import com.workos.android.WorkOSException
import com.workos.android.enums.UserManagementAuthenticationProvider
import com.workos.android.enums.UserManagementAuthenticationScreenHint
import com.workos.android.internal.JsonBody
import com.workos.android.models.AuthenticateResponse
import com.workos.android.resources.UserManagement
import com.workos.android.userManagement
import okhttp3.OkHttpClient

/**
 * H19 — a client locked to the PKCE / public-client surface.
 *
 * This is the shape an Android app should use. A mobile binary cannot hold a
 * WorkOS API key: anything shipped in the APK is extractable, so the full
 * service API must not be reachable from a distributed app at all. This factory
 * builds a client with an **empty** API key and exposes only the operations that
 * are safe without a client secret — authorization-URL building, PKCE code
 * exchange, refresh-token exchange, and the PKCE helper itself.
 *
 * The empty key is deliberate: if a caller reaches past this facade into the full
 * generated surface, the server rejects the request rather than the mistake going
 * unnoticed in development.
 *
 * ```kotlin
 * val public = PublicClient.create(clientId = "client_123")
 * val start = public.getAuthorizationUrlWithPkce(redirectUri = "app://callback")
 * // ...persist start.codeVerifier, open start.url, handle the redirect...
 * val auth = public.authenticateWithCode(code = code, codeVerifier = verifier)
 * ```
 *
 * Pass `okHttpClient = yourClient` to [create] to reuse the app's interceptors,
 * proxy, and TLS settings, or build a [Configuration] and pass it to [create].
 * Each token exchange also accepts a [RequestOptions] for per-request overrides.
 */
public class PublicClient private constructor(
    internal val client: WorkOSClient,
) {
    /** The WorkOS client ID used for public / PKCE flows. */
    public val clientId: String
        get() =
            client.configuration.clientId
                ?: error("PublicClient requires a clientId")

    /** PKCE helper for generating verifiers and challenges. */
    public val pkce: Pkce get() = Pkce()

    /** Build an AuthKit authorization URL with caller-supplied PKCE parameters. */
    public fun getAuthorizationUrl(
        redirectUri: String,
        codeChallenge: String,
        state: String? = null,
    ): String =
        userManagement.getAuthorizationUrl(
            redirectUri = redirectUri,
            codeChallenge = codeChallenge,
            codeChallengeMethod = "S256",
            state = state,
        )

    /**
     * Build an AuthKit authorization URL with auto-generated PKCE params and state.
     *
     * The optional parameters are the ones the generated authorization URL
     * accepts: a provider, a connection, an organization, an email hint, a
     * domain hint and a screen hint. `@JvmOverloads` keeps the one-argument
     * entry point that compiled callers of earlier releases link against.
     */
    @JvmOverloads
    public fun getAuthorizationUrlWithPkce(
        redirectUri: String,
        provider: UserManagementAuthenticationProvider? = null,
        connectionId: String? = null,
        organizationId: String? = null,
        loginHint: String? = null,
        domainHint: String? = null,
        screenHint: UserManagementAuthenticationScreenHint? = null,
    ): PkceAuthorizationUrlResult =
        userManagement.getAuthorizationUrlWithPkce(
            redirectUri = redirectUri,
            pkce = pkce,
            provider = provider,
            connectionId = connectionId,
            organizationId = organizationId,
            loginHint = loginHint,
            domainHint = domainHint,
            screenHint = screenHint,
        )

    /**
     * Exchange an authorization code plus its PKCE verifier for tokens.
     *
     * The body is built here, not by the generated `authenticateWithCode`: that one
     * always sends `client_secret`, and the API rejects an empty one with a 422.
     *
     * A code is single use, and the API does not replay it. If the response to a
     * successful exchange is lost, the retry gets `invalid_grant`. Start the
     * sign-in again in that case.
     */
    public suspend fun authenticateWithCode(
        code: String,
        codeVerifier: String,
        options: RequestOptions? = null,
    ): AuthenticateResponse {
        val payload = JsonBody()
        payload.set("grant_type", "authorization_code")
        payload.set("client_id", clientId)
        payload.set("code", code)
        payload.set("code_verifier", codeVerifier)
        return authenticate(payload, options)
    }

    /**
     * Exchange a refresh token for new tokens, with no `client_secret`.
     *
     * The API rotates refresh tokens: each exchange issues a new one. The previous
     * token stays usable until the new one is itself used, plus a short grace
     * period. So a retry that sends the same token again, after a timeout or a
     * lost response, gets the current token pair back. This call keeps the
     * transport's default retry policy: it retries a [RequestNotSentException], a
     * [RequestOutcomeUnknownException], and a 429 or 5xx response. The API answers
     * short-lived rotation lock contention with a 429 and no `Retry-After`, and
     * relies on the SDK backoff.
     *
     * When the retries run out, keep the stored session on every [NetworkException]
     * and try again later: the token is still valid on the server. Sign the user
     * out only on an `invalid_grant` error. The API sends it as a 400, which the
     * transport surfaces as a [BadRequestException] with [WorkOSException.code]
     * equal to `"invalid_grant"`. Match on the code, not on the exception class,
     * as the session helper does.
     */
    public suspend fun authenticateWithRefreshToken(
        refreshToken: String,
        organizationId: String? = null,
        options: RequestOptions? = null,
    ): AuthenticateResponse {
        val payload = JsonBody()
        payload.set("grant_type", "refresh_token")
        payload.set("client_id", clientId)
        payload.set("refresh_token", refreshToken)
        payload.set("organization_id", organizationId)
        return authenticate(payload, options)
    }

    private suspend fun authenticate(
        payload: JsonBody,
        options: RequestOptions?,
    ): AuthenticateResponse =
        client.transport.request(
            method = "POST",
            path = "user_management/authenticate",
            query = emptyList(),
            body = payload,
            options = options,
        )

    private val userManagement: UserManagement get() = client.userManagement

    public companion object {
        /**
         * Build a public client for [clientId] against [baseUrl].
         *
         * [timeoutSeconds] and [maxRetries] map onto [Configuration.timeoutSeconds]
         * and [Configuration.maxRetries]. Pass [okHttpClient] to derive the SDK's
         * HTTP client from the app's own, so its interceptors, proxy, TLS settings,
         * and timeouts carry over; see [Configuration.okHttpClient].
         */
        public fun create(
            clientId: String,
            baseUrl: String = Configuration.DEFAULT_BASE_URL,
            timeoutSeconds: Long = 60,
            maxRetries: Int = 3,
            okHttpClient: OkHttpClient? = null,
        ): PublicClient =
            create(
                Configuration(
                    apiKey = "",
                    baseUrl = baseUrl,
                    timeoutSeconds = timeoutSeconds,
                    maxRetries = maxRetries,
                    clientId = clientId,
                    okHttpClient = okHttpClient,
                ),
            )

        /**
         * Build a public client from a full [configuration].
         *
         * A public client must never carry an API key: an APK is extractable, so a
         * key compiled into the app is a leaked key. The configuration must therefore
         * have an empty [Configuration.apiKey] and a non-null [Configuration.clientId].
         *
         * @throws IllegalArgumentException when [Configuration.apiKey] is not empty or
         *   [Configuration.clientId] is null.
         */
        public fun create(configuration: Configuration): PublicClient {
            require(configuration.apiKey.isEmpty()) {
                "PublicClient must not carry an API key: an APK is extractable, so keep API keys on the server"
            }
            requireNotNull(configuration.clientId) { "PublicClient requires a clientId" }
            return PublicClient(WorkOSClient(configuration))
        }
    }
}

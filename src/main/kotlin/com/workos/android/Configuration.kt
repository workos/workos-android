// @oagen-ignore-file
package com.workos.android

import okhttp3.OkHttpClient

/**
 * Immutable, instance-scoped client configuration.
 *
 * There is deliberately no global or module-level mutable auth state: every value
 * the runtime needs is read off the client instance
 * (`docs/lang-gen/sdk-runtime-contract.md` §1).
 *
 * There is no API key. This SDK is a public client: an APK is extractable, so an
 * app cannot hold a secret. The transport sends no `Authorization` header of its
 * own. A call that needs the user's access token, such as `sso.getProfile`,
 * carries it in [RequestOptions.headers].
 */
public data class Configuration(
    /**
     * AuthKit / SSO client ID, used by the URL builders, the PKCE flows, and the
     * token exchanges. Every flow needs it; the type is nullable because the
     * generated URL builders read it as optional.
     */
    public val clientId: String?,
    /** API base URL. */
    public val baseUrl: String = DEFAULT_BASE_URL,
    /** Default per-request timeout. */
    public val timeoutSeconds: Long = 60,
    /** Maximum retry attempts for retryable failures. 0 disables retries. */
    public val maxRetries: Int = 3,
    /**
     * An app-supplied OkHttp client to derive the SDK's HTTP client from.
     *
     * When supplied, the transport builds its client from this one via
     * [OkHttpClient.newBuilder], so the app's interceptors, proxy, TLS and
     * certificate settings, dispatcher, connection pool, and connect/read/write
     * timeouts carry over. The SDK applies [timeoutSeconds] as the OkHttp call
     * timeout on top, and [RequestOptions.timeoutSeconds] per request. When null,
     * the SDK builds a client with OkHttp's defaults.
     */
    public val okHttpClient: OkHttpClient? = null,
) {
    public companion object {
        public const val DEFAULT_BASE_URL: String = "https://api.workos.com"
    }
}

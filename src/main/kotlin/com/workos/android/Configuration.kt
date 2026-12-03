// @oagen-ignore-file
package com.workos.android

import okhttp3.OkHttpClient

/**
 * Immutable, instance-scoped client configuration.
 *
 * There is deliberately no global or module-level mutable auth state: every value
 * the runtime needs is read off the client instance
 * (`docs/lang-gen/sdk-runtime-contract.md` §1).
 */
public data class Configuration(
    /** API key. Sent as `Authorization: Bearer <apiKey>`. */
    public val apiKey: String,
    /** API base URL. */
    public val baseUrl: String = DEFAULT_BASE_URL,
    /** Default per-request timeout. */
    public val timeoutSeconds: Long = 60,
    /** Maximum retry attempts for retryable failures. 0 disables retries. */
    public val maxRetries: Int = 3,
    /** AuthKit / SSO client ID, used by the URL builders and PKCE flows. */
    public val clientId: String? = null,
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

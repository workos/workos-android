// @oagen-ignore-file
package com.workos.android.internal

import com.workos.android.ApiException
import com.workos.android.AuthenticationException
import com.workos.android.AuthorizationException
import com.workos.android.BadRequestException
import com.workos.android.Configuration
import com.workos.android.ConflictException
import com.workos.android.DecodingException
import com.workos.android.NetworkException
import com.workos.android.NotFoundException
import com.workos.android.RateLimitExceededException
import com.workos.android.RequestNotSentException
import com.workos.android.RequestOptions
import com.workos.android.RequestOutcomeUnknownException
import com.workos.android.ServerException
import com.workos.android.UnprocessableEntityException
import com.workos.android.WorkOSException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import java.io.IOException
import java.net.URLEncoder
import java.util.UUID
import java.util.concurrent.TimeUnit
import kotlin.math.min
import kotlin.random.Random

/** Status codes worth retrying. */
private val RETRYABLE = setOf(429, 500, 502, 503, 504)

private const val INITIAL_DELAY_MS = 500L
private const val BACKOFF_MULTIPLIER = 2.0
private const val MAX_DELAY_MS = 8_000L
private const val JITTER_FACTOR = 0.5

// Stamped by release-please on every release (see release-please-config.json);
// must stay on one line with the marker comment or it stops being updated.
private const val VERSION = "0.4.2" // x-release-please-version

/**
 * Mirrors the other WorkOS SDKs' `WorkOS <platform>/<version>` shape, which the
 * data platform parses with an end-anchored regex — nothing may follow the version.
 */
private const val USER_AGENT = "WorkOS Android/$VERSION"

/** A fully-read HTTP exchange. Read before any error decision so the body is available. */
private class RawResponse(
    val code: Int,
    val body: String,
    val retryAfterSeconds: Long?,
    /**
     * The `x-request-id` response header. It is the single most useful field when
     * escalating a failure to WorkOS support, and it arrives ONLY as a header —
     * error bodies never contain `request_id`, and no schema in the spec declares
     * it. Reading it from the body left [WorkOSException.requestId] permanently
     * null.
     */
    val requestId: String?,
)

/**
 * Per-attempt record of whether the request reached the wire.
 *
 * [SendMarker] sets [sent] from inside the OkHttp chain. [Transport.execute] reads
 * it after an [IOException] to pick [RequestNotSentException] or
 * [RequestOutcomeUnknownException]. OkHttp's exception types cannot answer that
 * question: a call timeout throws the same `InterruptedIOException` before and
 * after the request went out.
 */
private class SendState {
    @Volatile
    var sent: Boolean = false
}

/**
 * Marks the attempt's [SendState] as sent immediately before OkHttp writes the
 * request.
 *
 * OkHttp runs a network interceptor only after the connection is open. So every
 * failure before this point (DNS, connect, TLS) means the server never saw the
 * request, and every failure after it (write, read timeout, reset, truncated
 * body) means the server may have processed it. Registered with
 * `addNetworkInterceptor`, so it composes with an app's own interceptors; an
 * `EventListener` would replace the app's.
 */
private object SendMarker : Interceptor {
    override fun intercept(chain: Interceptor.Chain): Response {
        val request = chain.request()
        request.tag(SendState::class.java)?.sent = true
        return chain.proceed(request)
    }
}

/**
 * OkHttp-backed request execution: URL/query/body assembly, retry with exponential
 * backoff and jitter, `Retry-After`, automatic idempotency keys for retryable POSTs,
 * and translation of every failure into a [WorkOSException].
 *
 * Hand-maintained: the emitter generates resource methods that call into this, never
 * this file.
 */
public class Transport(
    public val configuration: Configuration,
) {
    // Derived from the app's client when one is supplied, so its interceptors,
    // proxy, TLS settings, dispatcher, pool, and timeouts carry over. The SDK's
    // call timeout is applied on top either way.
    private val client =
        (configuration.okHttpClient?.newBuilder() ?: OkHttpClient.Builder())
            .callTimeout(configuration.timeoutSeconds, TimeUnit.SECONDS)
            .addNetworkInterceptor(SendMarker)
            .build()

    /** Assemble an absolute URL. Also used by the generated URL-builder methods. */
    public fun buildUrl(
        path: String,
        query: List<QueryParam>,
        baseOverride: String? = null,
    ): String {
        val base = (baseOverride ?: configuration.baseUrl).trimEnd('/')
        val qs =
            query.joinToString("&") {
                URLEncoder.encode(it.name, "UTF-8") + "=" + URLEncoder.encode(it.value, "UTF-8")
            }
        return if (qs.isEmpty()) "$base/$path" else "$base/$path?$qs"
    }

    private fun clientFor(options: RequestOptions?): OkHttpClient {
        val timeout = options?.timeoutSeconds ?: return client
        return client.newBuilder().callTimeout(timeout, TimeUnit.SECONDS).build()
    }

    private fun send(
        method: String,
        path: String,
        query: List<QueryParam>,
        body: JsonBody?,
        options: RequestOptions?,
        idempotencyKey: String?,
        sendState: SendState,
    ): RawResponse {
        val payload = if (body == null) null else workosJson.encodeToString(JsonElement.serializer(), body.toJsonElement())
        val requestBody =
            when {
                payload != null -> payload.toRequestBody("application/json".toMediaTypeOrNull())
                method == "POST" || method == "PUT" || method == "PATCH" -> "".toRequestBody(null)
                else -> null
            }
        val builder =
            Request
                .Builder()
                .url(buildUrl(path, query, options?.baseUrl))
                .method(method, requestBody)
                .header("Authorization", "Bearer " + configuration.apiKey)
                .header("Content-Type", "application/json")
                .header("User-Agent", USER_AGENT)
                .tag(SendState::class.java, sendState)
        if (idempotencyKey != null) builder.header("Idempotency-Key", idempotencyKey)
        val extra = options?.headers
        if (extra != null) {
            for (entry in extra) builder.header(entry.key, entry.value)
        }
        // `use` releases the exchange on every path out of this block, including a
        // body read that throws (truncated body, timeout mid-stream). The body is
        // materialized inside it, before any status or retry decision.
        return clientFor(options).newCall(builder.build()).execute().use { response ->
            RawResponse(
                code = response.code,
                body = response.body.string(),
                retryAfterSeconds = response.header("Retry-After")?.toLongOrNull(),
                // OkHttp's header lookup is case-insensitive, so this covers the
                // `X-Request-Id` / `x-request-id` spellings the API uses interchangeably.
                requestId = response.header("x-request-id"),
            )
        }
    }

    /** Backoff for attempt N: initial * multiplier^N, capped, plus jitter. */
    private fun backoffMillis(
        attempt: Int,
        retryAfterSeconds: Long?,
    ): Long {
        if (retryAfterSeconds != null) return retryAfterSeconds * 1_000
        var d = INITIAL_DELAY_MS.toDouble()
        repeat(attempt) { d *= BACKOFF_MULTIPLIER }
        val capped = min(d, MAX_DELAY_MS.toDouble())
        return (capped + capped * JITTER_FACTOR * Random.nextDouble()).toLong()
    }

    /**
     * Execute with retries, returning the raw response body. Throws on non-2xx.
     *
     * [retryOnUnknownOutcome] controls the retry of an attempt that reached the
     * wire but got no response (see [RequestOutcomeUnknownException]). It is on by
     * default because the runtime contract treats every POST as idempotent under
     * the auto-generated `Idempotency-Key`. Pass `false` for a call that the API
     * runs twice on a duplicate. The refresh token exchange is not one: the API
     * replays the previous refresh token, so the SDK keeps the default there. A
     * failure before the request went out ([RequestNotSentException]) and a
     * retryable status (429, 5xx) are retried in both modes.
     */
    public suspend fun execute(
        method: String,
        path: String,
        query: List<QueryParam>,
        body: JsonBody?,
        options: RequestOptions? = null,
        retryOnUnknownOutcome: Boolean = true,
    ): String {
        val maxRetries = options?.maxRetries ?: configuration.maxRetries
        // A retried POST must be idempotent, so generate a key once and reuse it
        // across attempts unless the caller supplied one.
        val idempotencyKey =
            options?.idempotencyKey
                ?: if (method == "POST" && maxRetries > 0) UUID.randomUUID().toString() else null

        var attempt = 0
        // Once any attempt reached the wire, the whole call's outcome is
        // unknown. A later attempt that fails before it sends does not mean the
        // server never saw the request, so the first attempt's uncertainty
        // must survive to the exception the caller sees.
        var anySent = false
        while (true) {
            val sendState = SendState()
            val raw =
                try {
                    withContext(Dispatchers.IO) { send(method, path, query, body, options, idempotencyKey, sendState) }
                } catch (e: IOException) {
                    anySent = anySent || sendState.sent
                    val failure = classify(e, anySent)
                    val retryable = retryOnUnknownOutcome || failure is RequestNotSentException
                    if (retryable && attempt < maxRetries) {
                        delay(backoffMillis(attempt, null))
                        attempt++
                        continue
                    }
                    throw failure
                }

            if (raw.code in 200..299) return raw.body

            if (raw.code in RETRYABLE && attempt < maxRetries) {
                delay(backoffMillis(attempt, raw.retryAfterSeconds))
                attempt++
                continue
            }
            throw translate(raw)
        }
    }

    /** Execute and decode into [T]. See [execute] for [retryOnUnknownOutcome]. */
    public suspend inline fun <reified T> request(
        method: String,
        path: String,
        query: List<QueryParam>,
        body: JsonBody?,
        options: RequestOptions?,
        retryOnUnknownOutcome: Boolean = true,
    ): T {
        val text = execute(method, path, query, body, options, retryOnUnknownOutcome)
        return try {
            workosJson.decodeFromString<T>(if (text.isBlank()) "{}" else text)
        } catch (e: IllegalArgumentException) {
            throw DecodingException("could not decode response body", e)
        }
    }

    /** Execute, discarding the body. See [execute] for [retryOnUnknownOutcome]. */
    public suspend fun requestVoid(
        method: String,
        path: String,
        query: List<QueryParam>,
        body: JsonBody?,
        options: RequestOptions?,
        retryOnUnknownOutcome: Boolean = true,
    ) {
        execute(method, path, query, body, options, retryOnUnknownOutcome)
    }

    /** Type a transport failure by whether any attempt of the call reached the wire. */
    private fun classify(
        e: IOException,
        sent: Boolean,
    ): NetworkException =
        if (sent) {
            RequestOutcomeUnknownException("request outcome unknown: " + (e.message ?: "no response"), e)
        } else {
            RequestNotSentException("request not sent: " + (e.message ?: "connection failed"), e)
        }

    private fun translate(raw: RawResponse): WorkOSException {
        val parsed =
            try {
                workosJson.parseToJsonElement(raw.body)
            } catch (e: IllegalArgumentException) {
                null
            }
        val obj = parsed as? JsonObject

        fun str(key: String): String? = (obj?.get(key) as? JsonPrimitive)?.content
        val message = str("message") ?: str("error_description") ?: str("error") ?: "request failed"
        val code = str("code") ?: str("error")
        // Header first, since that is where the API actually sends it; the body
        // read stays as a fallback so this keeps working if it is ever added there.
        val requestId = raw.requestId ?: str("request_id")
        val param = str("param") ?: str("parameter")
        val s = raw.code
        return when (s) {
            400 -> BadRequestException(s, message, code, requestId, param, parsed)
            401 -> AuthenticationException(s, message, code, requestId, param, parsed)
            403 -> AuthorizationException(s, message, code, requestId, param, parsed)
            404 -> NotFoundException(s, message, code, requestId, param, parsed)
            409 -> ConflictException(s, message, code, requestId, param, parsed)
            422 -> UnprocessableEntityException(s, message, code, requestId, param, parsed)
            429 -> RateLimitExceededException(s, message, code, requestId, param, parsed)
            else ->
                if (s >= 500) {
                    ServerException(s, message, code, requestId, param, parsed)
                } else {
                    ApiException(s, message, code, requestId, param, parsed)
                }
        }
    }
}

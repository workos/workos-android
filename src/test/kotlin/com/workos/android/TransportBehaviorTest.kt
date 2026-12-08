// @oagen-ignore-file
package com.workos.android

import com.workos.android.support.awaitRequest
import com.workos.android.support.closedPortUrl
import com.workos.android.support.headerValue
import com.workos.android.support.testClient
import com.workos.android.support.testClientWithStatus
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runTest
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.SocketPolicy
import org.junit.jupiter.api.Test
import java.net.InetSocketAddress
import java.net.Proxy
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Behavior tests for the hand-maintained runtime. The generated per-resource suites
 * cover wire shape; these cover the things the runtime itself is responsible for and
 * that §7 of the runtime contract insists must be proven rather than typed: retries,
 * idempotency, per-request overrides, and typed error translation.
 */
class TransportBehaviorTest {
    private fun client(
        server: MockWebServer,
        maxRetries: Int = 0,
        timeoutSeconds: Long = 60,
        okHttpClient: OkHttpClient? = null,
    ) = WorkOSClient(
        Configuration(
            clientId = "client_123",
            baseUrl = server.url("/").toString().trimEnd('/'),
            timeoutSeconds = timeoutSeconds,
            maxRetries = maxRetries,
            okHttpClient = okHttpClient,
        ),
    )

    /**
     * A COMPLETE Profile payload for the GET calls. The generated model declares
     * seven non-null fields, so a partial fixture fails decoding with
     * MissingFieldException — which is correct strictness
     * (`sdk-runtime-contract.md` §5: missing required fields should fail loudly),
     * not something to work around.
     */
    private val profileJson =
        """
        {"object":"profile","id":"prof_1","connection_id":"conn_1","connection_type":"OktaSAML",
         "idp_id":"idp_1","email":"todd@example.com","raw_attributes":{}}
        """.trimIndent().replace("\n", "").replace(" ", "")

    /** A COMPLETE DeviceAuthorizationResponse payload for the POST calls. */
    private val deviceJson =
        """
        {"device_code":"dev_1","user_code":"ABCD-EFGH","verification_uri":"https://example.com/device",
         "expires_in":300}
        """.trimIndent().replace("\n", "").replace(" ", "")

    /** A public client holds no API key, so the transport sends no Authorization header of its own. */
    @Test
    fun `sends no Authorization header by default`() =
        runTest {
            val (c, server) = testClient(responding = profileJson)

            c.sso.getProfile()

            assertNull(server.awaitRequest().headerValue("Authorization"))
        }

    /** The user's access token travels per request, which is how `sso.getProfile` is called. */
    @Test
    fun `a per-request Authorization header reaches the wire`() =
        runTest {
            val (c, server) = testClient(responding = profileJson)

            c.sso.getProfile(requestOptions = RequestOptions(headers = mapOf("Authorization" to "Bearer access_123")))

            assertEquals("Bearer access_123", server.awaitRequest().headerValue("Authorization"))
        }

    @Test
    fun `sends a WorkOS Android user agent ending in the version`() =
        runTest {
            val (c, server) = testClient(responding = profileJson)

            c.sso.getProfile()

            val userAgent = server.awaitRequest().headerValue("User-Agent")
            assertNotNull(userAgent)
            // End-anchored like the data platform's SDK-attribution regexes.
            assertTrue(userAgent.matches(Regex("""WorkOS Android/[^\s]+""")), "unexpected User-Agent: $userAgent")
        }

    @Test
    fun `retries a 500 and then succeeds`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.enqueue(MockResponse().setResponseCode(500).setBody("""{"message":"boom"}"""))
            server.enqueue(MockResponse().setResponseCode(200).setBody(profileJson))

            client(server, maxRetries = 3).sso.getProfile()

            assertEquals(2, server.requestCount)
        }

    @Test
    fun `honors Retry-After on a 429`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.enqueue(
                MockResponse().setResponseCode(429).addHeader("Retry-After", "0").setBody("""{"message":"slow"}"""),
            )
            server.enqueue(MockResponse().setResponseCode(200).setBody(profileJson))

            client(server, maxRetries = 2).sso.getProfile()

            assertEquals(2, server.requestCount)
        }

    @Test
    fun `stops retrying at maxRetries and throws the typed error`() =
        runTest {
            val server = MockWebServer()
            server.start()
            repeat(3) { server.enqueue(MockResponse().setResponseCode(500).setBody("""{"message":"boom"}""")) }

            val error = runCatching { client(server, maxRetries = 2).sso.getProfile() }.exceptionOrNull()

            assertTrue(error is ServerException, "expected ServerException, got $error")
            assertEquals(3, server.requestCount) // 1 initial + 2 retries
        }

    @Test
    fun `does not retry a 400`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.enqueue(MockResponse().setResponseCode(400).setBody("""{"message":"bad"}"""))

            runCatching { client(server, maxRetries = 3).sso.getProfile() }

            assertEquals(1, server.requestCount)
        }

    @Test
    fun `auto-generates an idempotency key for a retryable POST`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.enqueue(MockResponse().setResponseCode(500).setBody("""{"message":"boom"}"""))
            server.enqueue(MockResponse().setResponseCode(200).setBody(deviceJson))

            runCatching { client(server, maxRetries = 1).userManagement.createDevice(clientId = "client_123") }

            val first = server.awaitRequest().headerValue("Idempotency-Key")
            val second = server.awaitRequest().headerValue("Idempotency-Key")
            assertNotNull(first, "a retryable POST must carry an idempotency key")
            // The SAME key on every attempt, or the retry is not idempotent.
            assertEquals(first, second)
        }

    @Test
    fun `does not add an idempotency key when retries are disabled`() =
        runTest {
            val (c, server) = testClient(responding = deviceJson)

            c.userManagement.createDevice(clientId = "client_123")

            assertNull(server.awaitRequest().headerValue("Idempotency-Key"))
        }

    @Test
    fun `caller-supplied idempotency key wins`() =
        runTest {
            val (c, server) = testClient(responding = deviceJson)

            c.userManagement.createDevice(clientId = "client_123", requestOptions = RequestOptions(idempotencyKey = "key_abc"))

            assertEquals("key_abc", server.awaitRequest().headerValue("Idempotency-Key"))
        }

    @Test
    fun `request options override the base url`() =
        runTest {
            val other = MockWebServer()
            other.start()
            other.enqueue(MockResponse().setResponseCode(200).setBody(profileJson))
            val (c, primary) = testClient()

            c.sso.getProfile(
                requestOptions = RequestOptions(baseUrl = other.url("/").toString().trimEnd('/')),
            )

            assertEquals(1, other.requestCount)
            assertEquals(0, primary.requestCount)
        }

    @Test
    fun `translates each status to its typed exception`() =
        runTest {
            val cases =
                listOf(
                    400 to BadRequestException::class,
                    401 to AuthenticationException::class,
                    403 to AuthorizationException::class,
                    404 to NotFoundException::class,
                    409 to ConflictException::class,
                    422 to UnprocessableEntityException::class,
                    429 to RateLimitExceededException::class,
                    503 to ServerException::class,
                )
            for ((status, expected) in cases) {
                val (c, _) = testClientWithStatus(status, """{"message":"nope","code":"some_code"}""")
                val error = runCatching { c.sso.getProfile() }.exceptionOrNull()
                assertEquals(expected, error!!::class, "status $status mapped to the wrong type")
                assertEquals(status, (error as WorkOSException).statusCode)
                assertEquals("nope", error.message)
                assertEquals("some_code", error.code)
            }
        }

    @Test
    fun `request options override maxRetries, beating the client configuration`() =
        runTest {
            val server = MockWebServer()
            server.start()
            repeat(2) { server.enqueue(MockResponse().setResponseCode(500).setBody("""{"message":"boom"}""")) }
            server.enqueue(MockResponse().setResponseCode(200).setBody(profileJson))

            // The client disables retries entirely; only the per-request override can
            // re-enable them, so a successful call here proves the override is read.
            client(server, maxRetries = 0).sso.getProfile(requestOptions = RequestOptions(maxRetries = 2))

            assertEquals(3, server.requestCount) // 1 initial + 2 retries
        }

    @Test
    fun `request options override the timeout`() =
        runTest {
            val server = MockWebServer()
            server.start()
            // Answer far later than the per-request timeout allows.
            server.enqueue(
                MockResponse()
                    .setResponseCode(200)
                    .setBody(profileJson)
                    .setBodyDelay(5, TimeUnit.SECONDS),
            )

            val error =
                runCatching {
                    client(server, maxRetries = 0).sso.getProfile(
                        requestOptions = RequestOptions(timeoutSeconds = 1, maxRetries = 0),
                    )
                }.exceptionOrNull()

            // A timeout is a transport failure, so it must surface as the SDK's own
            // NetworkException rather than leaking OkHttp's InterruptedIOException.
            assertTrue(error is NetworkException, "expected NetworkException, got $error")
        }

    /**
     * A body that dies mid-stream fails inside the read, after the status line and
     * headers have already arrived. It is still a transport failure, so it must
     * surface as NetworkException rather than leaking OkHttp's ProtocolException.
     */
    @Test
    fun `a response cut off mid-body surfaces as NetworkException`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                server.enqueue(
                    MockResponse()
                        .setResponseCode(200)
                        .setBody(profileJson)
                        .setSocketPolicy(SocketPolicy.DISCONNECT_DURING_RESPONSE_BODY),
                )

                val error = runCatching { client(server, maxRetries = 0).sso.getProfile() }.exceptionOrNull()

                assertTrue(error is NetworkException, "expected NetworkException, got $error")
            }
        }

    /** The failed read must not poison the client: the retry gets a fresh, complete response. */
    @Test
    fun `retries a response cut off mid-body and then succeeds`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                server.enqueue(
                    MockResponse()
                        .setResponseCode(200)
                        .setBody(profileJson)
                        .setSocketPolicy(SocketPolicy.DISCONNECT_DURING_RESPONSE_BODY),
                )
                server.enqueue(MockResponse().setResponseCode(200).setBody(profileJson))

                client(server, maxRetries = 1).sso.getProfile()

                assertEquals(2, server.requestCount)
            }
        }

    // --- Transport failure classification -----------------------------------

    /**
     * Nothing listens on the port, so the connect is refused before any request
     * byte goes out: the server never saw the request, and a retry is safe.
     *
     * A refused port records nothing, so the retries cannot be counted at a
     * server. The backoff sleeps are the evidence: `runTest` runs `delay` in
     * virtual time, and two retries sleep for at least 500 + 1000 ms.
     */
    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun `a refused connection surfaces as RequestNotSentException and is retried`() =
        runTest {
            val c =
                WorkOSClient(
                    Configuration(clientId = "client_123", baseUrl = closedPortUrl(), maxRetries = 2),
                )

            val error = runCatching { c.sso.getProfile() }.exceptionOrNull()

            // The subclass must still match an existing `catch (e: NetworkException)`.
            assertTrue(error is NetworkException, "expected a NetworkException, got $error")
            assertTrue(error is RequestNotSentException, "expected RequestNotSentException, got $error")
            assertTrue(currentTime >= 1_500, "expected two backoff delays, virtual time was $currentTime ms")
        }

    /**
     * The server read the request and never answered. It may have processed the
     * request, so this is an outcome-unknown failure. The default policy retries
     * it, as the runtime contract expects for every generated call.
     */
    @Test
    fun `a request with no response surfaces as RequestOutcomeUnknownException and is retried by default`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                repeat(2) { server.enqueue(MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE)) }

                val error =
                    runCatching {
                        client(server, maxRetries = 0).sso.getProfile(
                            requestOptions = RequestOptions(timeoutSeconds = 1, maxRetries = 1),
                        )
                    }.exceptionOrNull()

                assertTrue(error is NetworkException, "expected a NetworkException, got $error")
                assertTrue(error is RequestOutcomeUnknownException, "expected RequestOutcomeUnknownException, got $error")
                assertEquals(2, server.requestCount) // 1 initial + 1 retry
            }
        }

    /**
     * A lost response on the first attempt, then a refused connect on the
     * retry. The first attempt may have been processed, so the call must keep
     * reporting an unknown outcome. A `RequestNotSentException` here would tell
     * the caller a retry is safe when it may run the operation twice.
     *
     * `runBlocking`, not `runTest`: the backoff must take real time, so the
     * server shutdown lands before the retry connects. Every wait is bounded,
     * so a regression fails the test instead of hanging it.
     */
    @Test
    fun `an unknown outcome stays unknown when a later retry is not sent`() =
        runBlocking {
            val server = MockWebServer()
            server.start()
            server.use {
                server.enqueue(MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AFTER_REQUEST))
                val c = client(server, maxRetries = 1)
                val stopper =
                    thread {
                        server.awaitRequest()
                        server.shutdown()
                    }

                val error = runCatching { c.sso.getProfile() }.exceptionOrNull()

                stopper.join(TimeUnit.SECONDS.toMillis(10))
                assertFalse(stopper.isAlive, "the server stopper did not finish in time")
                assertTrue(error is RequestOutcomeUnknownException, "expected RequestOutcomeUnknownException, got $error")
            }
        }

    /**
     * `retryOnUnknownOutcome = false` is the opt-out for a call that the API would
     * run twice on a duplicate. Nothing in the SDK passes it today. The test pins
     * the contract for a caller that needs it.
     */
    @Test
    fun `retryOnUnknownOutcome false throws at once after a lost response`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                // Two, so a wrong retry fails fast at the server instead of
                // blocking on an empty response queue.
                repeat(2) { server.enqueue(MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AFTER_REQUEST)) }

                val error =
                    runCatching {
                        client(server, maxRetries = 2).transport.execute(
                            method = "POST",
                            path = "user_management/authorize/device",
                            query = emptyList(),
                            body = null,
                            retryOnUnknownOutcome = false,
                        )
                    }.exceptionOrNull()

                assertTrue(error is RequestOutcomeUnknownException, "expected RequestOutcomeUnknownException, got $error")
                assertEquals(1, server.requestCount)
            }
        }

    /**
     * `requestId` must come from the `x-request-id` response header.
     *
     * The API sends it only as a header — error bodies never carry `request_id`
     * and no schema in the spec declares it — so reading it from the body left
     * this field permanently null on every WorkOSException. It is the field
     * support asks for first, so an always-null slot is worse than useless.
     */
    @Test
    fun `requestId is captured from the x-request-id response header`() =
        runTest {
            val (client, server) =
                testClientWithStatus(
                    404,
                    """{"message":"not found","code":"entity_not_found"}""",
                    headers = mapOf("x-request-id" to "req_01ABCDEF"),
                )
            server.use {
                val error =
                    runCatching { client.sso.getProfile() }.exceptionOrNull()

                val workosError = error as? WorkOSException
                assertNotNull(workosError, "expected a WorkOSException, got $error")
                assertEquals("req_01ABCDEF", workosError.requestId)
                assertEquals(404, workosError.statusCode)
                assertEquals("entity_not_found", workosError.code)
            }
        }

    /** With no header present, the body is still consulted as a forward-compatible fallback. */
    @Test
    fun `requestId falls back to a request_id field in the body`() =
        runTest {
            val (client, server) =
                testClientWithStatus(404, """{"message":"not found","request_id":"req_from_body"}""")
            server.use {
                val error = runCatching { client.sso.getProfile() }.exceptionOrNull()
                assertEquals("req_from_body", (error as? WorkOSException)?.requestId)
            }
        }

    /** Absent from both, it is null rather than a placeholder. */
    @Test
    fun `requestId is null when the API sends none`() =
        runTest {
            val (client, server) = testClientWithStatus(404, """{"message":"not found"}""")
            server.use {
                val error = runCatching { client.sso.getProfile() }.exceptionOrNull()
                assertNull((error as? WorkOSException)?.requestId)
            }
        }

    // --- App-supplied OkHttpClient -------------------------------------------

    /**
     * The SDK's client is derived from the app's via `newBuilder()`, so an
     * application interceptor the app registered runs on SDK requests too. The
     * header it adds reaching the wire is the proof.
     */
    @Test
    fun `an app-supplied OkHttpClient's interceptors run on SDK requests`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                server.enqueue(MockResponse().setResponseCode(200).setBody(profileJson))
                val appClient =
                    OkHttpClient
                        .Builder()
                        .addInterceptor { chain ->
                            chain.proceed(
                                chain
                                    .request()
                                    .newBuilder()
                                    .header("X-App-Trace", "trace_123")
                                    .build(),
                            )
                        }.build()

                client(server, okHttpClient = appClient).sso.getProfile()

                assertEquals("trace_123", server.awaitRequest().headerValue("X-App-Trace"))
            }
        }

    /**
     * The app's proxy setting carries over as well. The mock server stands in for
     * the proxy: a request sent through an HTTP proxy carries the absolute target
     * URL on its request line, so the line itself shows the SDK went through it.
     */
    @Test
    fun `an app-supplied OkHttpClient's proxy is used for SDK requests`() =
        runTest {
            val proxy = MockWebServer()
            proxy.start()
            proxy.use {
                proxy.enqueue(MockResponse().setResponseCode(200).setBody(profileJson))
                val appClient =
                    OkHttpClient
                        .Builder()
                        .proxy(Proxy(Proxy.Type.HTTP, InetSocketAddress(proxy.hostName, proxy.port)))
                        .build()
                val c =
                    WorkOSClient(
                        Configuration(
                            clientId = "client_123",
                            baseUrl = "http://api.example.invalid",
                            maxRetries = 0,
                            okHttpClient = appClient,
                        ),
                    )

                c.sso.getProfile()

                assertEquals("GET http://api.example.invalid/sso/profile HTTP/1.1", proxy.awaitRequest().requestLine)
            }
        }

    /**
     * `Configuration.timeoutSeconds` is applied on top of the app's client. The
     * app's own call timeout would let this slow response through; only the SDK's
     * shorter one can cut it off.
     */
    @Test
    fun `configuration timeoutSeconds is the call timeout even with an app-supplied OkHttpClient`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                server.enqueue(
                    MockResponse()
                        .setResponseCode(200)
                        .setBody(profileJson)
                        .setBodyDelay(5, TimeUnit.SECONDS),
                )
                val appClient = OkHttpClient.Builder().callTimeout(30, TimeUnit.SECONDS).build()

                val error =
                    runCatching {
                        client(server, maxRetries = 0, timeoutSeconds = 1, okHttpClient = appClient).sso.getProfile()
                    }.exceptionOrNull()

                assertTrue(error is NetworkException, "expected NetworkException, got $error")
            }
        }
}

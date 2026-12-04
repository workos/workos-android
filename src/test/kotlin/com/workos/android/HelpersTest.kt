// @oagen-ignore-file
package com.workos.android

import com.workos.android.helpers.CreatePasswordlessSessionOptions
import com.workos.android.helpers.Pkce
import com.workos.android.helpers.PkceAuthorizationUrlResult
import com.workos.android.helpers.PublicClient
import com.workos.android.helpers.getAuthorizationUrlWithPkce
import com.workos.android.helpers.passwordless
import com.workos.android.helpers.pkce
import com.workos.android.support.awaitRequest
import com.workos.android.support.bodyJson
import com.workos.android.support.closedPortUrl
import com.workos.android.support.headerValue
import com.workos.android.support.pathOnly
import com.workos.android.support.testClient
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.SocketPolicy
import org.junit.jupiter.api.Test
import java.net.URI
import java.security.MessageDigest
import java.util.Base64
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * Behavior tests for the hand-maintained helper layer. Each covers a helper ID from
 * `docs/lang-gen/non-spec-endpoints.md`; existence alone is not coverage.
 */
class HelpersTest {
    // --- H08: PKCE utilities ------------------------------------------------

    @Test
    fun `H08 code verifier respects the RFC 7636 length bounds`() {
        val pkce = Pkce()
        assertEquals(43, pkce.generateCodeVerifier().length)
        assertEquals(128, pkce.generateCodeVerifier(128).length)
        // RFC 7636 §4.1 permits 43..128 only.
        assertFailsWith<IllegalArgumentException> { pkce.generateCodeVerifier(42) }
        assertFailsWith<IllegalArgumentException> { pkce.generateCodeVerifier(129) }
    }

    @Test
    fun `H08 code verifier is url-safe and unpredictable`() {
        val pkce = Pkce()
        val a = pkce.generateCodeVerifier()
        val b = pkce.generateCodeVerifier()
        assertTrue(a != b, "two verifiers must not collide")
        // Unreserved characters only, so it needs no escaping in a query string.
        assertTrue(a.all { it.isLetterOrDigit() || it == '-' || it == '_' }, "not url-safe: $a")
    }

    @Test
    fun `H08 challenge is the base64url SHA-256 of the verifier`() {
        val pkce = Pkce()
        val verifier = pkce.generateCodeVerifier()

        val challenge = pkce.generateCodeChallenge(verifier)

        // Recompute independently rather than trusting the implementation.
        val expected =
            Base64
                .getUrlEncoder()
                .withoutPadding()
                .encodeToString(MessageDigest.getInstance("SHA-256").digest(verifier.toByteArray(Charsets.US_ASCII)))
        assertEquals(expected, challenge)
        // The RFC 7636 §B worked example, as a fixed vector.
        assertEquals(
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            pkce.generateCodeChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
        )
    }

    @Test
    fun `H08 generate returns a matching pair using S256`() {
        val pair = Pkce().generate()
        assertEquals("S256", pair.codeChallengeMethod)
        assertEquals(Pkce().generateCodeChallenge(pair.codeVerifier), pair.codeChallenge)
    }

    @Test
    fun `H08 is reachable from the client`() {
        val (client, _) = testClient()
        assertNotNull(client.pkce.generate().codeVerifier)
    }

    // --- H10: AuthKit PKCE authorization URL --------------------------------

    @Test
    fun `H10 authorization url carries the generated challenge and state`() {
        val (client, _) = testClient()

        val result = client.userManagement.getAuthorizationUrlWithPkce(redirectUri = "app://cb")

        val query = URI(result.url).query
        assertTrue(query.contains("code_challenge_method=S256"), query)
        assertTrue(query.contains("code_challenge="), query)
        // The verifier must NOT be on the wire — only its hash may be.
        assertTrue(!result.url.contains(result.codeVerifier), "verifier leaked into the URL")
        // And the challenge in the URL must derive from the returned verifier.
        assertEquals(Pkce().generateCodeChallenge(result.codeVerifier), result.codeChallenge)
        assertTrue(result.state.isNotEmpty())
    }

    @Test
    fun `H10 state differs per call, so it is usable as CSRF protection`() {
        val (client, _) = testClient()
        val a = client.userManagement.getAuthorizationUrlWithPkce(redirectUri = "app://cb")
        val b = client.userManagement.getAuthorizationUrlWithPkce(redirectUri = "app://cb")
        assertTrue(a.state != b.state, "state must not repeat")
        assertTrue(a.codeVerifier != b.codeVerifier, "verifier must not repeat")
    }

    // --- H19: public client factory -----------------------------------------

    @Test
    fun `H19 public client exposes the pkce surface and carries no api key`() {
        val public = PublicClient.create(clientId = "client_123")

        assertEquals("client_123", public.clientId)
        assertNotNull(public.pkce.generate().codeChallenge)
        // An empty API key is deliberate: a mobile binary cannot hold a secret, so
        // reaching past this facade must fail at the server rather than silently work.
        assertEquals("", public.client.configuration.apiKey)
    }

    @Test
    fun `H19 builds an authorization url with an auto-generated pkce pair`() {
        val public = PublicClient.create(clientId = "client_123")

        val result = public.getAuthorizationUrlWithPkce(redirectUri = "app://cb")

        assertTrue(result.url.contains("code_challenge="))
        assertTrue(result.url.contains("client_id=client_123"), result.url)
    }

    @Test
    fun `H19 the one-argument pkce url entry point stays for compiled callers`() {
        val public = PublicClient.create(clientId = "client_123")
        val method = PublicClient::class.java.getMethod("getAuthorizationUrlWithPkce", String::class.java)

        val result = method.invoke(public, "app://cb") as PkceAuthorizationUrlResult

        assertTrue(result.url.contains("code_challenge="), result.url)
        assertTrue(result.url.contains("state=${result.state}"), result.url)
    }

    @Test
    fun `H19 an empty api key reaches the wire, so the server rejects rather than the client`() =
        runTest {
            // The README claims a stray call past the facade "fails at the server".
            // That is only true if the empty key produces a well-formed request instead
            // of throwing locally — otherwise the developer gets a confusing client error.
            val server = MockWebServer()
            server.start()
            server.enqueue(MockResponse().setResponseCode(401).setBody("""{"message":"Unauthorized"}"""))
            val public = PublicClient.create(clientId = "client_123", baseUrl = server.url("/").toString().trimEnd('/'))

            val error = runCatching { public.authenticateWithCode(code = "c", codeVerifier = "v") }.exceptionOrNull()

            // A server-side 401, not a client-side crash.
            assertTrue(error is AuthenticationException, "expected AuthenticationException, got $error")
            // OkHttp trims the trailing space, so the header is bare "Bearer" — present,
            // well-formed, and carrying no credential. That is the invariant: a request
            // went out with no secret in it, rather than a secret being fabricated.
            val auth = server.awaitRequest().headerValue("Authorization")
            assertEquals("Bearer", auth)
        }

    @Test
    fun `H19 authenticateWithCode sends no client_secret`() =
        runTest {
            val (public, server) = publicClientResponding(AUTHENTICATE_RESPONSE)

            val result = public.authenticateWithCode(code = "code_123", codeVerifier = "verifier_123")

            val request = server.awaitRequest()
            assertEquals("POST", request.method)
            assertEquals("/user_management/authenticate", request.pathOnly())
            val body = request.bodyJson()
            assertEquals(setOf("grant_type", "client_id", "code", "code_verifier"), body.keys)
            assertEquals("authorization_code", body["grant_type"]?.jsonPrimitive?.content)
            assertEquals("client_123", body["client_id"]?.jsonPrimitive?.content)
            assertEquals("code_123", body["code"]?.jsonPrimitive?.content)
            assertEquals("verifier_123", body["code_verifier"]?.jsonPrimitive?.content)
            assertEquals("access_123", result.accessToken)
        }

    @Test
    fun `H19 authenticateWithRefreshToken sends no client_secret`() =
        runTest {
            val (public, server) = publicClientResponding(AUTHENTICATE_RESPONSE)

            val result = public.authenticateWithRefreshToken(refreshToken = "refresh_123", organizationId = "org_123")

            val request = server.awaitRequest()
            assertEquals("POST", request.method)
            assertEquals("/user_management/authenticate", request.pathOnly())
            val body = request.bodyJson()
            assertEquals(setOf("grant_type", "client_id", "refresh_token", "organization_id"), body.keys)
            assertEquals("refresh_token", body["grant_type"]?.jsonPrimitive?.content)
            assertEquals("client_123", body["client_id"]?.jsonPrimitive?.content)
            assertEquals("refresh_123", body["refresh_token"]?.jsonPrimitive?.content)
            assertEquals("org_123", body["organization_id"]?.jsonPrimitive?.content)
            assertEquals("refresh_456", result.refreshToken)
        }

    @Test
    fun `H19 authenticateWithRefreshToken omits organization_id when absent`() =
        runTest {
            val (public, server) = publicClientResponding(AUTHENTICATE_RESPONSE)

            public.authenticateWithRefreshToken(refreshToken = "refresh_123")

            val body = server.awaitRequest().bodyJson()
            assertEquals(setOf("grant_type", "client_id", "refresh_token"), body.keys)
        }

    @Test
    fun `H19 create maps its settings onto the configuration`() {
        val appClient = OkHttpClient.Builder().build()

        val public =
            PublicClient.create(
                clientId = "client_123",
                baseUrl = "https://api.example.test",
                timeoutSeconds = 5,
                maxRetries = 1,
                okHttpClient = appClient,
            )

        val configuration = public.client.configuration
        assertEquals("", configuration.apiKey)
        assertEquals("client_123", configuration.clientId)
        assertEquals("https://api.example.test", configuration.baseUrl)
        assertEquals(5L, configuration.timeoutSeconds)
        assertEquals(1, configuration.maxRetries)
        assertSame(appClient, configuration.okHttpClient)
    }

    @Test
    fun `H19 create from a configuration keeps that configuration`() {
        val configuration = Configuration(apiKey = "", clientId = "client_123", maxRetries = 0)

        val public = PublicClient.create(configuration)

        assertSame(configuration, public.client.configuration)
        assertEquals("client_123", public.clientId)
    }

    @Test
    fun `H19 create from a configuration rejects an api key`() {
        // A public client must never carry an API key: an APK is extractable.
        assertFailsWith<IllegalArgumentException> {
            PublicClient.create(Configuration(apiKey = "sk_test_123", clientId = "client_123"))
        }
    }

    @Test
    fun `H19 create from a configuration requires a client id`() {
        assertFailsWith<IllegalArgumentException> {
            PublicClient.create(Configuration(apiKey = ""))
        }
    }

    @Test
    fun `H19 authenticateWithCode passes request options through`() =
        runTest {
            val (public, server) = publicClientResponding(AUTHENTICATE_RESPONSE)
            server.use {
                public.authenticateWithCode(
                    code = "code_123",
                    codeVerifier = "verifier_123",
                    options = RequestOptions(headers = mapOf("X-App-Trace" to "trace_123")),
                )

                assertEquals("trace_123", server.awaitRequest().headerValue("X-App-Trace"))
            }
        }

    @Test
    fun `H19 authenticateWithRefreshToken passes request options through`() =
        runTest {
            val (public, server) = publicClientResponding(AUTHENTICATE_RESPONSE)
            server.use {
                public.authenticateWithRefreshToken(
                    refreshToken = "refresh_123",
                    options = RequestOptions(headers = mapOf("X-App-Trace" to "trace_123")),
                )

                assertEquals("trace_123", server.awaitRequest().headerValue("X-App-Trace"))
            }
        }

    @Test
    fun `H19 authenticateWithRefreshToken honors maxRetries from request options`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                server.enqueue(MockResponse().setResponseCode(503).setBody("""{"message":"unavailable"}"""))
                // The factory default allows retries; only the per-request override can
                // turn them off, so a single request proves the option reached the transport.
                val public =
                    PublicClient.create(
                        clientId = "client_123",
                        baseUrl = server.url("/").toString().trimEnd('/'),
                        timeoutSeconds = 2,
                    )

                val error =
                    runCatching {
                        public.authenticateWithRefreshToken(
                            refreshToken = "refresh_123",
                            options = RequestOptions(maxRetries = 0),
                        )
                    }.exceptionOrNull()

                assertTrue(error is ServerException, "expected ServerException, got $error")
                assertEquals(1, server.requestCount)
            }
        }

    private fun publicClientResponding(body: String): Pair<PublicClient, MockWebServer> {
        val server = MockWebServer()
        server.start()
        server.enqueue(MockResponse().setResponseCode(200).setBody(body))
        return publicClientFor(server) to server
    }

    private fun publicClientFor(server: MockWebServer): PublicClient = PublicClient.create(clientId = "client_123", baseUrl = server.url("/").toString().trimEnd('/'))

    // --- H19: refresh exchange retry policy ---------------------------------

    /**
     * The API rotates the refresh token on the first attempt it processes, but
     * keeps the previous token usable until the new one is used, plus a grace
     * period. A retry that sends the same token again gets the current pair
     * back. So the exchange keeps the transport's default retry policy.
     *
     * The server reads the request and closes the connection with no response.
     * That is the fast way to the same failure as a read timeout: the request
     * reached the server and nothing came back. A real timeout needs a short
     * `timeoutSeconds`, which PublicClient does not expose.
     */
    @Test
    fun `H19 refresh exchange retries the same token when the outcome is unknown`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                server.enqueue(MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AFTER_REQUEST))
                server.enqueue(MockResponse().setResponseCode(200).setBody(AUTHENTICATE_RESPONSE))

                val result = publicClientFor(server).authenticateWithRefreshToken(refreshToken = "refresh_123")

                assertEquals("refresh_456", result.refreshToken)
                assertEquals(2, server.requestCount)
                repeat(2) {
                    val sent =
                        server
                            .awaitRequest()
                            .bodyJson()["refresh_token"]
                            ?.jsonPrimitive
                            ?.content
                    assertEquals("refresh_123", sent, "every attempt must carry the same refresh token")
                }
            }
        }

    /**
     * The API answers rotation lock contention with a 429 and no `Retry-After`,
     * and relies on the SDK backoff. That retry is safe: the server rejected the
     * attempt without a token rotation. It must survive the outcome-unknown rule.
     */
    @Test
    fun `H19 refresh exchange retries a 429 and then succeeds`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                server.enqueue(
                    MockResponse()
                        .setResponseCode(429)
                        .setBody(
                            """{"error":"too_many_requests","error_description":"Could not process refresh token. Please retry."}""",
                        ),
                )
                server.enqueue(MockResponse().setResponseCode(200).setBody(AUTHENTICATE_RESPONSE))

                val result = publicClientFor(server).authenticateWithRefreshToken(refreshToken = "refresh_123")

                assertEquals("refresh_456", result.refreshToken)
                assertEquals(2, server.requestCount)
            }
        }

    /**
     * A refused connect means the server never saw the token, so the exchange
     * retries it as before. The default `maxRetries` is 3, and `runTest` runs the
     * backoff in virtual time: three retries sleep for at least 500 + 1000 + 2000 ms.
     */
    @OptIn(ExperimentalCoroutinesApi::class)
    @Test
    fun `H19 refresh exchange retries a refused connection`() =
        runTest {
            val public = PublicClient.create(clientId = "client_123", baseUrl = closedPortUrl())

            val error = runCatching { public.authenticateWithRefreshToken(refreshToken = "refresh_123") }.exceptionOrNull()

            assertTrue(error is RequestNotSentException, "expected RequestNotSentException, got $error")
            assertTrue(currentTime >= 3_500, "expected three backoff delays, virtual time was $currentTime ms")
        }

    /**
     * The documented sign-out signal. The API answers a reused or revoked refresh
     * token with a 400 and the OAuth error `invalid_grant`. The transport surfaces
     * it as a BadRequestException whose `code` carries the OAuth error, with no
     * retry: the token is gone.
     */
    @Test
    fun `H19 refresh exchange surfaces invalid_grant as a BadRequestException with the code`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                server.enqueue(
                    MockResponse()
                        .setResponseCode(400)
                        .setBody("""{"error":"invalid_grant","error_description":"Refresh token already exchanged."}"""),
                )

                val error =
                    runCatching { publicClientFor(server).authenticateWithRefreshToken(refreshToken = "refresh_123") }
                        .exceptionOrNull()

                val bad = error as? BadRequestException
                assertNotNull(bad, "expected BadRequestException, got $error")
                assertEquals("invalid_grant", bad.code)
                assertEquals("Refresh token already exchanged.", bad.message)
                assertEquals(1, server.requestCount)
            }
        }

    // --- Passwordless --------------------------------------------------------

    @Test
    fun `passwordless createSession posts the documented wire shape`() =
        runTest {
            val (client, server) =
                testClient(
                    responding =
                        """
                        {"id":"pwl_1","email":"a@b.com","expires_at":"2026-01-01T00:00:00Z",
                        "link":"https://auth.workos.com/x","object":"passwordless_session"}
                        """.trimIndent()
                            .replace("\n", "")
                            .replace("  ", ""),
                )

            val session =
                client.passwordless.createSession(
                    CreatePasswordlessSessionOptions(email = "a@b.com", redirectUri = "https://app/cb"),
                )

            val request = server.awaitRequest()
            assertEquals("POST", request.method)
            assertEquals("/passwordless/sessions", request.pathOnly())
            val body = request.bodyJson()
            assertEquals("a@b.com", body["email"]?.jsonPrimitive?.content)
            // `type` defaults to MagicLink, matching workos-kotlin's wire shape.
            assertEquals("MagicLink", body["type"]?.jsonPrimitive?.content)
            assertEquals("https://app/cb", body["redirect_uri"]?.jsonPrimitive?.content)
            assertEquals("pwl_1", session.id)
            assertEquals("https://auth.workos.com/x", session.link)
        }

    @Test
    fun `passwordless createSession omits absent optionals rather than sending null`() =
        runTest {
            val (client, server) =
                testClient(
                    responding = """{"id":"pwl_1","email":"a@b.com","expires_at":"t","link":"l"}""",
                )

            client.passwordless.createSession(CreatePasswordlessSessionOptions(email = "a@b.com"))

            val body = server.awaitRequest().bodyJson()
            assertTrue(!body.containsKey("redirect_uri"), "absent optional must be omitted, not null")
            assertTrue(!body.containsKey("state"))
            assertTrue(!body.containsKey("expires_in"))
        }

    @Test
    fun `passwordless sendSession percent-encodes the session id in the path`() =
        runTest {
            val (client, server) = testClient(responding = """{"success":true}""")

            val response = client.passwordless.sendSession("pwl/../evil")

            val request = server.awaitRequest()
            assertEquals("POST", request.method)
            // The threat is dot-segment removal, which needs `/../` — encoding the
            // SLASHES is what defeats it. Bare dots inside a single segment are inert,
            // so the id staying one segment is the invariant that matters.
            assertTrue(!request.pathOnly().contains("/../"), request.pathOnly())
            assertEquals(
                listOf("", "passwordless", "sessions", "pwl%2F..%2Fevil", "send"),
                request.pathOnly().split("/"),
                "the id must occupy exactly one path segment",
            )
            assertEquals("/passwordless/sessions/pwl%2F..%2Fevil/send", request.pathOnly())
            assertEquals(true, response.success)
        }
}

private const val AUTHENTICATE_RESPONSE =
    """{"user":{"object":"user","id":"user_123","email":"a@b.com","email_verified":true,"metadata":{},""" +
        """"created_at":"2026-01-15T12:00:00.000Z","updated_at":"2026-01-15T12:00:00.000Z"},""" +
        """"access_token":"access_123","refresh_token":"refresh_456"}"""

// @oagen-ignore-file
package com.workos.android

import com.workos.android.helpers.InMemorySessionStore
import com.workos.android.helpers.PublicClient
import com.workos.android.helpers.RefreshOutcome
import com.workos.android.helpers.SessionManager
import com.workos.android.helpers.SessionManagerException
import com.workos.android.helpers.SessionState
import com.workos.android.helpers.SessionStore
import com.workos.android.helpers.SessionTokens
import com.workos.android.internal.workosJson
import com.workos.android.support.awaitRequest
import com.workos.android.support.bodyJson
import com.workos.android.support.closedPortUrl
import com.workos.android.support.pathOnly
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.withContext
import kotlinx.coroutines.yield
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.jupiter.api.Test
import java.util.Base64
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/**
 * Behavior tests for [SessionManager]: the store contract, expiry, single-flight
 * refresh, and the one rule that signs the user out.
 */
class SessionManagerTest {
    /** A fixed "now", so `exp` claims are deterministic. */
    private val now = 1_700_000_000L

    private fun manager(
        client: PublicClient,
        store: SessionStore = InMemorySessionStore(),
    ): SessionManager = SessionManager(client = client, store = store, refreshLeewaySeconds = 30, now = { now })

    private fun clientFor(server: MockWebServer): PublicClient = PublicClient.create(clientId = "client_123", baseUrl = server.url("/").toString().trimEnd('/'), maxRetries = 0)

    private fun tokens(
        accessToken: String,
        refreshToken: String = "refresh_old",
    ): SessionTokens = SessionTokens(accessToken = accessToken, refreshToken = refreshToken)

    private suspend fun SessionStore.saveTokens(t: SessionTokens) = save(workosJson.encodeToString(SessionTokens.serializer(), t))

    // --- restore -------------------------------------------------------------

    @Test
    fun `restore with an empty store publishes SignedOut`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val m = manager(clientFor(server))
                assertEquals(SessionState.Unknown, m.state.value)

                assertEquals(SessionState.SignedOut, m.restore())

                assertEquals(SessionState.SignedOut, m.state.value)
                assertEquals(0, server.requestCount)
            }
        }

    @Test
    fun `restore with stored tokens publishes SignedIn`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val store = InMemorySessionStore()
                val stored = tokens(accessToken = jwt(exp = now + 3600))
                store.saveTokens(stored)
                val m = manager(clientFor(server), store)

                val state = m.restore()

                assertEquals(SessionState.SignedIn(stored), state)
                assertEquals(SessionState.SignedIn(stored), m.state.value)
            }
        }

    @Test
    fun `restore with a value that does not decode clears it and publishes SignedOut`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val store = InMemorySessionStore()
                store.save("not json")
                val m = manager(clientFor(server), store)

                assertEquals(SessionState.SignedOut, m.restore())

                assertNull(store.load())
            }
        }

    @Test
    fun `a failed store read signs nobody out and the next call reads again`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val stored = tokens(accessToken = jwt(exp = now + 3600))
                val inner = InMemorySessionStore()
                inner.saveTokens(stored)
                val m = manager(clientFor(server), FailingLoadStore(inner, failures = 2))

                assertFailsWith<java.io.IOException> { m.restore() }
                assertEquals(SessionState.Unknown, m.state.value)
                assertFailsWith<java.io.IOException> { m.accessToken() }
                assertEquals(SessionState.Unknown, m.state.value)

                // The store answers again: the session is still there.
                assertEquals(stored.accessToken, m.accessToken())
                assertEquals(SessionState.SignedIn(stored), m.state.value)
                assertNotNull(inner.load())
                assertEquals(0, server.requestCount)
            }
        }

    // --- signIn ---------------------------------------------------------------

    @Test
    fun `signIn stores the tokens before it publishes them`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                lateinit var m: SessionManager
                val store =
                    RecordingStore { saved ->
                        // The store must hold the tokens before any observer sees them.
                        val published = m.state.value
                        assertFalse(
                            published is SessionState.SignedIn && published.tokens.accessToken == "access_new",
                            "state was published before the store was written",
                        )
                        assertTrue(saved.contains("access_new"))
                    }
                m = manager(clientFor(server), store)
                val response =
                    workosJson.decodeFromString(
                        com.workos.android.models.AuthenticateResponse
                            .serializer(),
                        authenticateResponse("access_new", "refresh_new"),
                    )

                val tokens = m.signIn(response)

                assertEquals("access_new", tokens.accessToken)
                assertEquals("refresh_new", tokens.refreshToken)
                assertEquals("user_123", tokens.user?.id)
                assertEquals(SessionState.SignedIn(tokens), m.state.value)
                assertEquals(tokens, workosJson.decodeFromString(SessionTokens.serializer(), assertNotNull(store.load())))
            }
        }

    // --- accessToken -----------------------------------------------------------

    @Test
    fun `accessToken returns the stored token while it is valid and makes no request`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val store = InMemorySessionStore()
                val valid = jwt(exp = now + 3600)
                store.saveTokens(tokens(accessToken = valid))
                val m = manager(clientFor(server), store)

                assertEquals(valid, m.accessToken())

                assertEquals(0, server.requestCount)
            }
        }

    @Test
    fun `accessToken refreshes an expired token once, stores the new pair, and returns the new token`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val store = InMemorySessionStore()
                store.saveTokens(tokens(accessToken = jwt(exp = now - 1), refreshToken = "refresh_old"))
                val fresh = jwt(exp = now + 3600)
                server.enqueue(MockResponse().setResponseCode(200).setBody(authenticateResponse(fresh, "refresh_new")))
                val m = manager(clientFor(server), store)

                assertEquals(fresh, m.accessToken())

                assertEquals(1, server.requestCount)
                val request = server.awaitRequest()
                assertEquals("/user_management/authenticate", request.pathOnly())
                val body = request.bodyJson()
                assertEquals("refresh_token", body["grant_type"]?.jsonPrimitive?.content)
                assertEquals("refresh_old", body["refresh_token"]?.jsonPrimitive?.content)
                assertEquals("client_123", body["client_id"]?.jsonPrimitive?.content)
                assertFalse(body.containsKey("client_secret"), "a public client must not send client_secret")
                val stored = workosJson.decodeFromString(SessionTokens.serializer(), assertNotNull(store.load()))
                assertEquals(fresh, stored.accessToken)
                assertEquals("refresh_new", stored.refreshToken)
                assertEquals(SessionState.SignedIn(stored), m.state.value)
            }
        }

    @Test
    fun `accessToken treats a token inside the leeway as expired`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val store = InMemorySessionStore()
                store.saveTokens(tokens(accessToken = jwt(exp = now + 10)))
                val fresh = jwt(exp = now + 3600)
                server.enqueue(MockResponse().setResponseCode(200).setBody(authenticateResponse(fresh, "refresh_new")))

                assertEquals(fresh, manager(clientFor(server), store).accessToken())

                assertEquals(1, server.requestCount)
            }
        }

    @Test
    fun `accessToken treats a token that does not parse as expired`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val store = InMemorySessionStore()
                store.saveTokens(tokens(accessToken = "opaque"))
                val fresh = jwt(exp = now + 3600)
                server.enqueue(MockResponse().setResponseCode(200).setBody(authenticateResponse(fresh, "refresh_new")))

                assertEquals(fresh, manager(clientFor(server), store).accessToken())

                assertEquals(1, server.requestCount)
            }
        }

    @Test
    fun `accessToken treats a token whose exp claim is not a number as expired`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val store = InMemorySessionStore()
                // `exp` is an object: a safe read must count it as expired, not throw.
                store.saveTokens(tokens(accessToken = jwt(rawExp = """{"at":${now + 3600}}""")))
                val fresh = jwt(exp = now + 3600)
                server.enqueue(MockResponse().setResponseCode(200).setBody(authenticateResponse(fresh, "refresh_new")))

                assertEquals(fresh, manager(clientFor(server), store).accessToken())

                assertEquals(1, server.requestCount)
            }
        }

    @Test
    fun `concurrent accessToken calls share one refresh`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val store = InMemorySessionStore()
                store.saveTokens(tokens(accessToken = jwt(exp = now - 1)))
                val fresh = jwt(exp = now + 3600)
                // One response only: a second request would block on an empty queue
                // and fail the test by timing out.
                server.enqueue(MockResponse().setResponseCode(200).setBody(authenticateResponse(fresh, "refresh_new")))
                val m = manager(clientFor(server), store)

                val results = listOf(async { m.accessToken() }, async { m.accessToken() }, async { m.accessToken() }).awaitAll()

                assertEquals(listOf(fresh, fresh, fresh), results)
                assertEquals(1, server.requestCount)
            }
        }

    @Test
    fun `accessToken restores the stored session when restore was not called`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val store = InMemorySessionStore()
                val valid = jwt(exp = now + 3600)
                store.saveTokens(tokens(accessToken = valid))
                val m = manager(clientFor(server), store)
                assertEquals(SessionState.Unknown, m.state.value)

                assertEquals(valid, m.accessToken())

                assertEquals(SessionState.SignedIn(tokens(accessToken = valid)), m.state.value)
                assertEquals(0, server.requestCount)
            }
        }

    @Test
    fun `accessToken returns null when signed out`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                assertNull(manager(clientFor(server)).accessToken())
                assertEquals(0, server.requestCount)
            }
        }

    // --- refresh policy --------------------------------------------------------

    @Test
    fun `refresh on invalid_grant clears the store, publishes SignedOut, and accessToken then returns null`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val store = InMemorySessionStore()
                store.saveTokens(tokens(accessToken = jwt(exp = now - 1)))
                server.enqueue(
                    MockResponse()
                        .setResponseCode(400)
                        .setBody("""{"error":"invalid_grant","error_description":"Refresh token already exchanged."}"""),
                )
                val m = manager(clientFor(server), store)

                val outcome = m.refresh()

                val signedOut = assertIs<RefreshOutcome.SignedOut>(outcome)
                assertEquals("invalid_grant", signedOut.cause.code)
                assertNull(store.load())
                assertEquals(SessionState.SignedOut, m.state.value)
                assertNull(m.accessToken())
                assertEquals(1, server.requestCount)
            }
        }

    @Test
    fun `refresh on a refused connect keeps the session and accessToken throws`() =
        runTest {
            val store = InMemorySessionStore()
            val stale = tokens(accessToken = jwt(exp = now - 1))
            store.saveTokens(stale)
            val client = PublicClient.create(clientId = "client_123", baseUrl = closedPortUrl(), maxRetries = 0)
            val m = manager(client, store)

            val outcome = m.refresh()

            val kept = assertIs<RefreshOutcome.Kept>(outcome)
            assertIs<NetworkException>(kept.cause)
            assertEquals(stale, kept.tokens)
            assertEquals(stale, workosJson.decodeFromString(SessionTokens.serializer(), assertNotNull(store.load())))
            assertEquals(SessionState.SignedIn(stale), m.state.value)
            val thrown = assertFailsWith<WorkOSException> { m.accessToken() }
            assertIs<NetworkException>(thrown)
            assertEquals(SessionState.SignedIn(stale), m.state.value)
        }

    @Test
    fun `refresh on a 503 keeps the session`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val store = InMemorySessionStore()
                val stale = tokens(accessToken = jwt(exp = now - 1))
                store.saveTokens(stale)
                server.enqueue(MockResponse().setResponseCode(503).setBody("""{"message":"unavailable"}"""))
                val m = manager(clientFor(server), store)

                val outcome = m.refresh()

                val kept = assertIs<RefreshOutcome.Kept>(outcome)
                assertIs<ServerException>(kept.cause)
                assertEquals(SessionState.SignedIn(stale), m.state.value)
                assertEquals(stale, workosJson.decodeFromString(SessionTokens.serializer(), assertNotNull(store.load())))
            }
        }

    @Test
    fun `refresh on any other 400 keeps the session`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val store = InMemorySessionStore()
                val stale = tokens(accessToken = jwt(exp = now - 1))
                store.saveTokens(stale)
                server.enqueue(MockResponse().setResponseCode(400).setBody("""{"error":"invalid_request","error_description":"bad"}"""))
                val m = manager(clientFor(server), store)

                val kept = assertIs<RefreshOutcome.Kept>(m.refresh())

                assertEquals("invalid_request", kept.cause.code)
                assertEquals(SessionState.SignedIn(stale), m.state.value)
            }
        }

    @Test
    fun `refresh sends the org_id claim as organization_id`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val store = InMemorySessionStore()
                store.saveTokens(tokens(accessToken = jwt(exp = now + 3600, orgId = "org_123")))
                server.enqueue(MockResponse().setResponseCode(200).setBody(authenticateResponse(jwt(exp = now + 7200), "refresh_new")))
                val m = manager(clientFor(server), store)

                assertIs<RefreshOutcome.Refreshed>(m.refresh())

                assertEquals(
                    "org_123",
                    server
                        .awaitRequest()
                        .bodyJson()["organization_id"]
                        ?.jsonPrimitive
                        ?.content,
                )
            }
        }

    @Test
    fun `refresh omits organization_id when the token has no org_id claim`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val store = InMemorySessionStore()
                store.saveTokens(tokens(accessToken = jwt(exp = now + 3600)))
                server.enqueue(MockResponse().setResponseCode(200).setBody(authenticateResponse(jwt(exp = now + 7200), "refresh_new")))
                val m = manager(clientFor(server), store)

                assertIs<RefreshOutcome.Refreshed>(m.refresh())

                assertFalse(server.awaitRequest().bodyJson().containsKey("organization_id"))
            }
        }

    @Test
    fun `refresh without a session throws NotSignedIn`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                assertFailsWith<SessionManagerException.NotSignedIn> { manager(clientFor(server)).refresh() }
                assertEquals(0, server.requestCount)
            }
        }

    @Test
    fun `a store failure propagates as it is and publishes nothing`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val stale = tokens(accessToken = jwt(exp = now - 1))
                val store = FailingSaveStore(workosJson.encodeToString(SessionTokens.serializer(), stale))
                server.enqueue(MockResponse().setResponseCode(200).setBody(authenticateResponse(jwt(exp = now + 3600), "refresh_new")))
                val m = manager(clientFor(server), store)

                assertFailsWith<java.io.IOException> { m.refresh() }

                // The API answered, but the store did not take the new pair, so the
                // old one stays published and nothing claims the lost tokens.
                assertEquals(SessionState.SignedIn(stale), m.state.value)
            }
        }

    // --- races -------------------------------------------------------------------

    /**
     * Hold the response for [delayMillis] so the test can act while the refresh is in
     * flight. OkHttp waits on its own thread, so real time is fine under `runTest`.
     */
    private fun heldResponse(
        body: String,
        code: Int = 200,
        delayMillis: Long = 500,
    ): MockResponse = MockResponse().setResponseCode(code).setBody(body).setHeadersDelay(delayMillis, TimeUnit.MILLISECONDS)

    private fun secondAccount(accessToken: String): com.workos.android.models.AuthenticateResponse =
        workosJson.decodeFromString(
            com.workos.android.models.AuthenticateResponse
                .serializer(),
            authenticateResponse(accessToken, "refresh_second"),
        )

    @Test
    fun `signOut during a refresh wins and the refresh is superseded`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val store = InMemorySessionStore()
                store.saveTokens(tokens(accessToken = jwt(exp = now - 1)))
                server.enqueue(heldResponse(authenticateResponse(jwt(exp = now + 3600), "refresh_new")))
                val m = manager(clientFor(server), store)
                val refresh = async { m.refresh() }
                yield()
                server.awaitRequest()

                m.signOut()

                assertEquals(RefreshOutcome.Superseded, refresh.await())
                assertEquals(SessionState.SignedOut, m.state.value)
                assertNull(store.load())
                assertNull(m.accessToken())
                assertEquals(1, server.requestCount)
            }
        }

    @Test
    fun `signIn with a second account during a refresh wins and the refresh is superseded`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val store = InMemorySessionStore()
                store.saveTokens(tokens(accessToken = jwt(exp = now - 1)))
                server.enqueue(heldResponse(authenticateResponse(jwt(exp = now + 3600), "refresh_new")))
                val m = manager(clientFor(server), store)
                val refresh = async { m.refresh() }
                yield()
                server.awaitRequest()
                val second = jwt(exp = now + 7200)

                val secondTokens = m.signIn(secondAccount(second))

                assertEquals(RefreshOutcome.Superseded, refresh.await())
                assertEquals(SessionState.SignedIn(secondTokens), m.state.value)
                assertEquals(secondTokens, workosJson.decodeFromString(SessionTokens.serializer(), assertNotNull(store.load())))
                assertEquals(second, m.accessToken())
                assertEquals(1, server.requestCount)
            }
        }

    @Test
    fun `an invalid_grant that lands after a new signIn does not clear the new session`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val store = InMemorySessionStore()
                store.saveTokens(tokens(accessToken = jwt(exp = now - 1)))
                val invalidGrant = """{"error":"invalid_grant","error_description":"Refresh token already exchanged."}"""
                server.enqueue(heldResponse(invalidGrant, code = 400))
                val m = manager(clientFor(server), store)
                val refresh = async { m.refresh() }
                yield()
                server.awaitRequest()
                val second = jwt(exp = now + 7200)

                val secondTokens = m.signIn(secondAccount(second))

                assertEquals(RefreshOutcome.Superseded, refresh.await())
                assertEquals(SessionState.SignedIn(secondTokens), m.state.value)
                assertEquals(secondTokens, workosJson.decodeFromString(SessionTokens.serializer(), assertNotNull(store.load())))
            }
        }

    @Test
    fun `concurrent accessToken calls share one failed refresh and a later call starts a new one`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val store = InMemorySessionStore()
                val stale = tokens(accessToken = jwt(exp = now - 1))
                store.saveTokens(stale)
                server.enqueue(heldResponse("""{"message":"unavailable"}""", code = 503, delayMillis = 300))
                val m = manager(clientFor(server), store)

                val failures =
                    listOf(
                        async { runCatching { m.accessToken() }.exceptionOrNull() },
                        async { runCatching { m.accessToken() }.exceptionOrNull() },
                        async { runCatching { m.accessToken() }.exceptionOrNull() },
                    ).awaitAll()

                assertEquals(1, server.requestCount)
                val first = assertIs<ServerException>(failures[0])
                assertSame(first, failures[1])
                assertSame(first, failures[2])
                assertEquals(stale, workosJson.decodeFromString(SessionTokens.serializer(), assertNotNull(store.load())))
                assertEquals(SessionState.SignedIn(stale), m.state.value)

                // The failed refresh is over, so the next caller starts a new one.
                val fresh = jwt(exp = now + 3600)
                server.enqueue(MockResponse().setResponseCode(200).setBody(authenticateResponse(fresh, "refresh_new")))
                assertEquals(fresh, m.accessToken())
                assertEquals(2, server.requestCount)
            }
        }

    @Test
    fun `two first-use accessToken calls on a slow store share one restore and one refresh`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val backing = InMemorySessionStore()
                backing.saveTokens(tokens(accessToken = jwt(exp = now - 1)))
                val store = SlowLoadStore(backing, loadDelayMillis = 100)
                val fresh = jwt(exp = now + 3600)
                server.enqueue(MockResponse().setResponseCode(200).setBody(authenticateResponse(fresh, "refresh_new")))
                val m = manager(clientFor(server), store)

                val results = listOf(async { m.accessToken() }, async { m.accessToken() }).awaitAll()

                assertEquals(listOf(fresh, fresh), results)
                assertEquals(1, server.requestCount)
                assertEquals(fresh, workosJson.decodeFromString(SessionTokens.serializer(), assertNotNull(store.load())).accessToken)
            }
        }

    @Test
    fun `a restore that completes after a signIn with another account does not overwrite it`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val backing = InMemorySessionStore()
                backing.saveTokens(tokens(accessToken = jwt(exp = now + 3600), refreshToken = "refresh_first"))
                val store = SlowLoadStore(backing, loadDelayMillis = 100)
                val m = manager(clientFor(server), store)
                val restore = async { m.restore() }
                yield()
                val second = jwt(exp = now + 7200)

                val secondTokens = m.signIn(secondAccount(second))

                assertEquals(SessionState.SignedIn(secondTokens), restore.await())
                assertEquals(SessionState.SignedIn(secondTokens), m.state.value)
                assertEquals(secondTokens, workosJson.decodeFromString(SessionTokens.serializer(), assertNotNull(store.load())))
                assertEquals(0, server.requestCount)
            }
        }

    /** Wait for the next request without blocking the test dispatcher, so a leader can keep running. */
    private suspend fun MockWebServer.awaitRequestOffThread() = withContext(Dispatchers.IO) { awaitRequest() }

    @Test
    fun `accessToken throws SessionChanged after two changes when the standing token is expired`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val store = InMemorySessionStore()
                store.saveTokens(tokens(accessToken = jwt(exp = now - 1)))
                server.enqueue(heldResponse(authenticateResponse(jwt(exp = now + 3600), "refresh_new")))
                server.enqueue(heldResponse(authenticateResponse(jwt(exp = now + 3600), "refresh_new")))
                val m = manager(clientFor(server), store)
                // runCatching inside the child: a throw there would also fail the test scope.
                val token = async { runCatching { m.accessToken() } }
                yield()
                server.awaitRequestOffThread()
                m.signIn(secondAccount(jwt(exp = now - 1)))
                server.awaitRequestOffThread()
                val third = m.signIn(secondAccount(jwt(exp = now - 1)))

                assertIs<SessionManagerException.SessionChanged>(token.await().exceptionOrNull())

                assertEquals(2, server.requestCount)
                assertEquals(SessionState.SignedIn(third), m.state.value)
            }
        }

    @Test
    fun `accessToken returns the standing token after two changes when it is valid`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val store = InMemorySessionStore()
                store.saveTokens(tokens(accessToken = jwt(exp = now - 1)))
                server.enqueue(heldResponse(authenticateResponse(jwt(exp = now + 3600), "refresh_new")))
                server.enqueue(heldResponse(authenticateResponse(jwt(exp = now + 3600), "refresh_new")))
                val m = manager(clientFor(server), store)
                val token = async { m.accessToken() }
                yield()
                server.awaitRequestOffThread()
                m.signIn(secondAccount(jwt(exp = now - 1)))
                server.awaitRequestOffThread()
                val valid = jwt(exp = now + 7200)
                m.signIn(secondAccount(valid))

                assertEquals(valid, token.await())

                assertEquals(2, server.requestCount)
            }
        }

    @Test
    fun `callers that shared a superseded refresh perform or share one more refresh`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val store = InMemorySessionStore()
                store.saveTokens(tokens(accessToken = jwt(exp = now - 1)))
                server.enqueue(heldResponse(authenticateResponse(jwt(exp = now + 3600), "refresh_new")))
                val fresh = jwt(exp = now + 7200)
                server.enqueue(MockResponse().setResponseCode(200).setBody(authenticateResponse(fresh, "refresh_newer")))
                val m = manager(clientFor(server), store)
                val callers = List(3) { async { runCatching { m.accessToken() } } }
                yield()
                server.awaitRequestOffThread()

                m.signIn(secondAccount(jwt(exp = now - 1)))

                val results = callers.awaitAll()
                assertEquals(listOf(fresh, fresh, fresh), results.map { it.getOrThrow() })
                assertEquals(2, server.requestCount)
            }
        }

    @Test
    fun `a signOut whose caller is cancelled during the store write still publishes SignedOut`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val backing = InMemorySessionStore()
                backing.saveTokens(tokens(accessToken = jwt(exp = now + 3600)))
                lateinit var caller: Job
                val store = CancelDuringWriteStore(backing) { caller.cancel() }
                val m = manager(clientFor(server), store)
                m.restore()

                caller = launch { m.signOut() }
                caller.join()

                assertTrue(caller.isCancelled)
                assertNull(backing.load())
                assertEquals(SessionState.SignedOut, m.state.value)
            }
        }

    @Test
    fun `a signIn whose caller is cancelled during the store write still publishes SignedIn`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val backing = InMemorySessionStore()
                lateinit var caller: Job
                val store = CancelDuringWriteStore(backing) { caller.cancel() }
                val m = manager(clientFor(server), store)
                m.restore()
                val valid = jwt(exp = now + 3600)

                caller = launch { m.signIn(secondAccount(valid)) }
                caller.join()

                assertTrue(caller.isCancelled)
                val stored = workosJson.decodeFromString(SessionTokens.serializer(), assertNotNull(backing.load()))
                assertEquals(valid, stored.accessToken)
                assertEquals(SessionState.SignedIn(stored), m.state.value)
            }
        }

    // --- signOut ----------------------------------------------------------------

    @Test
    fun `signOut clears the store and publishes SignedOut without a request`() =
        runTest {
            val server = MockWebServer()
            server.start()
            server.use {
                val store = InMemorySessionStore()
                store.saveTokens(tokens(accessToken = jwt(exp = now + 3600)))
                val m = manager(clientFor(server), store)
                m.restore()

                m.signOut()

                assertNull(store.load())
                assertEquals(SessionState.SignedOut, m.state.value)
                assertEquals(0, server.requestCount)
            }
        }
}

/** A store whose read takes time, so a test can act while a restore is in flight. */
private class SlowLoadStore(
    private val delegate: SessionStore,
    private val loadDelayMillis: Long,
) : SessionStore {
    override suspend fun load(): String? {
        delay(loadDelayMillis)
        return delegate.load()
    }

    override suspend fun save(serialized: String) = delegate.save(serialized)

    override suspend fun clear() = delegate.clear()
}

/**
 * A store whose writes commit and then cancel the calling job before they return,
 * as a store on Dispatchers.IO can when its caller goes away mid-write.
 */
private class CancelDuringWriteStore(
    private val delegate: SessionStore,
    private val cancelCaller: () -> Unit,
) : SessionStore {
    override suspend fun load(): String? = delegate.load()

    override suspend fun save(serialized: String) {
        delegate.save(serialized)
        cancelCaller()
        yield()
    }

    override suspend fun clear() {
        delegate.clear()
        cancelCaller()
        yield()
    }
}

/** A store whose first [failures] reads throw, as a Keystore that does not answer, and whose later reads work. */
private class FailingLoadStore(
    private val delegate: SessionStore,
    private var failures: Int,
) : SessionStore {
    override suspend fun load(): String? {
        if (failures-- > 0) throw java.io.IOException("store not available")
        return delegate.load()
    }

    override suspend fun save(serialized: String) = delegate.save(serialized)

    override suspend fun clear() = delegate.clear()
}

/** A store whose save fails, to prove a store failure is not swallowed as a refresh outcome. */
private class FailingSaveStore(
    private val value: String,
) : SessionStore {
    override suspend fun load(): String? = value

    override suspend fun save(serialized: String): Unit = throw java.io.IOException("disk full")

    override suspend fun clear() {}
}

/** A store that reports every save, so a test can check ordering against published state. */
private class RecordingStore(
    private val onSave: (String) -> Unit,
) : SessionStore {
    private var value: String? = null

    override suspend fun load(): String? = value

    override suspend fun save(serialized: String) {
        onSave(serialized)
        value = serialized
    }

    override suspend fun clear() {
        value = null
    }
}

/**
 * An unsigned-but-well-formed JWT: the manager decodes the payload segment and
 * reads the claims without verifying the signature, which is all it needs.
 */
private fun jwt(
    exp: Long,
    orgId: String? = null,
): String = jwt(rawExp = exp.toString(), orgId = orgId)

/** A token whose `exp` claim is the given JSON text, valid or not. */
private fun jwt(
    rawExp: String,
    orgId: String? = null,
): String {
    val encoder = Base64.getUrlEncoder().withoutPadding()
    val header = encoder.encodeToString("""{"alg":"RS256","typ":"JWT"}""".toByteArray())
    val org = if (orgId == null) "" else ""","org_id":"$orgId""""
    val payload = encoder.encodeToString("""{"sub":"user_123","sid":"session_123","exp":$rawExp$org}""".toByteArray())
    val signature = encoder.encodeToString("signature".toByteArray())
    return "$header.$payload.$signature"
}

private fun authenticateResponse(
    accessToken: String,
    refreshToken: String,
): String =
    """{"user":{"object":"user","id":"user_123","email":"a@b.com","email_verified":true,"metadata":{},""" +
        """"created_at":"2026-01-15T12:00:00.000Z","updated_at":"2026-01-15T12:00:00.000Z"},""" +
        """"access_token":"$accessToken","refresh_token":"$refreshToken"}"""

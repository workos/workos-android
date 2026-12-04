// @oagen-ignore-file
package com.workos.android.authkit

import android.app.Activity
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.test.core.app.ApplicationProvider
import com.workos.android.NetworkException
import com.workos.android.helpers.InMemorySessionStore
import com.workos.android.helpers.PublicClient
import com.workos.android.helpers.SessionManager
import com.workos.android.helpers.SessionState
import com.workos.android.helpers.SessionStore
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.supervisorScope
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.After
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.IOException
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

private const val AUTHENTICATE_RESPONSE =
    """{"user":{"object":"user","id":"user_123","email":"a@b.com","email_verified":true,"metadata":{},""" +
        """"created_at":"2026-01-15T12:00:00.000Z","updated_at":"2026-01-15T12:00:00.000Z"},""" +
        """"access_token":"access_123","refresh_token":"refresh_123"}"""

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class AuthKitLauncherTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val server = MockWebServer()
    private val completion = ComponentName(context, Activity::class.java)

    @Before
    fun start() {
        server.start()
    }

    @After
    fun stop() {
        server.shutdown()
    }

    private fun client(): PublicClient =
        PublicClient.create(
            clientId = "client_123",
            baseUrl = server.url("/").toString().trimEnd('/'),
            maxRetries = 0,
        )

    private fun launcher(sessions: SessionManager? = null): AuthKitLauncher =
        AuthKitLauncher(context, client(), "myapp://callback", sessions, now = { 1_700_000_000_000L })

    private fun launcherWithFailingStore(): AuthKitLauncher =
        AuthKitLauncher(
            store =
                PendingSignInStore(
                    FailingPreferences(context.getSharedPreferences(AuthKitLauncher.PREFS_NAME, Context.MODE_PRIVATE)),
                    "failing",
                ),
            client = client(),
            redirectUri = "myapp://callback",
            sessions = null,
            now = { 1_700_000_000_000L },
        )

    private fun pendingOrNull(): PendingSignIn? =
        PendingSignInStore(context.getSharedPreferences(AuthKitLauncher.PREFS_NAME, Context.MODE_PRIVATE)).load()

    private fun pending(): PendingSignIn = assertNotNull(pendingOrNull())

    private fun redirectIntent(redirect: String): Intent = Intent().putExtra(AuthKitLauncher.EXTRA_REDIRECT, redirect)

    @Test
    fun `start writes the pending state before it opens the Custom Tab`() {
        runBlocking {
            val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
            val launcher = launcher()

            launcher.start(activity, completion)

            val pending = pending()
            val started = assertNotNull(shadowOf(activity).nextStartedActivity)
            assertEquals(Intent.ACTION_VIEW, started.action)
            val url = assertNotNull(started.dataString)
            assertTrue(url.contains("code_challenge="), url)
            assertTrue(url.contains("state=${pending.state}"), url)
            assertTrue(url.contains("redirect_uri=myapp%3A%2F%2Fcallback"), url)
            assertEquals(completion.flattenToString(), pending.completion)
            assertEquals(1_700_000_000_000L, pending.startedAt)
            assertTrue(launcher.isPending)
        }
    }

    @Test
    fun `prepare returns the URL and persists the state without a completion`() {
        runBlocking {
            val launcher = launcher()

            val url = launcher.prepare(AuthorizationOptions(loginHint = "a@b.com"))

            val pending = pending()
            assertEquals("myapp://callback", pending.redirectUri)
            assertNull(pending.completion)
            assertTrue(url.toString().contains("state=${pending.state}"))
            assertTrue(url.toString().contains("login_hint=a%40b.com"), url.toString())
        }
    }

    @Test
    fun `complete exchanges the code with the stored verifier and no client secret`() {
        runBlocking {
            server.enqueue(MockResponse().setResponseCode(200).setBody(AUTHENTICATE_RESPONSE))
            val launcher = launcher()
            launcher.prepare()
            val pending = pending()

            val response = launcher.complete(redirectIntent("myapp://callback?code=code_123&state=${pending.state}"))

            assertEquals("a@b.com", response.user.email)
            val request = assertNotNull(server.takeRequest(5, TimeUnit.SECONDS))
            assertEquals("/user_management/authenticate", request.path)
            val body = Json.parseToJsonElement(request.body.readUtf8()).jsonObject
            assertEquals("authorization_code", body["grant_type"]?.jsonPrimitive?.content)
            assertEquals("code_123", body["code"]?.jsonPrimitive?.content)
            assertEquals(pending.codeVerifier, body["code_verifier"]?.jsonPrimitive?.content)
            assertEquals("client_123", body["client_id"]?.jsonPrimitive?.content)
            assertNull(body["client_secret"])
            assertFalse(launcher.isPending)
        }
    }

    @Test
    fun `complete reads the redirect from the intent data when the app received it`() {
        runBlocking {
            server.enqueue(MockResponse().setResponseCode(200).setBody(AUTHENTICATE_RESPONSE))
            val launcher = launcher()
            launcher.prepare()
            val intent = Intent(Intent.ACTION_VIEW, Uri.parse("myapp://callback?code=code_123&state=${pending().state}"))

            launcher.complete(intent)

            assertEquals(1, server.requestCount)
            assertFalse(launcher.isPending)
        }
    }

    @Test
    fun `a code with a foreign or missing state throws StateMismatch and keeps the pending sign-in`() {
        runBlocking {
            val launcher = launcher()
            launcher.prepare()
            val pending = pending()

            val foreign = runCatching { launcher.complete(redirectIntent("myapp://callback?code=c&state=other")) }.exceptionOrNull()
            val missing = runCatching { launcher.complete(redirectIntent("myapp://callback?code=c")) }.exceptionOrNull()

            assertIs<AuthKitSignInException.StateMismatch>(foreign)
            assertIs<AuthKitSignInException.StateMismatch>(missing)
            assertEquals(0, server.requestCount)
            assertEquals(pending, pending())
        }
    }

    @Test
    fun `an OAuth error for the pending state throws Denied and clears the pending sign-in`() {
        runBlocking {
            val launcher = launcher()
            launcher.prepare()
            val state = pending().state

            val error =
                runCatching {
                    launcher.complete(
                        redirectIntent("myapp://callback?error=access_denied&error_description=User%20declined&state=$state"),
                    )
                }.exceptionOrNull()

            assertEquals(AuthKitSignInException.Denied("access_denied", "User declined"), error)
            assertFalse(launcher.isPending)
        }
    }

    @Test
    fun `an OAuth error for a foreign or missing state throws InvalidRedirect and keeps the pending sign-in`() {
        runBlocking {
            val launcher = launcher()
            launcher.prepare()
            val pending = pending()

            val foreign =
                runCatching {
                    launcher.complete(redirectIntent("myapp://callback?error=access_denied&state=other"))
                }.exceptionOrNull()
            val missing =
                runCatching {
                    launcher.complete(redirectIntent("myapp://callback?error=access_denied&error_description=User%20declined"))
                }.exceptionOrNull()

            assertIs<AuthKitSignInException.InvalidRedirect>(foreign)
            assertIs<AuthKitSignInException.InvalidRedirect>(missing)
            assertEquals(pending, pending())
        }
    }

    @Test
    fun `a newer sign-in started during the exchange wins`() {
        runBlocking {
            server.enqueue(MockResponse().setResponseCode(200).setHeadersDelay(2, TimeUnit.SECONDS).setBody(AUTHENTICATE_RESPONSE))
            val sessions = SessionManager(client(), InMemorySessionStore())
            val launcher = launcher(sessions)
            launcher.prepare()
            val first = pending()

            // The older complete fails on its own; supervisorScope keeps that from failing the test scope.
            val (second, error) =
                supervisorScope {
                    val completion =
                        async(Dispatchers.IO) { launcher.complete(redirectIntent("myapp://callback?code=c&state=${first.state}")) }
                    assertNotNull(server.takeRequest(5, TimeUnit.SECONDS))
                    launcher.prepare()
                    pending() to runCatching { completion.await() }.exceptionOrNull()
                }

            assertIs<AuthKitSignInException.Superseded>(error)
            assertEquals(second, pending())
            assertFalse(sessions.state.value is SessionState.SignedIn)
        }
    }

    @Test
    fun `a failed exchange keeps a newer sign-in and throws Superseded`() {
        runBlocking {
            server.enqueue(MockResponse().setResponseCode(500).setHeadersDelay(2, TimeUnit.SECONDS).setBody("{}"))
            val launcher = launcher()
            launcher.prepare()
            val first = pending()

            val (second, error) =
                supervisorScope {
                    val completion =
                        async(Dispatchers.IO) { launcher.complete(redirectIntent("myapp://callback?code=c&state=${first.state}")) }
                    assertNotNull(server.takeRequest(5, TimeUnit.SECONDS))
                    launcher.prepare()
                    pending() to runCatching { completion.await() }.exceptionOrNull()
                }

            assertIs<AuthKitSignInException.Superseded>(error)
            assertEquals(second, pending())
        }
    }

    @Test
    fun `a duplicate complete for the same redirect shares the exchange`() {
        runBlocking {
            server.enqueue(MockResponse().setResponseCode(200).setHeadersDelay(2, TimeUnit.SECONDS).setBody(AUTHENTICATE_RESPONSE))
            val sessions = SessionManager(client(), InMemorySessionStore())
            val launcher = launcher(sessions)
            launcher.prepare()
            val intent = redirectIntent("myapp://callback?code=c&state=${pending().state}")

            val (first, second) =
                supervisorScope {
                    val leader = async(Dispatchers.IO) { launcher.complete(intent) }
                    assertNotNull(server.takeRequest(5, TimeUnit.SECONDS))
                    val duplicate = async(Dispatchers.IO) { launcher.complete(intent) }
                    leader.await() to duplicate.await()
                }

            assertEquals("access_123", first.accessToken)
            assertEquals(first.accessToken, second.accessToken)
            assertEquals(1, server.requestCount)
            assertTrue(sessions.state.value is SessionState.SignedIn)
            assertFalse(launcher.isPending)
        }
    }

    @Test
    fun `a duplicate complete from another launcher instance shares the exchange and signs its manager in`() {
        runBlocking {
            server.enqueue(MockResponse().setResponseCode(200).setHeadersDelay(2, TimeUnit.SECONDS).setBody(AUTHENTICATE_RESPONSE))
            val sessionStore = InMemorySessionStore()
            val sessions = SessionManager(client(), sessionStore)
            val launcher = launcher(sessions)
            launcher.prepare()
            val intent = redirectIntent("myapp://callback?code=c&state=${pending().state}")

            // A recreated Activity builds its own launcher and manager over the same stores.
            val recreated = SessionManager(client(), sessionStore)
            val (first, second) =
                supervisorScope {
                    val leader = async(Dispatchers.IO) { launcher.complete(intent) }
                    assertNotNull(server.takeRequest(5, TimeUnit.SECONDS))
                    val duplicate = async(Dispatchers.IO) { launcher(recreated).complete(intent) }
                    leader.await() to duplicate.await()
                }

            assertEquals(first.accessToken, second.accessToken)
            assertEquals(1, server.requestCount)
            assertTrue(sessions.state.value is SessionState.SignedIn)
            assertTrue(recreated.state.value is SessionState.SignedIn)
            assertFalse(launcher.isPending)
        }
    }

    @Test
    fun `a cancelled caller does not abort the exchange`() {
        runBlocking {
            server.enqueue(MockResponse().setResponseCode(200).setHeadersDelay(2, TimeUnit.SECONDS).setBody(AUTHENTICATE_RESPONSE))
            val sessions = SessionManager(client(), InMemorySessionStore())
            val launcher = launcher(sessions)
            launcher.prepare()
            val intent = redirectIntent("myapp://callback?code=c&state=${pending().state}")

            val caller = launch(Dispatchers.IO) { launcher.complete(intent) }
            assertNotNull(server.takeRequest(5, TimeUnit.SECONDS))
            // join waits for the exchange, which runs to its end under NonCancellable.
            caller.cancelAndJoin()

            assertTrue(sessions.state.value is SessionState.SignedIn)
            assertFalse(launcher.isPending)
        }
    }

    @Test
    fun `a session store failure after the exchange clears the pending sign-in and rethrows`() {
        runBlocking {
            server.enqueue(MockResponse().setResponseCode(200).setBody(AUTHENTICATE_RESPONSE))
            val failingStore =
                KeystoreSessionStore(
                    prefs = FailingPreferences(context.getSharedPreferences("failing", Context.MODE_PRIVATE)),
                    prefsName = "failing",
                    keyProvider = {
                        javax.crypto.KeyGenerator
                            .getInstance("AES")
                            .apply { init(256) }
                            .generateKey()
                    },
                )
            val launcher = launcher(SessionManager(client(), failingStore))
            launcher.prepare()

            val error =
                runCatching {
                    launcher.complete(
                        redirectIntent("myapp://callback?code=c&state=${pending().state}"),
                    )
                }.exceptionOrNull()

            assertIs<IOException>(error)
            assertFalse(launcher.isPending)
        }
    }

    @Test
    fun `a failed write of the pending state propagates and the browser does not open`() {
        runBlocking {
            val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
            val launcher = launcherWithFailingStore()

            val error = assertIs<IOException>(runCatching { launcher.start(activity, completion) }.exceptionOrNull())

            assertEquals("could not write failing", error.message)
            assertNull(shadowOf(activity).nextStartedActivity)
            assertFalse(launcher.isPending)
        }
    }

    @Test
    fun `complete with nothing pending throws NoPendingSignIn`() {
        runBlocking {
            val error = runCatching { launcher().complete(redirectIntent("myapp://callback?code=c&state=s")) }.exceptionOrNull()

            assertIs<AuthKitSignInException.NoPendingSignIn>(error)
        }
    }

    @Test
    fun `an intent without a redirect throws InvalidRedirect and keeps the pending sign-in`() {
        runBlocking {
            val launcher = launcher()
            launcher.prepare()

            val noRedirect = runCatching { launcher.complete(Intent()) }.exceptionOrNull()
            val noCode = runCatching { launcher.complete(redirectIntent("myapp://callback?foo=bar")) }.exceptionOrNull()

            assertIs<AuthKitSignInException.InvalidRedirect>(noRedirect)
            assertIs<AuthKitSignInException.InvalidRedirect>(noCode)
            assertTrue(launcher.isPending)
        }
    }

    @Test
    fun `complete signs the session manager in`() {
        runBlocking {
            server.enqueue(MockResponse().setResponseCode(200).setBody(AUTHENTICATE_RESPONSE))
            val sessions = SessionManager(client(), InMemorySessionStore())
            val launcher = launcher(sessions)
            launcher.prepare()

            launcher.complete(redirectIntent("myapp://callback?code=code_123&state=${pending().state}"))

            val state = assertIs<SessionState.SignedIn>(sessions.state.value)
            assertEquals("access_123", state.tokens.accessToken)
        }
    }

    @Test
    fun `a failed exchange of the pending sign-in rethrows and clears it`() {
        runBlocking {
            val launcher = launcher()
            launcher.prepare()
            val state = pending().state
            server.shutdown()

            val error = runCatching { launcher.complete(redirectIntent("myapp://callback?code=c&state=$state")) }.exceptionOrNull()

            assertIs<NetworkException>(error)
            assertFalse(launcher.isPending)
        }
    }

    @Test
    fun `cancel clears the pending sign-in`() {
        runBlocking {
            val launcher = launcher()
            launcher.prepare()

            launcher.cancel()

            assertFalse(launcher.isPending)
        }
    }

    @Test
    fun `isPending is false while the exchange runs`() {
        runBlocking {
            server.enqueue(MockResponse().setResponseCode(200).setHeadersDelay(2, TimeUnit.SECONDS).setBody(AUTHENTICATE_RESPONSE))
            val launcher = launcher()
            launcher.prepare()
            assertTrue(launcher.isPending)
            val intent = redirectIntent("myapp://callback?code=c&state=${pending().state}")

            val completion = async(Dispatchers.IO) { launcher.complete(intent) }
            assertNotNull(server.takeRequest(5, TimeUnit.SECONDS))
            // An onResume that cancels when isPending is true must not end this exchange.
            assertFalse(launcher.isPending)

            completion.await()
            assertFalse(launcher.isPending)
        }
    }

    @Test
    fun `a prepare during the session write waits for it`() {
        runBlocking {
            server.enqueue(MockResponse().setResponseCode(200).setBody(AUTHENTICATE_RESPONSE))
            val sessionStore = GatedSessionStore()
            val sessions = SessionManager(client(), sessionStore)
            val launcher = launcher(sessions)
            launcher.prepare()
            val first = pending()
            val intent = redirectIntent("myapp://callback?code=c&state=${first.state}")

            val completion = async(Dispatchers.IO) { launcher.complete(intent) }
            sessionStore.entered.await()
            // The exchange passed its owner check and writes the session: the newer
            // sign-in waits, so the older exchange never runs after it.
            // Undispatched: the prepare is queued on the lock when async returns.
            val newer = async(Dispatchers.IO, CoroutineStart.UNDISPATCHED) { launcher.prepare() }
            assertFalse(newer.isCompleted)
            assertEquals(first, pending())

            sessionStore.release.complete(Unit)
            assertEquals("access_123", completion.await().accessToken)
            newer.await()
            assertTrue(sessions.state.value is SessionState.SignedIn)
            assertNotEquals(first.state, pending().state)
            assertTrue(launcher.isPending)
        }
    }

    @Test
    fun `a prepare during a follower's session write waits for it`() {
        runBlocking {
            server.enqueue(MockResponse().setResponseCode(200).setHeadersDelay(2, TimeUnit.SECONDS).setBody(AUTHENTICATE_RESPONSE))
            val leaderSessions = SessionManager(client(), InMemorySessionStore())
            val launcher = launcher(leaderSessions)
            launcher.prepare()
            val first = pending()
            val intent = redirectIntent("myapp://callback?code=c&state=${first.state}")

            // A recreated Activity builds its own launcher and manager; its manager's write is gated.
            val followerStore = GatedSessionStore()
            val followerSessions = SessionManager(client(), followerStore)
            val recreated = launcher(followerSessions)
            val leader = async(Dispatchers.IO) { launcher.complete(intent) }
            assertNotNull(server.takeRequest(5, TimeUnit.SECONDS))
            // Undispatched: the follower has joined the exchange when async returns.
            val follower = async(Dispatchers.IO, CoroutineStart.UNDISPATCHED) { recreated.complete(intent) }
            followerStore.entered.await()
            // The leader is done and the follower writes its session: a newer
            // sign-in waits, so the follower never writes after it.
            assertEquals("access_123", leader.await().accessToken)
            val newer = async(Dispatchers.IO, CoroutineStart.UNDISPATCHED) { recreated.prepare() }
            assertFalse(newer.isCompleted)
            assertNull(pendingOrNull())

            followerStore.release.complete(Unit)
            assertEquals("access_123", follower.await().accessToken)
            newer.await()
            assertTrue(followerSessions.state.value is SessionState.SignedIn)
            assertNotEquals(first.state, pending().state)
            assertTrue(recreated.isPending)
        }
    }

    @Test
    fun `a cancel after the leader is done supersedes a waiting caller`() {
        waitingCallerSupersededBy { it.cancel() }
    }

    @Test
    fun `a prepare after the leader is done supersedes a waiting caller`() {
        waitingCallerSupersededBy { it.prepare() }
    }

    /** The leader signs in and clears; [change] lands before the waiting caller's own session write. */
    private fun waitingCallerSupersededBy(change: suspend (AuthKitLauncher) -> Unit) {
        runBlocking {
            server.enqueue(MockResponse().setResponseCode(200).setBody(AUTHENTICATE_RESPONSE))
            val leaderStore = GatedSessionStore()
            val leaderSessions = SessionManager(client(), leaderStore)
            val launcher = launcher(leaderSessions)
            launcher.prepare()
            val intent = redirectIntent("myapp://callback?code=c&state=${pending().state}")
            val followerSessions = SessionManager(client(), InMemorySessionStore())
            val recreated = launcher(followerSessions)

            // The follower fails on its own; supervisorScope keeps that from failing the test scope.
            val error =
                supervisorScope {
                    val leader = async(Dispatchers.IO) { launcher.complete(intent) }
                    leaderStore.entered.await()
                    // The leader holds the lock for its session write. Undispatched: the
                    // follower has joined, and the change is queued on the lock ahead of
                    // the follower's own write, when each async returns.
                    val follower = async(Dispatchers.IO, CoroutineStart.UNDISPATCHED) { recreated.complete(intent) }
                    val changed = async(Dispatchers.IO, CoroutineStart.UNDISPATCHED) { change(recreated) }
                    assertFalse(changed.isCompleted)

                    leaderStore.release.complete(Unit)
                    assertEquals("access_123", leader.await().accessToken)
                    changed.await()
                    runCatching { follower.await() }.exceptionOrNull()
                }

            assertIs<AuthKitSignInException.Superseded>(error)
            assertTrue(leaderSessions.state.value is SessionState.SignedIn)
            assertFalse(followerSessions.state.value is SessionState.SignedIn)
        }
    }

    @Test
    fun `a cancel during the session write waits for it`() {
        runBlocking {
            server.enqueue(MockResponse().setResponseCode(200).setBody(AUTHENTICATE_RESPONSE))
            val sessionStore = GatedSessionStore()
            val sessions = SessionManager(client(), sessionStore)
            val launcher = launcher(sessions)
            launcher.prepare()
            val intent = redirectIntent("myapp://callback?code=c&state=${pending().state}")

            val completion = async(Dispatchers.IO) { launcher.complete(intent) }
            sessionStore.entered.await()
            // Undispatched: the cancel is queued on the lock when async returns.
            val cancel = async(Dispatchers.IO, CoroutineStart.UNDISPATCHED) { launcher.cancel() }
            assertFalse(cancel.isCompleted)

            sessionStore.release.complete(Unit)
            assertEquals("access_123", completion.await().accessToken)
            cancel.await()
            assertTrue(sessions.state.value is SessionState.SignedIn)
            assertFalse(launcher.isPending)
        }
    }
}

/** A session store whose save signals [entered], then waits for [release]. */
private class GatedSessionStore : SessionStore {
    val entered = CompletableDeferred<Unit>()
    val release = CompletableDeferred<Unit>()
    private val delegate = InMemorySessionStore()

    override suspend fun load(): String? = delegate.load()

    override suspend fun save(serialized: String) {
        entered.complete(Unit)
        release.await()
        delegate.save(serialized)
    }

    override suspend fun clear() = delegate.clear()
}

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
import kotlinx.coroutines.runBlocking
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
import java.util.concurrent.TimeUnit
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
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

    private fun pending(): PendingSignIn =
        assertNotNull(PendingSignInStore(context.getSharedPreferences(AuthKitLauncher.PREFS_NAME, Context.MODE_PRIVATE)).load())

    private fun redirectIntent(redirect: String): Intent = Intent().putExtra(AuthKitLauncher.EXTRA_REDIRECT, redirect)

    @Test
    fun `start writes the pending state before it opens the Custom Tab`() {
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

    @Test
    fun `prepare returns the URL and persists the state without a completion`() {
        val launcher = launcher()

        val url = launcher.prepare(AuthorizationOptions(loginHint = "a@b.com"))

        val pending = pending()
        assertEquals("myapp://callback", pending.redirectUri)
        assertNull(pending.completion)
        assertTrue(url.toString().contains("state=${pending.state}"))
        assertTrue(url.toString().contains("login_hint=a%40b.com"), url.toString())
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
    fun `a state mismatch throws and clears the pending sign-in`() {
        runBlocking {
            val launcher = launcher()
            launcher.prepare()

            val error = runCatching { launcher.complete(redirectIntent("myapp://callback?code=c&state=other")) }.exceptionOrNull()

            assertIs<AuthKitSignInException.StateMismatch>(error)
            assertEquals(0, server.requestCount)
            assertFalse(launcher.isPending)
        }
    }

    @Test
    fun `an OAuth error redirect throws Denied and clears the pending sign-in`() {
        runBlocking {
            val launcher = launcher()
            launcher.prepare()

            val error =
                runCatching {
                    launcher.complete(redirectIntent("myapp://callback?error=access_denied&error_description=User%20declined"))
                }.exceptionOrNull()

            assertEquals(AuthKitSignInException.Denied("access_denied", "User declined"), error)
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
    fun `a failed exchange rethrows and clears the pending sign-in`() {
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
        val launcher = launcher()
        launcher.prepare()

        launcher.cancel()

        assertFalse(launcher.isPending)
    }
}

// @oagen-ignore-file
package com.workos.android.authkit

import android.app.Activity
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.browser.customtabs.CustomTabsIntent
import com.workos.android.helpers.PublicClient
import com.workos.android.helpers.SessionManager
import com.workos.android.models.AuthenticateResponse
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap

/**
 * Runs the AuthKit sign-in in a Custom Tab and completes it from the redirect.
 *
 * ```kotlin
 * val launcher = AuthKitLauncher(context, PublicClient.create("client_123"), "myapp://callback", sessions)
 *
 * // In the Activity that starts the sign-in:
 * val activity = this
 * lifecycleScope.launch { launcher.start(activity, ComponentName(activity, MainActivity::class.java)) }
 *
 * // In MainActivity.onNewIntent (and onCreate for a cold start):
 * lifecycleScope.launch { launcher.complete(intent) }
 * ```
 *
 * The PKCE verifier, the state and the completion Activity are written to
 * private SharedPreferences before the browser opens, so the flow survives the
 * app process ending while the browser is in front. [AuthKitRedirectActivity]
 * receives the redirect and forwards it to the completion Activity under
 * [EXTRA_REDIRECT].
 *
 * [AuthKitRedirectActivity] is exported, so any app can send it a URL. A
 * redirect is accepted only when its `state` matches the pending sign-in; a
 * stray redirect never clears the pending sign-in. When a newer sign-in starts
 * while an older one exchanges its code, the newer one wins and the older
 * `complete` throws [AuthKitSignInException.Superseded]. [start], [prepare]
 * and [cancel] are suspend functions: each holds one lock with the last step
 * of an exchange, so an older exchange never signs the session in after a
 * newer sign-in started or a cancel returned.
 *
 * An app that opens the URL itself and receives the redirect with its own
 * intent-filter uses [prepare] instead of [start], and passes the received
 * intent to [complete] as well.
 *
 * A user who closes the browser sends no redirect. When the starting Activity
 * resumes, [isPending] tells that case from a cold start, and [cancel] clears
 * the state. [isPending] is false while an exchange runs, so that check does
 * not cancel the exchange that `onNewIntent` just started.
 */
public class AuthKitLauncher internal constructor(
    private val store: PendingSignInStore,
    private val client: PublicClient,
    private val redirectUri: String,
    private val sessions: SessionManager?,
    private val now: () -> Long,
) {
    public constructor(
        context: Context,
        client: PublicClient,
        redirectUri: String,
        sessions: SessionManager? = null,
        now: () -> Long = System::currentTimeMillis,
    ) : this(
        store =
            PendingSignInStore(
                context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE),
                PREFS_NAME,
            ),
        client = client,
        redirectUri = redirectUri,
        sessions = sessions,
        now = now,
    )

    /**
     * Whether a sign-in waits for the browser's answer: one has started and
     * has not completed, been canceled, or begun its code exchange. False
     * while an exchange runs, so an `onResume` that calls [cancel] when this
     * is true does not end the exchange that `onNewIntent` just started.
     */
    public val isPending: Boolean
        get() {
            val pending = store.load() ?: return false
            return !inFlight.containsKey(pending.state)
        }

    /**
     * Open the AuthKit authorization URL in a Custom Tab.
     *
     * [completion] is the Activity that receives the redirect; it must handle
     * `onNewIntent` or read the intent in `onCreate` and call [complete]. The
     * state is written before the browser opens; when the write fails, the
     * browser does not open.
     *
     * @throws IOException when the pending state could not be written.
     */
    public suspend fun start(
        activity: Activity,
        completion: ComponentName,
        options: AuthorizationOptions = AuthorizationOptions(),
    ) {
        val url = prepare(options, completion)
        CustomTabsIntent.Builder().build().launchUrl(activity, url)
    }

    /**
     * Build the AuthKit authorization URL and persist the pending sign-in,
     * without opening a browser. For an app that presents the URL itself.
     *
     * With a [completion], [AuthKitRedirectActivity] forwards the redirect to
     * that Activity. Without one, the app receives the redirect with its own
     * intent-filter and passes the intent to [complete].
     *
     * An exchange in its last step finishes before this returns. One still on
     * the wire ends with [AuthKitSignInException.Superseded], and never signs
     * the session in after this returns.
     *
     * @throws IOException when the pending state could not be written.
     */
    public suspend fun prepare(
        options: AuthorizationOptions = AuthorizationOptions(),
        completion: ComponentName? = null,
    ): Uri {
        val authorization =
            client.getAuthorizationUrlWithPkce(
                redirectUri = redirectUri,
                provider = options.provider,
                connectionId = options.connectionId,
                organizationId = options.organizationId,
                loginHint = options.loginHint,
                domainHint = options.domainHint,
                screenHint = options.screenHint,
            )
        val pending =
            PendingSignIn(
                codeVerifier = authorization.codeVerifier,
                state = authorization.state,
                redirectUri = redirectUri,
                startedAt = now(),
                completion = completion?.flattenToString(),
            )
        flowMutex.withLock {
            flowGeneration++
            store.save(pending)
        }
        return Uri.parse(authorization.url)
    }

    /**
     * Forget the pending sign-in, for example after the user closed the browser.
     *
     * An exchange in its last step finishes before this returns. One still on
     * the wire ends with [AuthKitSignInException.Superseded], and never signs
     * the session in after this returns. Check [isPending] first: it is false
     * while an exchange runs.
     *
     * @throws IOException when the pending state could not be cleared.
     */
    public suspend fun cancel() {
        flowMutex.withLock {
            flowGeneration++
            store.clear()
        }
    }

    /**
     * Complete the sign-in from the redirect the intent carries.
     *
     * Reads the redirect from [EXTRA_REDIRECT], or from the intent data when the
     * app receives the redirect itself. A redirect is this sign-in's answer only
     * when its `state` matches the pending one. Then the code is exchanged with
     * the stored verifier and, when a [SessionManager] was given, the session
     * is signed in before the response is returned.
     *
     * The pending sign-in is cleared only on a path that ends it, and only
     * while it is still the pending one: success, an OAuth error with a
     * matching state, and a failed exchange, including a thrown
     * [com.workos.android.WorkOSException]. A code is single use, so after a
     * transient network failure the app starts the sign-in again. A redirect
     * with a missing or foreign `state` never clears the pending sign-in, so a
     * stray redirect from another app cannot cancel it.
     *
     * A second `complete` for the same redirect, while the first still runs,
     * awaits that exchange and returns its response, from this or from another
     * launcher instance in the process: the single-use code is sent once. A
     * launcher with another [SessionManager] signs that manager in as well,
     * unless a newer sign-in started, or [cancel] returned, since that
     * `complete` began; then it throws [AuthKitSignInException.Superseded].
     * The exchange runs to its end when
     * the caller is cancelled, so an Activity that is recreated during it does
     * not lose the sign-in.
     *
     * @throws AuthKitSignInException.NoPendingSignIn when no sign-in is pending.
     * @throws AuthKitSignInException.InvalidRedirect when the intent carries no redirect, one with neither a code nor an error, or an error for another state; the pending sign-in is kept.
     * @throws AuthKitSignInException.StateMismatch when the redirect carries a code with a missing or foreign state; the pending sign-in is kept.
     * @throws AuthKitSignInException.Denied when AuthKit answered the pending sign-in with an OAuth error.
     * @throws AuthKitSignInException.Superseded when a newer sign-in started, or [cancel] returned, during the exchange; a newer sign-in is kept.
     * @throws com.workos.android.WorkOSException when the code exchange fails.
     * @throws IOException when the pending state could not be cleared, or the session could not be stored.
     */
    public suspend fun complete(intent: Intent): AuthenticateResponse {
        // Read before the record: a prepare or cancel from here on is seen by a
        // caller that waits for a shared exchange, and one before it is seen
        // in the record.
        val beganAt = flowGeneration
        val pending = store.load() ?: throw AuthKitSignInException.NoPendingSignIn
        val redirect =
            intent.getStringExtra(EXTRA_REDIRECT)
                ?: intent.dataString
                ?: throw AuthKitSignInException.InvalidRedirect
        when (val result = RedirectResult.parse(redirect)) {
            is RedirectResult.Invalid -> throw AuthKitSignInException.InvalidRedirect
            is RedirectResult.Error -> {
                // An error for another state is not this sign-in's answer.
                if (result.state != pending.state) throw AuthKitSignInException.InvalidRedirect
                store.clearIfOwned(pending)
                throw AuthKitSignInException.Denied(result.error, result.description)
            }
            is RedirectResult.Code -> {
                if (result.state != pending.state) throw AuthKitSignInException.StateMismatch
                return exchangeShared(pending, beganAt) { exchange(pending, result.code) }
            }
        }
    }

    /**
     * Run [exchange] once per pending state. A duplicate `complete` for the same
     * redirect awaits the exchange that already runs and gets its result, so the
     * code is sent once and the loser of a duplicate never clears the winner's
     * record. The leader runs under [NonCancellable]: the request spends the
     * code, so a cancelled caller must not abandon a sign-in that is on the wire.
     */
    private suspend fun exchangeShared(
        pending: PendingSignIn,
        beganAt: Long,
        exchange: suspend () -> AuthenticateResponse,
    ): AuthenticateResponse {
        val mine = InFlight(CompletableDeferred(), sessions)
        val shared = inFlight.getOrPut(pending.state) { mine }
        if (shared !== mine) {
            val response = shared.result.await()
            // The leader signed its own manager in. A recreated Activity that built
            // a new manager over the same store must not stay signed out. The write
            // is ordered like the leader's: the leader's own clear is not a change
            // of flow, but a prepare or a cancel since this complete began is, and
            // it wins.
            if (sessions != null && sessions !== shared.sessions) {
                withContext(NonCancellable) {
                    flowMutex.withLock {
                        if (flowGeneration != beganAt) throw AuthKitSignInException.Superseded
                        sessions.signIn(response)
                    }
                }
            }
            return response
        }
        return withContext(NonCancellable) {
            val result = runCatching { exchange() }
            // Clear the slot before the result is released, so a later complete
            // for this state starts over instead of re-reading this one.
            inFlight.remove(pending.state, mine)
            result.fold(
                onSuccess = { response ->
                    mine.result.complete(response)
                    response
                },
                onFailure = { failure ->
                    mine.result.completeExceptionally(failure)
                    throw failure
                },
            )
        }
    }

    /** One exchange, and the manager its leader signs in. */
    private class InFlight(
        val result: CompletableDeferred<AuthenticateResponse>,
        val sessions: SessionManager?,
    )

    /** Exchange the code, then sign in and clear, while [pending] is still the pending sign-in. */
    private suspend fun exchange(
        pending: PendingSignIn,
        code: String,
    ): AuthenticateResponse {
        val response =
            try {
                client.authenticateWithCode(code = code, codeVerifier = pending.codeVerifier)
            } catch (e: Exception) {
                // Only this sign-in's record is cleared; a newer one is kept.
                if (!store.clearIfOwned(pending)) throw AuthKitSignInException.Superseded
                throw e
            }
        // From here to the clear, no prepare or cancel interleaves: the record
        // that passes the check is the record that is cleared, and nothing is
        // signed in after a cancel that already returned or a newer sign-in
        // that already started.
        flowMutex.withLock {
            if (!store.isOwned(pending)) throw AuthKitSignInException.Superseded
            try {
                sessions?.signIn(response)
            } finally {
                store.clearIfOwned(pending)
            }
        }
        return response
    }

    public companion object {
        /** The intent extra that carries the redirect URL to the completion Activity. */
        public const val EXTRA_REDIRECT: String = "com.workos.android.authkit.REDIRECT"

        internal const val PREFS_NAME: String = "com.workos.android.authkit"

        /**
         * Orders every change of the pending sign-in against every session write
         * of a sign-in. [prepare] and [cancel] hold it for their write; [exchange]
         * holds it from the owner check through the session write and the clear;
         * a `complete` that waits for a shared exchange holds it for its own
         * session write. One for the process, like the store it orders.
         */
        private val flowMutex = Mutex()

        /**
         * Counts every [prepare] and [cancel] in the process, under [flowMutex].
         * A `complete` reads it before its record, and one that waits for a
         * shared exchange signs its manager in only while it is unchanged: no
         * such write lands after a cancel returned or a newer sign-in started.
         */
        @Volatile
        private var flowGeneration = 0L

        /**
         * The exchange that runs for each pending state, shared by every `complete`
         * for the same redirect from any launcher instance in the process: an
         * Activity that is recreated during the exchange builds a new launcher and
         * can complete the same intent again. The leader clears its slot before its
         * result is released, so no caller finds a finished exchange here.
         */
        private val inFlight = ConcurrentHashMap<String, InFlight>()
    }
}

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

/**
 * Runs the AuthKit sign-in in a Custom Tab and completes it from the redirect.
 *
 * ```kotlin
 * val launcher = AuthKitLauncher(context, PublicClient.create("client_123"), "myapp://callback", sessions)
 *
 * // In the Activity that starts the sign-in:
 * launcher.start(this, ComponentName(this, MainActivity::class.java))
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
 * An app that opens the URL itself and receives the redirect with its own
 * intent-filter uses [prepare] instead of [start], and passes the received
 * intent to [complete] as well.
 *
 * A user who closes the browser sends no redirect. When the starting Activity
 * resumes, [isPending] tells that case from a cold start, and [cancel] clears
 * the state.
 */
public class AuthKitLauncher(
    context: Context,
    private val client: PublicClient,
    private val redirectUri: String,
    private val sessions: SessionManager? = null,
    private val now: () -> Long = System::currentTimeMillis,
) {
    private val store =
        PendingSignInStore(
            context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE),
        )

    /** Whether a sign-in has started and has not completed or been canceled. */
    public val isPending: Boolean
        get() = store.load() != null

    /**
     * Open the AuthKit authorization URL in a Custom Tab.
     *
     * [completion] is the Activity that receives the redirect; it must handle
     * `onNewIntent` or read the intent in `onCreate` and call [complete]. The
     * state is written before the browser opens.
     */
    public fun start(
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
     */
    public fun prepare(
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
        store.save(
            PendingSignIn(
                codeVerifier = authorization.codeVerifier,
                state = authorization.state,
                redirectUri = redirectUri,
                startedAt = now(),
                completion = completion?.flattenToString(),
            ),
        )
        return Uri.parse(authorization.url)
    }

    /** Forget the pending sign-in, for example after the user closed the browser. */
    public fun cancel() {
        store.clear()
    }

    /**
     * Complete the sign-in from the redirect the intent carries.
     *
     * Reads the redirect from [EXTRA_REDIRECT], or from the intent data when the
     * app receives the redirect itself. Checks the state, exchanges the code
     * with the stored verifier, and, when a [SessionManager] was given, signs
     * the session in before returning.
     *
     * The pending state is cleared on every path that ends the sign-in: success,
     * a state mismatch, an OAuth error, and a failed exchange, including a
     * thrown [com.workos.android.WorkOSException]. A code is single use, so
     * after a transient network failure the app starts the sign-in again. Only
     * an intent with no usable redirect keeps the pending state.
     *
     * @throws AuthKitSignInException.NoPendingSignIn when no sign-in is pending.
     * @throws AuthKitSignInException.InvalidRedirect when the intent carries no redirect, or one with neither a code nor an error; the pending sign-in is kept.
     * @throws AuthKitSignInException.StateMismatch when the state differs from the pending one.
     * @throws AuthKitSignInException.Denied when AuthKit answered with an OAuth error.
     * @throws com.workos.android.WorkOSException when the code exchange fails.
     */
    public suspend fun complete(intent: Intent): AuthenticateResponse {
        val pending = store.load() ?: throw AuthKitSignInException.NoPendingSignIn
        val redirect =
            intent.getStringExtra(EXTRA_REDIRECT)
                ?: intent.dataString
                ?: throw AuthKitSignInException.InvalidRedirect
        when (val result = RedirectResult.parse(redirect)) {
            is RedirectResult.Invalid -> throw AuthKitSignInException.InvalidRedirect
            is RedirectResult.Error -> {
                store.clear()
                throw AuthKitSignInException.Denied(result.error, result.description)
            }
            is RedirectResult.Code -> {
                if (result.state != pending.state) {
                    store.clear()
                    throw AuthKitSignInException.StateMismatch
                }
                val response =
                    try {
                        client.authenticateWithCode(code = result.code, codeVerifier = pending.codeVerifier)
                    } finally {
                        store.clear()
                    }
                sessions?.signIn(response)
                return response
            }
        }
    }

    public companion object {
        /** The intent extra that carries the redirect URL to the completion Activity. */
        public const val EXTRA_REDIRECT: String = "com.workos.android.authkit.REDIRECT"

        internal const val PREFS_NAME: String = "com.workos.android.authkit"
    }
}

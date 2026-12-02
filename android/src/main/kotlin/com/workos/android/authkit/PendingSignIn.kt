// @oagen-ignore-file
package com.workos.android.authkit

import android.content.SharedPreferences

/**
 * The state of a sign-in that is waiting for its redirect. It is written before
 * the browser opens and read after the redirect, which may arrive in a new
 * process, so it lives in SharedPreferences and not in an Activity field.
 */
internal data class PendingSignIn(
    val codeVerifier: String,
    val state: String,
    val redirectUri: String,
    /** When the sign-in started, in epoch milliseconds. */
    val startedAt: Long,
    /**
     * The flattened [android.content.ComponentName] that receives the redirect,
     * or null when the app receives the redirect itself.
     */
    val completion: String?,
)

internal class PendingSignInStore(
    private val prefs: SharedPreferences,
) {
    fun load(): PendingSignIn? {
        val codeVerifier = prefs.getString(KEY_VERIFIER, null) ?: return null
        val state = prefs.getString(KEY_STATE, null) ?: return null
        val redirectUri = prefs.getString(KEY_REDIRECT_URI, null) ?: return null
        val startedAt = prefs.getLong(KEY_STARTED_AT, 0L)
        val completion = prefs.getString(KEY_COMPLETION, null)
        return PendingSignIn(codeVerifier, state, redirectUri, startedAt, completion)
    }

    /** Synchronous (`commit`), so the state is on disk before the browser opens. */
    fun save(pending: PendingSignIn) {
        prefs
            .edit()
            .putString(KEY_VERIFIER, pending.codeVerifier)
            .putString(KEY_STATE, pending.state)
            .putString(KEY_REDIRECT_URI, pending.redirectUri)
            .putLong(KEY_STARTED_AT, pending.startedAt)
            .putString(KEY_COMPLETION, pending.completion)
            .commit()
    }

    fun clear() {
        prefs
            .edit()
            .remove(KEY_VERIFIER)
            .remove(KEY_STATE)
            .remove(KEY_REDIRECT_URI)
            .remove(KEY_STARTED_AT)
            .remove(KEY_COMPLETION)
            .commit()
    }

    private companion object {
        const val KEY_VERIFIER = "code_verifier"
        const val KEY_STATE = "state"
        const val KEY_REDIRECT_URI = "redirect_uri"
        const val KEY_STARTED_AT = "started_at"
        const val KEY_COMPLETION = "completion"
    }
}

// @oagen-ignore-file
package com.workos.android.authkit

import android.content.SharedPreferences
import java.io.IOException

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

/**
 * Keeps at most one [PendingSignIn]. Every write is synchronous (`commit`) and
 * a failed write throws, so a caller never opens a browser against state that
 * is not on disk. The `state` identifies a record: a clear that names the
 * record it loaded leaves a newer record alone.
 *
 * Every method holds one monitor for the whole process, since every
 * instance writes the same preferences file. A check and the write that
 * depends on it ([clearIfOwned]) are therefore one step: a [save] from
 * another thread, or from another launcher instance, lands before the
 * check or after the clear, never between them.
 */
internal class PendingSignInStore(
    private val prefs: SharedPreferences,
    private val name: String = AuthKitLauncher.PREFS_NAME,
) {
    fun load(): PendingSignIn? {
        synchronized(LOCK) {
            val codeVerifier = prefs.getString(KEY_VERIFIER, null) ?: return null
            val state = prefs.getString(KEY_STATE, null) ?: return null
            val redirectUri = prefs.getString(KEY_REDIRECT_URI, null) ?: return null
            val startedAt = prefs.getLong(KEY_STARTED_AT, 0L)
            val completion = prefs.getString(KEY_COMPLETION, null)
            return PendingSignIn(codeVerifier, state, redirectUri, startedAt, completion)
        }
    }

    /** @throws IOException when the preferences could not be written. */
    fun save(pending: PendingSignIn) {
        synchronized(LOCK) {
            write(
                prefs
                    .edit()
                    .putString(KEY_VERIFIER, pending.codeVerifier)
                    .putString(KEY_STATE, pending.state)
                    .putString(KEY_REDIRECT_URI, pending.redirectUri)
                    .putLong(KEY_STARTED_AT, pending.startedAt)
                    .putString(KEY_COMPLETION, pending.completion),
            )
        }
    }

    /** @throws IOException when the preferences could not be written. */
    fun clear() {
        synchronized(LOCK) {
            write(
                prefs
                    .edit()
                    .remove(KEY_VERIFIER)
                    .remove(KEY_STATE)
                    .remove(KEY_REDIRECT_URI)
                    .remove(KEY_STARTED_AT)
                    .remove(KEY_COMPLETION),
            )
        }
    }

    /** Whether the stored record is still [record], by its `state`. */
    fun isOwned(record: PendingSignIn): Boolean = synchronized(LOCK) { load()?.state == record.state }

    /**
     * Clear the store only while it still holds [record]. Returns false, and
     * leaves the store alone, when a newer record replaced it or it is gone.
     *
     * @throws IOException when the preferences could not be written.
     */
    fun clearIfOwned(record: PendingSignIn): Boolean {
        synchronized(LOCK) {
            if (!isOwned(record)) return false
            clear()
            return true
        }
    }

    private fun write(editor: SharedPreferences.Editor) {
        if (!editor.commit()) throw IOException("could not write $name")
    }

    private companion object {
        /** One monitor for every instance in the process; they share the preferences file. */
        val LOCK = Any()
        const val KEY_VERIFIER = "code_verifier"
        const val KEY_STATE = "state"
        const val KEY_REDIRECT_URI = "redirect_uri"
        const val KEY_STARTED_AT = "started_at"
        const val KEY_COMPLETION = "completion"
    }
}

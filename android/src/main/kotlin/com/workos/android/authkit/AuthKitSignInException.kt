// @oagen-ignore-file
package com.workos.android.authkit

/** A failure of the sign-in flow itself, as opposed to one of the API. */
public sealed class AuthKitSignInException(
    message: String,
) : RuntimeException(message) {
    /**
     * The redirect carries a code, but its `state` is missing or does not match
     * the pending sign-in. The pending sign-in is kept.
     */
    public object StateMismatch : AuthKitSignInException("the redirect state does not match the pending sign-in") {
        private fun readResolve(): Any = StateMismatch
    }

    /** AuthKit answered the pending sign-in with an OAuth error instead of a code. */
    public data class Denied(
        /** The OAuth `error` parameter, for example `access_denied`. */
        val error: String,
        /** The `error_description` parameter, when present. */
        val description: String?,
    ) : AuthKitSignInException(description ?: error)

    /** `complete` was called, but no sign-in is pending. */
    public object NoPendingSignIn : AuthKitSignInException("no sign-in is pending") {
        private fun readResolve(): Any = NoPendingSignIn
    }

    /**
     * The intent carries no redirect for the pending sign-in: no redirect at
     * all, one with neither a `code` nor an `error`, or an `error` whose
     * `state` is missing or belongs to another sign-in. The pending sign-in is
     * kept.
     */
    public object InvalidRedirect : AuthKitSignInException("the intent carries no redirect for the pending sign-in") {
        private fun readResolve(): Any = InvalidRedirect
    }

    /**
     * A newer sign-in started while this one exchanged its code. The newer
     * sign-in is kept; this one's result is dropped and the session is not
     * signed in.
     */
    public object Superseded : AuthKitSignInException("the sign-in was replaced by a newer one while the code was exchanged") {
        private fun readResolve(): Any = Superseded
    }
}

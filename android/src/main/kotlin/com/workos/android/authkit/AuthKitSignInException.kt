// @oagen-ignore-file
package com.workos.android.authkit

/** A failure of the sign-in flow itself, as opposed to one of the API. */
public sealed class AuthKitSignInException(
    message: String,
) : RuntimeException(message) {
    /** The redirect carried a `state` that does not match the pending sign-in. */
    public object StateMismatch : AuthKitSignInException("the redirect state does not match the pending sign-in") {
        private fun readResolve(): Any = StateMismatch
    }

    /** AuthKit answered with an OAuth error instead of a code. */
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
     * The intent carries no AuthKit redirect, or a redirect with neither a
     * `code` nor an `error`. The pending sign-in is kept.
     */
    public object InvalidRedirect : AuthKitSignInException("the intent carries no AuthKit redirect") {
        private fun readResolve(): Any = InvalidRedirect
    }
}

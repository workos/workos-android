// @oagen-ignore-file
package com.workos.android.authkit

import android.app.Activity
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.Bundle

/**
 * Receives the AuthKit redirect and forwards it to the Activity that started
 * the sign-in, then finishes. Declared in this module's manifest with an
 * intent-filter on the `workosAuthKitScheme` and `workosAuthKitHost`
 * placeholders. It has no UI and does not appear in recents.
 *
 * With no pending sign-in, for example a stray redirect, it only finishes.
 */
public class AuthKitRedirectActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val redirect = intent?.data
        val pending =
            PendingSignInStore(getSharedPreferences(AuthKitLauncher.PREFS_NAME, Context.MODE_PRIVATE)).load()
        val completion = pending?.completion?.let { ComponentName.unflattenFromString(it) }
        if (redirect != null && completion != null) {
            startActivity(
                Intent()
                    .setComponent(completion)
                    .addFlags(Intent.FLAG_ACTIVITY_CLEAR_TOP or Intent.FLAG_ACTIVITY_SINGLE_TOP)
                    .putExtra(AuthKitLauncher.EXTRA_REDIRECT, redirect.toString()),
            )
        }
        finish()
    }
}

// @oagen-ignore-file
package com.workos.android.authkit

import android.app.Activity
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.test.core.app.ApplicationProvider
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class AuthKitRedirectActivityTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val store = PendingSignInStore(context.getSharedPreferences(AuthKitLauncher.PREFS_NAME, Context.MODE_PRIVATE))
    private val redirect = Uri.parse("myapp://callback?code=code_123&state=state_456")

    @Test
    fun `forwards the redirect to the completion Activity and finishes`() {
        val completion = ComponentName(context, Activity::class.java)
        store.save(PendingSignIn("verifier", "state_456", "myapp://callback", 1L, completion.flattenToString()))

        val activity =
            Robolectric
                .buildActivity(AuthKitRedirectActivity::class.java, Intent(Intent.ACTION_VIEW, redirect))
                .create()
                .get()

        val started = assertNotNull(shadowOf(activity).nextStartedActivity)
        assertEquals(completion, started.component)
        assertEquals(redirect.toString(), started.getStringExtra(AuthKitLauncher.EXTRA_REDIRECT))
        assertTrue(started.flags and Intent.FLAG_ACTIVITY_CLEAR_TOP != 0)
        assertTrue(started.flags and Intent.FLAG_ACTIVITY_SINGLE_TOP != 0)
        assertTrue(activity.isFinishing)
    }

    @Test
    fun `finishes without forwarding when nothing is pending`() {
        val activity =
            Robolectric
                .buildActivity(AuthKitRedirectActivity::class.java, Intent(Intent.ACTION_VIEW, redirect))
                .create()
                .get()

        assertNull(shadowOf(activity).nextStartedActivity)
        assertTrue(activity.isFinishing)
    }

    @Test
    fun `finishes without forwarding when the pending sign-in has no completion`() {
        store.save(PendingSignIn("verifier", "state_456", "myapp://callback", 1L, null))

        val activity =
            Robolectric
                .buildActivity(AuthKitRedirectActivity::class.java, Intent(Intent.ACTION_VIEW, redirect))
                .create()
                .get()

        assertNull(shadowOf(activity).nextStartedActivity)
        assertTrue(activity.isFinishing)
    }
}

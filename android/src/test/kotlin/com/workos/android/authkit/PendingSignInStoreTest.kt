// @oagen-ignore-file
package com.workos.android.authkit

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import kotlin.test.assertEquals
import kotlin.test.assertNull

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class PendingSignInStoreTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val prefs = context.getSharedPreferences("test", Context.MODE_PRIVATE)

    @Test
    fun `round-trips through a new store instance`() {
        val pending = PendingSignIn("verifier", "state", "myapp://callback", 1_700_000_000_000L, "pkg/.Main")
        PendingSignInStore(prefs).save(pending)

        assertEquals(pending, PendingSignInStore(prefs).load())
    }

    @Test
    fun `keeps a missing completion as null`() {
        val pending = PendingSignIn("verifier", "state", "myapp://callback", 1L, null)
        PendingSignInStore(prefs).save(pending)

        assertEquals(pending, PendingSignInStore(prefs).load())
    }

    @Test
    fun `clear leaves nothing pending`() {
        val store = PendingSignInStore(prefs)
        store.save(PendingSignIn("verifier", "state", "myapp://callback", 1L, null))
        store.clear()

        assertNull(store.load())
    }
}

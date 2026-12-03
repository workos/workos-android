// @oagen-ignore-file
package com.workos.android.authkit

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.IOException
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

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

    @Test
    fun `clearIfOwned clears only the record it was given`() {
        val store = PendingSignInStore(prefs)
        val first = PendingSignIn("v1", "state_1", "myapp://callback", 1L, null)
        val second = PendingSignIn("v2", "state_2", "myapp://callback", 2L, null)
        store.save(first)
        store.save(second)

        assertFalse(store.isOwned(first))
        assertFalse(store.clearIfOwned(first))
        assertEquals(second, store.load())
        assertTrue(store.clearIfOwned(second))
        assertNull(store.load())
        assertFalse(store.clearIfOwned(second))
    }

    @Test
    fun `a failed write throws instead of looking stored`() {
        val store = PendingSignInStore(FailingPreferences(prefs), "failing")

        val saveError = assertFailsWith<IOException> { store.save(PendingSignIn("v", "s", "myapp://callback", 1L, null)) }
        val clearError = assertFailsWith<IOException> { store.clear() }

        assertEquals("could not write failing", saveError.message)
        assertEquals("could not write failing", clearError.message)
        assertNull(store.load())
    }
}

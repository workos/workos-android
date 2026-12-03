// @oagen-ignore-file
package com.workos.android.authkit

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.workos.android.helpers.PublicClient
import com.workos.android.helpers.SessionManager
import kotlinx.coroutines.runBlocking
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.IOException
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class KeystoreSessionStoreTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val softwareKey: SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

    private fun store(): KeystoreSessionStore = KeystoreSessionStore(context, "client_123", keyProvider = { softwareKey })

    private fun failingStore(): KeystoreSessionStore =
        KeystoreSessionStore(
            prefs = FailingPreferences(context.getSharedPreferences("failing", Context.MODE_PRIVATE)),
            prefsName = "failing",
            keyProvider = { softwareKey },
        )

    @Test
    fun `a failed write throws instead of looking stored`() {
        runBlocking {
            val store = failingStore()

            val saveError = assertFailsWith<IOException> { store.save("session") }
            val clearError = assertFailsWith<IOException> { store.clear() }

            assertEquals("could not write failing", saveError.message)
            assertEquals("could not write failing", clearError.message)
            assertNull(store.load())
        }
    }

    @Test
    fun `SessionManager signOut propagates a failed clear`() {
        runBlocking {
            val sessions = SessionManager(PublicClient.create(clientId = "client_123"), failingStore())

            assertFailsWith<IOException> { sessions.signOut() }
        }
    }

    @Test
    fun `round-trips a session through a new store instance`() {
        runBlocking {
            store().save("""{"access_token":"a","refresh_token":"r"}""")

            assertEquals("""{"access_token":"a","refresh_token":"r"}""", store().load())
        }
    }

    @Test
    fun `clear leaves no session`() {
        runBlocking {
            val store = store()
            store.save("session")
            store.clear()

            assertNull(store.load())
        }
    }

    @Test
    fun `a tampered ciphertext reads as no session`() {
        runBlocking {
            store().save("session")
            val prefs = context.getSharedPreferences("${KeystoreSessionStore.DEFAULT_PREFS_NAME}.client_123", Context.MODE_PRIVATE)
            val ciphertext = prefs.getString("ciphertext", null)!!
            prefs.edit().putString("ciphertext", ciphertext.dropLast(4) + "AAAA").commit()

            assertNull(store().load())
        }
    }

    @Test
    fun `every save uses a fresh IV`() {
        runBlocking {
            val prefs = context.getSharedPreferences("${KeystoreSessionStore.DEFAULT_PREFS_NAME}.client_123", Context.MODE_PRIVATE)
            val store = store()
            store.save("session")
            val first = prefs.getString("iv", null)
            store.save("session")

            assertNotEquals(first, prefs.getString("iv", null))
        }
    }

    @Test
    fun `the preferences file is keyed on the client ID`() {
        runBlocking {
            store().save("session")

            val prefs = context.getSharedPreferences("${KeystoreSessionStore.DEFAULT_PREFS_NAME}.client_123", Context.MODE_PRIVATE)
            assertTrue(prefs.contains("ciphertext"))
            assertNull(store().let { KeystoreSessionStore(context, "client_other", keyProvider = { softwareKey }).load() })
        }
    }
}

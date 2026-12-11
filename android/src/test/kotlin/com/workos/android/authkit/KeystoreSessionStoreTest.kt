// @oagen-ignore-file
package com.workos.android.authkit

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.workos.android.helpers.PublicClient
import com.workos.android.helpers.SessionManager
import com.workos.android.helpers.SessionState
import kotlinx.coroutines.runBlocking
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.IOException
import java.security.ProviderException
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class KeystoreSessionStoreTest {
    private val context: Context = ApplicationProvider.getApplicationContext()
    private val softwareKey: SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

    private fun store(): KeystoreSessionStore = KeystoreSessionStore(context, "client_123", keyProvider = { softwareKey })

    /** A store whose key provider fails [failures] times, as a Keystore that does not answer, and then works. */
    private fun flakyStore(failures: Int): KeystoreSessionStore {
        var left = failures
        return KeystoreSessionStore(
            context,
            "client_123",
            keyProvider = {
                if (left-- > 0) throw ProviderException("Keystore not available")
                softwareKey
            },
        )
    }

    /**
     * The exception the store threw: the one whose cause is the key failure.
     * `withContext` can hand the caller a copy that has the original as its
     * cause, so the test looks down the chain.
     */
    private fun IOException.thrownByStore(): Throwable =
        generateSequence<Throwable>(this) { it.cause }.first { it.cause is ProviderException }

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
    fun `a value that is not base-64 reads as no session`() {
        runBlocking {
            store().save("session")
            val prefs = context.getSharedPreferences("${KeystoreSessionStore.DEFAULT_PREFS_NAME}.client_123", Context.MODE_PRIVATE)
            prefs.edit().putString("ciphertext", "not base-64!").commit()

            assertNull(store().load())
        }
    }

    @Test
    fun `a session written under a lost key reads as no session`() {
        runBlocking {
            store().save("session")
            val otherKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

            assertNull(KeystoreSessionStore(context, "client_123", keyProvider = { otherKey }).load())
        }
    }

    @Test
    fun `a key failure throws and keeps the stored session`() {
        runBlocking {
            store().save("session")
            val flaky = flakyStore(failures = 1)

            val error = assertFailsWith<IOException> { flaky.load() }

            assertEquals("could not read ${KeystoreSessionStore.DEFAULT_PREFS_NAME}.client_123", error.thrownByStore().message)
            // The value stays, and the same store reads it when the key is back.
            assertEquals("session", flaky.load())
        }
    }

    @Test
    fun `SessionManager restore signs nobody out when the key is not available`() {
        runBlocking {
            store().save("""{"access_token":"a","refresh_token":"r"}""")
            val sessions = SessionManager(PublicClient.create(clientId = "client_123"), flakyStore(failures = 1))

            assertFailsWith<IOException> { sessions.restore() }
            assertEquals(SessionState.Unknown, sessions.state.value)

            assertIs<SessionState.SignedIn>(sessions.restore())
        }
    }

    @Test
    fun `a failed encryption throws an IOException and stores nothing`() {
        runBlocking {
            val flaky = flakyStore(failures = 1)

            val error = assertFailsWith<IOException> { flaky.save("session") }

            assertEquals("could not encrypt ${KeystoreSessionStore.DEFAULT_PREFS_NAME}.client_123", error.thrownByStore().message)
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

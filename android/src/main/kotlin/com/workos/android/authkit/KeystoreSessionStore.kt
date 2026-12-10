// @oagen-ignore-file
package com.workos.android.authkit

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import com.workos.android.helpers.SessionStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.IOException
import java.security.InvalidAlgorithmParameterException
import java.security.KeyStore
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * A [SessionStore] that keeps the session AES-GCM encrypted in private
 * SharedPreferences, with the key in the Android Keystore.
 *
 * The store is keyed on the [clientId]: the key alias and the preferences file
 * both carry it, so two WorkOS applications in one app keep separate sessions.
 * The iOS Keychain store keys on the client ID the same way.
 *
 * The key needs no user authentication, so a device without a lock screen
 * works too.
 *
 * A read separates a lost session from a failed read. The session is lost
 * when no retry can decrypt the value: the key is gone, the Keystore
 * invalidated the key, or something changed the preferences. The read then
 * returns no session. Every other failure throws an [IOException] and keeps
 * the stored value, for example when the Keystore does not answer. The
 * session is still there, so the app can read again later.
 * [com.workos.android.helpers.SessionManager] passes the exception on and
 * signs nobody out.
 *
 * Every write is synchronous (`commit`), and a write that fails throws an
 * [IOException], so a caller never takes a session as stored when it is not.
 *
 * [keyProvider] exists for tests, which pass a software key. Production code
 * keeps the default, the Keystore.
 */
public class KeystoreSessionStore internal constructor(
    private val prefs: SharedPreferences,
    private val prefsName: String,
    keyProvider: () -> SecretKey,
) : SessionStore {
    public constructor(
        context: Context,
        clientId: String,
        keyAlias: String = "$DEFAULT_KEY_ALIAS.$clientId",
        prefsName: String = "$DEFAULT_PREFS_NAME.$clientId",
        keyProvider: () -> SecretKey = { keystoreKey(keyAlias) },
    ) : this(
        prefs = context.applicationContext.getSharedPreferences(prefsName, Context.MODE_PRIVATE),
        prefsName = prefsName,
        keyProvider = keyProvider,
    )

    private val key: SecretKey by lazy(keyProvider)

    /**
     * The stored session, or `null` when there is none or no retry can decrypt it.
     *
     * @throws IOException when the read fails and the session can still be there; the stored value stays.
     */
    override suspend fun load(): String? =
        withContext(Dispatchers.IO) {
            val iv = prefs.getString(KEY_IV, null) ?: return@withContext null
            val ciphertext = prefs.getString(KEY_CIPHERTEXT, null) ?: return@withContext null
            // A value that is not base-64 did not come from this store. No retry can read it.
            val ivBytes = decodeOrNull(iv) ?: return@withContext null
            val ciphertextBytes = decodeOrNull(ciphertext) ?: return@withContext null
            try {
                val cipher = Cipher.getInstance(TRANSFORMATION)
                cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, ivBytes))
                String(cipher.doFinal(ciphertextBytes), Charsets.UTF_8)
            } catch (e: Exception) {
                if (isLost(e)) null else throw IOException("could not read $prefsName", e)
            }
        }

    /** @throws IOException when the session could not be encrypted, or the preferences could not be written. */
    override suspend fun save(serialized: String) {
        withContext(Dispatchers.IO) {
            val cipher: Cipher
            val ciphertext: ByteArray
            try {
                cipher = Cipher.getInstance(TRANSFORMATION)
                cipher.init(Cipher.ENCRYPT_MODE, key)
                ciphertext = cipher.doFinal(serialized.toByteArray(Charsets.UTF_8))
            } catch (e: Exception) {
                throw IOException("could not encrypt $prefsName", e)
            }
            write(
                prefs
                    .edit()
                    .putString(KEY_IV, Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
                    .putString(KEY_CIPHERTEXT, Base64.encodeToString(ciphertext, Base64.NO_WRAP)),
            )
        }
    }

    /** @throws IOException when the preferences could not be written. */
    override suspend fun clear() {
        withContext(Dispatchers.IO) {
            write(
                prefs
                    .edit()
                    .remove(KEY_IV)
                    .remove(KEY_CIPHERTEXT),
            )
        }
    }

    private fun write(editor: SharedPreferences.Editor) {
        if (!editor.commit()) throw IOException("could not write $prefsName")
    }

    public companion object {
        /** The prefix of the default Keystore alias; the client ID follows it. */
        public const val DEFAULT_KEY_ALIAS: String = "com.workos.android.session"

        /** The prefix of the default SharedPreferences file name; the client ID follows it. */
        public const val DEFAULT_PREFS_NAME: String = "com.workos.android.session"

        private const val KEY_IV = "iv"
        private const val KEY_CIPHERTEXT = "ciphertext"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val TAG_BITS = 128
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"

        private fun decodeOrNull(value: String): ByteArray? =
            try {
                Base64.decode(value, Base64.NO_WRAP)
            } catch (e: IllegalArgumentException) {
                null
            }

        /**
         * Whether [e] proves that no retry can decrypt the stored value.
         *
         * - [AEADBadTagException]: the key is not the key that wrote the value,
         *   or something changed the value. When a Keystore key is gone, the
         *   next use makes a new key, and the read ends here.
         * - [InvalidAlgorithmParameterException]: the stored IV is not one that
         *   this store writes.
         * - [KeyPermanentlyInvalidatedException]: the Keystore retired the key.
         *
         * Every other failure can go away, for example a Keystore that does not
         * answer. Such a failure has another type, for example an
         * `InvalidKeyException` or a `ProviderException`, and is not a loss.
         */
        private fun isLost(e: Exception): Boolean =
            e is AEADBadTagException ||
                e is InvalidAlgorithmParameterException ||
                e is KeyPermanentlyInvalidatedException

        /** The AES-256 key under [alias] in the Android Keystore, generated on first use. */
        private fun keystoreKey(alias: String): SecretKey {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            (keyStore.getKey(alias, null) as? SecretKey)?.let { return it }
            val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            generator.init(
                KeyGenParameterSpec
                    .Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .setUserAuthenticationRequired(false)
                    .build(),
            )
            return generator.generateKey()
        }
    }
}

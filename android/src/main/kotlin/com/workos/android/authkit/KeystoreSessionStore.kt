// @oagen-ignore-file
package com.workos.android.authkit

import android.content.Context
import android.content.SharedPreferences
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import com.workos.android.helpers.SessionStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.IOException
import java.security.KeyStore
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
 * works too. A value that fails to decrypt, for example after the key was lost
 * or the preferences were edited, reads as no session.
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

    override suspend fun load(): String? =
        withContext(Dispatchers.IO) {
            val iv = prefs.getString(KEY_IV, null) ?: return@withContext null
            val ciphertext = prefs.getString(KEY_CIPHERTEXT, null) ?: return@withContext null
            runCatching {
                val cipher = Cipher.getInstance(TRANSFORMATION)
                cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, Base64.decode(iv, Base64.NO_WRAP)))
                String(cipher.doFinal(Base64.decode(ciphertext, Base64.NO_WRAP)), Charsets.UTF_8)
            }.getOrNull()
        }

    /** @throws IOException when the preferences could not be written. */
    override suspend fun save(serialized: String) {
        withContext(Dispatchers.IO) {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, key)
            val ciphertext = cipher.doFinal(serialized.toByteArray(Charsets.UTF_8))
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

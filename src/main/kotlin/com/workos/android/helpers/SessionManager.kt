// @oagen-ignore-file
package com.workos.android.helpers

import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import com.workos.android.NetworkException
import com.workos.android.WorkOSException
import com.workos.android.internal.workosJson
import com.workos.android.models.AuthenticateResponse
import com.workos.android.models.AuthenticateResponseImpersonator
import com.workos.android.models.User
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable

/**
 * Where a [SessionManager] keeps the session between launches.
 *
 * The manager writes one opaque JSON string and reads it back. The app decides
 * where it lives: EncryptedSharedPreferences, DataStore, or any other store the
 * app trusts with a refresh token. Never log the value.
 */
public interface SessionStore {
    /** The value of the last [save], or `null` after [clear] or before any save. */
    public suspend fun load(): String?

    /** Replace the stored value. Must complete before it returns. */
    public suspend fun save(serialized: String)

    /** Remove the stored value. */
    public suspend fun clear()
}

/** A [SessionStore] that lives in memory. For tests and prototypes only. */
public class InMemorySessionStore : SessionStore {
    @Volatile
    private var value: String? = null

    override suspend fun load(): String? = value

    override suspend fun save(serialized: String) {
        value = serialized
    }

    override suspend fun clear() {
        value = null
    }
}

/** The tokens of a signed-in session, as a [SessionManager] stores them. */
@Serializable
public data class SessionTokens(
    @SerialName("access_token") public val accessToken: String,
    @SerialName("refresh_token") public val refreshToken: String,
    public val user: User? = null,
    public val impersonator: AuthenticateResponseImpersonator? = null,
)

/** What a [SessionManager] knows about the session. */
public sealed class SessionState {
    /** The store has not been read yet. [SessionManager.restore] moves on from here. */
    public data object Unknown : SessionState()

    /** No session. The user must sign in. */
    public data object SignedOut : SessionState()

    /** A session with stored tokens. */
    public data class SignedIn(
        public val tokens: SessionTokens,
    ) : SessionState()
}

/** A misuse of [SessionManager], as opposed to an API failure, which comes back as a [RefreshOutcome]. */
public sealed class SessionManagerException(
    message: String,
) : RuntimeException(message) {
    /** [SessionManager.refresh] was called with no stored session. */
    public object NotSignedIn : SessionManagerException("no session is stored") {
        private fun readResolve(): Any = NotSignedIn
    }
}

/** The result of [SessionManager.refresh]. */
public sealed class RefreshOutcome {
    /** The API issued a new token pair. It is stored and published. */
    public data class Refreshed(
        public val tokens: SessionTokens,
    ) : RefreshOutcome()

    /**
     * The refresh did not reach a verdict: a network failure, a 5xx, or a 429
     * after the retries ran out. The stored tokens are unchanged and still valid
     * on the server. Try again later.
     */
    public data class Kept(
        public val tokens: SessionTokens,
        public val cause: WorkOSException,
    ) : RefreshOutcome()

    /**
     * The API answered `invalid_grant`: the refresh token is expired, revoked, or
     * retired. The store is cleared and the user is signed out.
     */
    public data class SignedOut(
        public val cause: WorkOSException,
    ) : RefreshOutcome()
}

/**
 * Keeps a public client's session: stores the tokens, hands out a valid access
 * token, refreshes it when it expires, and signs the user out only when the API
 * says the session is gone.
 *
 * ```kotlin
 * val session = SessionManager(client = workos, store = myKeystoreBackedStore)
 * session.restore()                               // at launch
 * session.signIn(workos.authenticateWithCode(...)) // after the redirect
 * val token = session.accessToken()               // before each call to your backend
 * ```
 *
 * Policy, in one place:
 *
 * - An access token is refreshed when its `exp` claim is within
 *   [refreshLeewaySeconds] of now. The claim is read without verification; the
 *   API signed the token, and this device is not the audience that must verify it.
 * - `invalid_grant` is the only error that signs the user out. Every other
 *   [WorkOSException], every [NetworkException] included, keeps the session, since
 *   the refresh token is still valid on the server.
 * - The API keeps the previous refresh token usable until the new one is used,
 *   plus a short grace period. So a retry that sends the same token again, after
 *   a timeout or a lost response, gets the current token pair back. The transport
 *   already retries that way.
 * - Concurrent callers share one refresh. The second caller waits for the first
 *   and reads the new token instead of refreshing again.
 * - The store is written before [state] changes, on every path, so an observer
 *   never sees a session the store does not hold.
 *
 * [restore] runs on first use when the app did not call it.
 *
 * @param refreshLeewaySeconds How long before `exp` a token counts as expired.
 * @param now The current time in seconds since the epoch. Replace it in tests.
 */
public class SessionManager(
    private val client: PublicClient,
    private val store: SessionStore,
    private val refreshLeewaySeconds: Long = DEFAULT_REFRESH_LEEWAY_SECONDS,
    private val now: () -> Long = { System.currentTimeMillis() / MILLIS_PER_SECOND },
) {
    private val mutableState = MutableStateFlow<SessionState>(SessionState.Unknown)
    private val refreshMutex = Mutex()

    /** The current session. Starts at [SessionState.Unknown] until [restore] runs. */
    public val state: StateFlow<SessionState> = mutableState.asStateFlow()

    /**
     * Read the store and publish what it holds: [SessionState.SignedIn] when it
     * holds tokens, [SessionState.SignedOut] otherwise. A value that does not
     * decode counts as no session and is cleared.
     */
    public suspend fun restore(): SessionState {
        val stored = store.load()
        val tokens = stored?.let { decode(it) }
        if (stored != null && tokens == null) store.clear()
        val next = if (tokens == null) SessionState.SignedOut else SessionState.SignedIn(tokens)
        mutableState.value = next
        return next
    }

    /** Store and publish the tokens of a code or device exchange [response]. */
    public suspend fun signIn(response: AuthenticateResponse): SessionTokens {
        val tokens = response.toTokens()
        persist(tokens)
        return tokens
    }

    /**
     * A valid access token, or `null` when the user is signed out.
     *
     * Returns the stored token while it is valid. Refreshes first when it is
     * expired or about to expire. When the refresh fails without a verdict, this
     * throws the [WorkOSException] and keeps the session, so the caller can try
     * again later. When the API answers `invalid_grant`, this signs the user out
     * and returns `null`.
     */
    public suspend fun accessToken(): String? {
        val current = currentTokens() ?: return null
        if (!isExpired(current.accessToken)) return current.accessToken
        val outcome =
            refreshMutex.withLock {
                // Another caller may have refreshed while this one waited for the lock.
                val latest = currentTokens() ?: return null
                if (!isExpired(latest.accessToken)) return latest.accessToken
                exchange(latest)
            }
        return when (outcome) {
            is RefreshOutcome.Refreshed -> outcome.tokens.accessToken
            is RefreshOutcome.Kept -> throw outcome.cause
            is RefreshOutcome.SignedOut -> null
        }
    }

    /**
     * Exchange the stored refresh token for a new pair now, whether or not the
     * access token has expired. See [RefreshOutcome] for the three results. An
     * API failure is always returned, never thrown. A failure of the [SessionStore]
     * propagates as it is, so a state the store does not hold is never published.
     *
     * @throws SessionManagerException.NotSignedIn when there is no stored session.
     */
    public suspend fun refresh(): RefreshOutcome =
        refreshMutex.withLock {
            val current = currentTokens() ?: throw SessionManagerException.NotSignedIn
            exchange(current)
        }

    /** Clear the store and publish [SessionState.SignedOut]. Makes no API call. */
    public suspend fun signOut() {
        store.clear()
        mutableState.value = SessionState.SignedOut
    }

    private suspend fun currentTokens(): SessionTokens? {
        if (mutableState.value is SessionState.Unknown) restore()
        return (mutableState.value as? SessionState.SignedIn)?.tokens
    }

    private suspend fun exchange(current: SessionTokens): RefreshOutcome {
        val response =
            try {
                client.authenticateWithRefreshToken(
                    refreshToken = current.refreshToken,
                    organizationId = organizationId(current.accessToken),
                )
            } catch (e: WorkOSException) {
                if (e.code == INVALID_GRANT) {
                    store.clear()
                    mutableState.value = SessionState.SignedOut
                    return RefreshOutcome.SignedOut(e)
                }
                return RefreshOutcome.Kept(current, e)
            }
        val tokens = response.toTokens()
        persist(tokens)
        return RefreshOutcome.Refreshed(tokens)
    }

    private suspend fun persist(tokens: SessionTokens) {
        store.save(workosJson.encodeToString(SessionTokens.serializer(), tokens))
        mutableState.value = SessionState.SignedIn(tokens)
    }

    private fun isExpired(accessToken: String): Boolean {
        val expiresAt = claims(accessToken)?.expirationTime?.time?.div(MILLIS_PER_SECOND) ?: return true
        return expiresAt <= now() + refreshLeewaySeconds
    }

    private fun organizationId(accessToken: String): String? =
        claims(accessToken)?.let { runCatching { it.getStringClaim(ORGANIZATION_CLAIM) }.getOrNull() }

    private companion object {
        const val DEFAULT_REFRESH_LEEWAY_SECONDS = 30L
        const val MILLIS_PER_SECOND = 1000L
        const val INVALID_GRANT = "invalid_grant"
        const val ORGANIZATION_CLAIM = "org_id"

        /** The claims of a token, read without verification; `null` when it does not parse. */
        fun claims(token: String): JWTClaimsSet? = runCatching { SignedJWT.parse(token).jwtClaimsSet }.getOrNull()

        fun decode(serialized: String): SessionTokens? =
            runCatching { workosJson.decodeFromString(SessionTokens.serializer(), serialized) }.getOrNull()

        fun AuthenticateResponse.toTokens(): SessionTokens =
            SessionTokens(
                accessToken = accessToken,
                refreshToken = refreshToken,
                user = user,
                impersonator = impersonator,
            )
    }
}

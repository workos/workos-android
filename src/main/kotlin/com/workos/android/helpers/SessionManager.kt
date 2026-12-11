// @oagen-ignore-file
package com.workos.android.helpers

import com.workos.android.NetworkException
import com.workos.android.WorkOSException
import com.workos.android.internal.workosJson
import com.workos.android.models.AuthenticateResponse
import com.workos.android.models.AuthenticateResponseImpersonator
import com.workos.android.models.User
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import java.util.Base64

/**
 * Where a [SessionManager] keeps the session between launches.
 *
 * The manager writes one opaque JSON string and reads it back. The app decides
 * where it lives: EncryptedSharedPreferences, DataStore, or any other store the
 * app trusts with a refresh token. Never log the value.
 */
public interface SessionStore {
    /**
     * The value of the last [save], or `null` after [clear] or before any save.
     *
     * Return `null` only when there is no session. When the read fails and the
     * value can still be there, throw. The manager reads `null` as signed out,
     * and passes an exception on with the session kept.
     */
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

    /**
     * [SessionManager.accessToken] saw the session change twice while it ran, and
     * the token that stands is expired. Try again.
     */
    public object SessionChanged : SessionManagerException("the session changed repeatedly while a token was requested; try again") {
        private fun readResolve(): Any = SessionChanged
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

    /**
     * The session changed while the refresh ran: a sign-out or a new sign-in. The
     * result was discarded. The current [SessionManager.state] stands.
     */
    public data object Superseded : RefreshOutcome()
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
 * - Concurrent callers share one refresh. The first caller runs it; every caller
 *   that arrives while it runs waits for the same result, a failure included,
 *   so a failed refresh is not repeated by each waiter. The refresh runs under
 *   [NonCancellable], so a cancelled UI coroutine does not abort a refresh that
 *   other callers wait on; the transport timeout bounds it.
 * - A sign-out or a sign-in during a refresh wins. The refresh compares a
 *   generation counter when its answer arrives and discards the answer when the
 *   session changed meanwhile ([RefreshOutcome.Superseded]), so a refresh can
 *   never bring back a session the user left. A sign-in or a sign-out that
 *   lands during a [restore] wins the same way: the restore then publishes
 *   nothing and returns the state that stands.
 * - The store is written before [state] changes, on every path, so an observer
 *   never sees a session the store does not hold. A cancelled caller still
 *   completes the write it started: once a session change begins, the store
 *   write and the publish run together under [NonCancellable], so the store and
 *   the published state never disagree. The store read in [restore] and the
 *   network call stay cancellable.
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

    /**
     * Guards every store write, every publish, [generation] and [inFlight]. The
     * API call never runs under it, so a sign-out never waits for the network.
     */
    private val stateMutex = Mutex()

    /** Incremented on every publish. A refresh compares it to detect a session change. */
    private var generation = 0L

    /** The refresh the current leader runs, for every caller that arrives meanwhile. */
    private var inFlight: CompletableDeferred<RefreshOutcome>? = null

    /** The current session. Starts at [SessionState.Unknown] until [restore] runs. */
    public val state: StateFlow<SessionState> = mutableState.asStateFlow()

    /**
     * Read the store and publish what it holds: [SessionState.SignedIn] when it
     * holds tokens, [SessionState.SignedOut] otherwise. A value that does not
     * decode counts as no session and is cleared.
     *
     * A read that throws signs nobody out. This call passes the exception on,
     * publishes nothing, and leaves the store as it is, so a later call reads
     * the store again. [accessToken] and [refresh] do the same on first use.
     *
     * The read runs outside the lock. A sign-in, a sign-out, a refresh or another
     * restore that publishes while the read runs wins: this call then publishes
     * nothing and returns the state that stands, so a stale read never replaces a
     * newer session, and two first-use restores publish once.
     */
    public suspend fun restore(): SessionState {
        val started = stateMutex.withLock { generation }
        val stored = store.load()
        val tokens = stored?.let { decode(it) }
        return stateMutex.withLock {
            if (generation != started) return mutableState.value
            withContext(NonCancellable) {
                if (stored != null && tokens == null) store.clear()
                val next = if (tokens == null) SessionState.SignedOut else SessionState.SignedIn(tokens)
                publish(next)
                next
            }
        }
    }

    /** Store and publish the tokens of a code or device exchange [response]. */
    public suspend fun signIn(response: AuthenticateResponse): SessionTokens {
        val tokens = response.toTokens()
        stateMutex.withLock { withContext(NonCancellable) { persistLocked(tokens) } }
        return tokens
    }

    /**
     * A valid access token, or `null` when the user is signed out.
     *
     * Returns the stored token while it is valid. Refreshes first when it is
     * expired or about to expire. When the refresh fails without a verdict, this
     * throws the [WorkOSException] and keeps the session, so the caller can try
     * again later. When the API answers `invalid_grant`, this signs the user out
     * and returns `null`. When the session changed during the refresh, this
     * checks the session that stands from the top, once: signed out gives
     * `null`, a valid token is returned, an expired one is refreshed once more.
     * This never returns a token it has not checked. After two changes in a
     * row it returns the standing token when that one is valid, and throws
     * [SessionManagerException.SessionChanged] when it is expired, rather than
     * loop.
     */
    public suspend fun accessToken(): String? {
        repeat(MAX_ACCESS_TOKEN_ATTEMPTS) {
            val current = currentTokens() ?: return null
            if (!isExpired(current.accessToken)) return current.accessToken
            val outcome =
                try {
                    refreshShared(force = false)
                } catch (e: SessionManagerException.NotSignedIn) {
                    return null
                }
            when (outcome) {
                is RefreshOutcome.Refreshed -> return outcome.tokens.accessToken
                is RefreshOutcome.Kept -> throw outcome.cause
                is RefreshOutcome.SignedOut -> return null
                is RefreshOutcome.Superseded -> Unit // the session changed: check it from the top
            }
        }
        val standing = (mutableState.value as? SessionState.SignedIn)?.tokens?.accessToken ?: return null
        if (!isExpired(standing)) return standing
        throw SessionManagerException.SessionChanged
    }

    /**
     * Exchange the stored refresh token for a new pair now, whether or not the
     * access token has expired. See [RefreshOutcome] for the results. An API
     * failure is always returned, never thrown. A failure of the [SessionStore]
     * propagates as it is, so a state the store does not hold is never published.
     *
     * @throws SessionManagerException.NotSignedIn when there is no stored session.
     */
    public suspend fun refresh(): RefreshOutcome = refreshShared(force = true)

    /** Clear the store and publish [SessionState.SignedOut]. Makes no API call. */
    public suspend fun signOut() {
        stateMutex.withLock {
            withContext(NonCancellable) {
                store.clear()
                publish(SessionState.SignedOut)
            }
        }
    }

    /**
     * Run one refresh for every caller that needs one. The first caller is the
     * leader and runs the exchange; a caller that arrives while it runs awaits the
     * same result. With [force] off, a token that is valid by the time the lock is
     * taken is returned as it is, so a caller that queued behind a refresh does
     * not start a second one.
     */
    private suspend fun refreshShared(force: Boolean): RefreshOutcome {
        // The first-use restore runs before the lock, since its read runs outside
        // it. A restore that lost to a concurrent publish leaves a published
        // state behind, so the state is never Unknown once this returns.
        if (mutableState.value is SessionState.Unknown) restore()
        var leader: CompletableDeferred<RefreshOutcome>? = null
        var snapshot: Snapshot? = null
        val shared =
            stateMutex.withLock {
                inFlight ?: run {
                    val current = (mutableState.value as? SessionState.SignedIn)?.tokens ?: throw SessionManagerException.NotSignedIn
                    if (!force && !isExpired(current.accessToken)) return RefreshOutcome.Refreshed(current)
                    snapshot = Snapshot(current, generation)
                    CompletableDeferred<RefreshOutcome>().also {
                        inFlight = it
                        leader = it
                    }
                }
            }
        val mine = leader ?: return shared.await()
        val captured = checkNotNull(snapshot)
        return withContext(NonCancellable) {
            val result = runCatching { exchange(captured) }
            // Clear the slot before the result is released. A follower that comes
            // back for another refresh, after a Superseded for example, must start
            // a new one, not re-read this completed one.
            stateMutex.withLock { if (inFlight === mine) inFlight = null }
            result.fold(
                onSuccess = { outcome ->
                    mine.complete(outcome)
                    outcome
                },
                onFailure = { failure ->
                    mine.completeExceptionally(failure)
                    throw failure
                },
            )
        }
    }

    private suspend fun exchange(snapshot: Snapshot): RefreshOutcome {
        val response =
            try {
                client.authenticateWithRefreshToken(
                    refreshToken = snapshot.tokens.refreshToken,
                    organizationId = organizationId(snapshot.tokens.accessToken),
                )
            } catch (e: WorkOSException) {
                return stateMutex.withLock {
                    when {
                        generation != snapshot.generation -> RefreshOutcome.Superseded
                        e.code == INVALID_GRANT ->
                            withContext(NonCancellable) {
                                store.clear()
                                publish(SessionState.SignedOut)
                                RefreshOutcome.SignedOut(e)
                            }
                        else -> RefreshOutcome.Kept(snapshot.tokens, e)
                    }
                }
            }
        val tokens = response.toTokens()
        return stateMutex.withLock {
            if (generation != snapshot.generation) {
                RefreshOutcome.Superseded
            } else {
                withContext(NonCancellable) {
                    persistLocked(tokens)
                    RefreshOutcome.Refreshed(tokens)
                }
            }
        }
    }

    private suspend fun currentTokens(): SessionTokens? {
        if (mutableState.value is SessionState.Unknown) restore()
        return (mutableState.value as? SessionState.SignedIn)?.tokens
    }

    private suspend fun persistLocked(tokens: SessionTokens) {
        store.save(workosJson.encodeToString(SessionTokens.serializer(), tokens))
        publish(SessionState.SignedIn(tokens))
    }

    /** Publish under [stateMutex]; every publish is a new generation. */
    private fun publish(next: SessionState) {
        mutableState.value = next
        generation++
    }

    /**
     * A token whose `exp` claim is missing or not a number counts as expired, so
     * the manager tries the refresh token instead of throwing. The casts are safe:
     * `jsonPrimitive` would throw on an object or array.
     */
    private fun isExpired(accessToken: String): Boolean {
        val expiresAt = (claims(accessToken)?.get(EXPIRATION_CLAIM) as? JsonPrimitive)?.longOrNull ?: return true
        return expiresAt <= now() + refreshLeewaySeconds
    }

    private fun organizationId(accessToken: String): String? =
        (claims(accessToken)?.get(ORGANIZATION_CLAIM) as? JsonPrimitive)?.contentOrNull

    /** What a refresh was started from: the tokens it sends and the generation it must still see. */
    private class Snapshot(
        val tokens: SessionTokens,
        val generation: Long,
    )

    private companion object {
        const val DEFAULT_REFRESH_LEEWAY_SECONDS = 30L

        /** How often [accessToken] re-checks after the session changed under it. */
        const val MAX_ACCESS_TOKEN_ATTEMPTS = 2
        const val MILLIS_PER_SECOND = 1000L
        const val INVALID_GRANT = "invalid_grant"
        const val EXPIRATION_CLAIM = "exp"
        const val ORGANIZATION_CLAIM = "org_id"
        const val JWT_PARTS = 3

        /**
         * The claims of a token, read without verification; `null` when it does not
         * parse. The payload is the second base64url segment of a JWS compact
         * serialization (RFC 7515 §3.1). The manager reads `exp` and `org_id` from
         * it to decide when to refresh; the API verifies the token.
         */
        fun claims(token: String): JsonObject? =
            runCatching {
                val parts = token.split('.')
                require(parts.size == JWT_PARTS)
                val payload = Base64.getUrlDecoder().decode(parts[1])
                workosJson.parseToJsonElement(payload.toString(Charsets.UTF_8)).jsonObject
            }.getOrNull()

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

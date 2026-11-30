// @oagen-ignore-file
package com.workos.android

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.JWSSigner
import com.nimbusds.jose.crypto.ECDSASigner
import com.nimbusds.jose.crypto.MACSigner
import com.nimbusds.jose.crypto.RSASSASigner
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.JWK
import com.nimbusds.jose.jwk.OctetSequenceKey
import com.nimbusds.jose.jwk.RSAKey
import com.nimbusds.jose.jwk.gen.ECKeyGenerator
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator
import com.nimbusds.jose.jwk.source.JWKSource
import com.nimbusds.jose.proc.SecurityContext
import com.nimbusds.jose.util.Base64URL
import com.nimbusds.jwt.JWTClaimsSet
import com.nimbusds.jwt.SignedJWT
import com.workos.android.helpers.AccessTokenKeySelector
import com.workos.android.helpers.AuthenticateSessionFailureReason
import com.workos.android.helpers.AuthenticateSessionResult
import com.workos.android.helpers.Iron
import com.workos.android.helpers.SessionCookieData
import com.workos.android.helpers.encodeSessionCookie
import com.workos.android.helpers.session
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.jupiter.api.Test
import java.security.Key
import java.security.PrivateKey
import java.security.Signature
import java.util.Date
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

private const val PASSWORD = "this-is-at-least-thirty-two-chars!"

/** Generated once. RSA key generation is the slowest step in this suite. */
private val rsaSigningKey: RSAKey = RSAKeyGenerator(2048).keyID("test-rsa-key-1").generate()

private val ecSigningKey: ECKey = ECKeyGenerator(Curve.P_256).keyID("test-ec-key-1").generate()

/** A published EC key on a curve that ES256 does not use. */
private val p384Key: ECKey = ECKeyGenerator(Curve.P_384).keyID("test-p384-key-1").generate()

/** The result that each rejected access token must give. */
private val invalidJwt = AuthenticateSessionResult.Failure(AuthenticateSessionFailureReason.INVALID_JWT)

/** A public Ed25519 key: the example key of RFC 8037, appendix A.2. */
private const val OKP_JWK =
    """{"kty":"OKP","crv":"Ed25519","kid":"test-okp-key-1","use":"sig","alg":"EdDSA","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"""

/** An ML-DSA-44 public key with the key type AKP. The `pub` bytes are filler: the SDK must not read them. */
private val akpJwk =
    """{"kty":"AKP","alg":"ML-DSA-44","kid":"test-akp-key-1","use":"sig","pub":"${Base64URL.encode(ByteArray(1312) { it.toByte() })}"}"""

/** A key type that no JOSE library knows. */
private const val UNKNOWN_KTY_JWK =
    """{"kty":"FUTURE","kid":"test-future-key-1","alg":"FUTURE-1","params":{"a":[1,2,3],"b":true,"c":1.5}}"""

/** An EC key that has no `x` member and no `y` member. */
private const val EC_JWK_WITHOUT_COORDINATES =
    """{"kty":"EC","crv":"P-256","kid":"test-broken-ec-key-1","use":"sig","alg":"ES256"}"""

/** An EC key on a curve that the JOSE library does not know. The coordinates are filler. */
private val ecJwkOnUnknownCurve =
    """{"kty":"EC","crv":"brainpoolP256r1","kid":"test-brainpool-key-1","x":"${Base64URL.encode(ByteArray(32) { 1 })}","y":"${Base64URL.encode(ByteArray(32) { 2 })}"}"""

/** Gives each JWKS client a client ID of its own. */
private val keySetClientNumber = AtomicInteger()

/** A public RSA JWK with `kty`, `kid`, `n` and `e` only, plus the members in [extra]. */
private fun rsaJwk(
    key: RSAKey = rsaSigningKey,
    extra: Map<String, String> = emptyMap(),
): String =
    buildJsonObject {
        put("kty", "RSA")
        put("kid", key.keyID)
        put("n", key.modulus.toString())
        put("e", key.publicExponent.toString())
        for ((name, value) in extra) put(name, value)
    }.toString()

/** A public EC JWK with `kty`, `crv`, `kid`, `x` and `y` only, plus the members in [extra]. */
private fun ecJwk(
    key: ECKey = ecSigningKey,
    extra: Map<String, String> = emptyMap(),
): String =
    buildJsonObject {
        put("kty", "EC")
        put("crv", key.curve.name)
        put("kid", key.keyID)
        put("x", key.x.toString())
        put("y", key.y.toString())
        for ((name, value) in extra) put(name, value)
    }.toString()

private fun jwks(vararg keys: String): String = """{"keys":[${keys.joinToString(",")}]}"""

/** The claims of a user access token. [extra] adds claims or replaces them. */
private fun sessionClaims(
    expiresInSeconds: Long = 3600,
    extra: Map<String, Any?> = emptyMap(),
): JWTClaimsSet {
    val builder =
        JWTClaimsSet
            .Builder()
            .subject("user_01ABC")
            .expirationTime(Date(System.currentTimeMillis() + expiresInSeconds * 1000))
            .claim("sid", "session_01ABC")
            .claim("auth_time", System.currentTimeMillis() / 1000)
    for ((name, value) in extra) builder.claim(name, value)
    return builder.build()
}

/** A token with [algorithm] and [kid] in its header, signed by [signer]. */
private fun jwt(
    algorithm: JWSAlgorithm,
    kid: String,
    signer: JWSSigner,
    claims: JWTClaimsSet = sessionClaims(),
): String {
    val jwt = SignedJWT(JWSHeader.Builder(algorithm).keyID(kid).build(), claims)
    jwt.sign(signer)
    return jwt.serialize()
}

/** An RS256 token signed by [key]. The header names [kid]. */
private fun rs256Jwt(
    key: RSAKey = rsaSigningKey,
    kid: String = key.keyID,
): String = jwt(JWSAlgorithm.RS256, kid, RSASSASigner(key))

/** An ES256 token signed by [key]. The header names [kid]. */
private fun es256Jwt(
    key: ECKey = ecSigningKey,
    kid: String = key.keyID,
    claims: JWTClaimsSet = sessionClaims(),
): String = jwt(JWSAlgorithm.ES256, kid, ECDSASigner(key), claims)

/** A compact token with [headerJson] as its header. [sign] gets the JWS signing input. */
private fun compactJwt(
    headerJson: String,
    sign: (ByteArray) -> ByteArray,
): String {
    val signingInput = "${Base64URL.encode(headerJson)}.${Base64URL.encode(sessionClaims().toString())}"
    return "$signingInput.${Base64URL.encode(sign(signingInput.toByteArray(Charsets.US_ASCII)))}"
}

/** A signature function for [compactJwt] that uses the JCA [algorithm] directly. */
private fun jcaSignature(
    algorithm: String,
    key: PrivateKey,
): (ByteArray) -> ByteArray =
    { signingInput ->
        Signature.getInstance(algorithm).run {
            initSign(key)
            update(signingInput)
            sign()
        }
    }

private fun signatureOf(token: String): ByteArray = Base64URL(token.substringAfterLast('.')).decode()

private fun withSignature(
    token: String,
    signature: ByteArray,
): String = "${token.substringBeforeLast('.')}.${Base64URL.encode(signature)}"

/**
 * Access token algorithms and JWKS contents, through the public session API.
 *
 * Each case gets a JWKS endpoint and a client ID of its own, so no case reads the
 * key set cache of a different case.
 */
class SessionJwtAlgorithmTest {
    // ---------------------------------------------------------------- accepted tokens

    @Test
    fun `an RS256 access token still authenticates`() =
        runTest {
            val token = rs256Jwt()
            val success = assertIs<AuthenticateSessionResult.Success>(authenticate(token, rsaJwk()))
            assertEquals("session_01ABC", success.sessionId)
            assertEquals(token, success.accessToken)
        }

    @Test
    fun `an ES256 access token authenticates`() =
        runTest {
            val token = es256Jwt()
            val success = assertIs<AuthenticateSessionResult.Success>(authenticate(token, ecJwk()))
            assertEquals("session_01ABC", success.sessionId)
            assertEquals(token, success.accessToken)
        }

    @Test
    fun `RS256 and ES256 tokens authenticate when the JWKS lists the RSA key first`() =
        runTest {
            keySetServer(jwks(rsaJwk(), ecJwk())).use { server ->
                val client = keySetClient(server)
                assertIs<AuthenticateSessionResult.Success>(client.authenticateToken(rs256Jwt()))
                assertIs<AuthenticateSessionResult.Success>(client.authenticateToken(es256Jwt()))
            }
        }

    @Test
    fun `RS256 and ES256 tokens authenticate when the JWKS lists the EC key first`() =
        runTest {
            keySetServer(jwks(ecJwk(), rsaJwk())).use { server ->
                val client = keySetClient(server)
                assertIs<AuthenticateSessionResult.Success>(client.authenticateToken(rs256Jwt()))
                assertIs<AuthenticateSessionResult.Success>(client.authenticateToken(es256Jwt()))
            }
        }

    @Test
    fun `OKP, AKP and unknown key types in the JWKS do not stop verification`() =
        runTest {
            // The keys that the SDK cannot use come first, between and last.
            val keys = jwks(UNKNOWN_KTY_JWK, akpJwk, rsaJwk(), OKP_JWK, ecJwk(), UNKNOWN_KTY_JWK)
            keySetServer(keys).use { server ->
                val client = keySetClient(server)
                assertIs<AuthenticateSessionResult.Success>(client.authenticateToken(rs256Jwt()))
                assertIs<AuthenticateSessionResult.Success>(client.authenticateToken(es256Jwt()))
            }
        }

    @Test
    fun `keys without alg, use, x5c and x5t#S256 verify`() =
        runTest {
            val rsa = rsaJwk()
            val ec = ecJwk()
            for (member in listOf("alg", "use", "x5c", "x5t#S256")) {
                assertFalse(rsa.contains("\"$member\""), rsa)
                assertFalse(ec.contains("\"$member\""), ec)
            }
            assertIs<AuthenticateSessionResult.Success>(authenticate(rs256Jwt(), rsa, ec))
            assertIs<AuthenticateSessionResult.Success>(authenticate(es256Jwt(), rsa, ec))
        }

    @Test
    fun `keys with the alg of the token and use sig verify`() =
        runTest {
            val rsa = rsaJwk(extra = mapOf("alg" to "RS256", "use" to "sig"))
            val ec = ecJwk(extra = mapOf("alg" to "ES256", "use" to "sig"))
            assertIs<AuthenticateSessionResult.Success>(authenticate(rs256Jwt(), rsa, ec))
            assertIs<AuthenticateSessionResult.Success>(authenticate(es256Jwt(), rsa, ec))
        }

    @Test
    fun `malformed keys in the JWKS do not stop verification with the other keys`() =
        runTest {
            val keys =
                jwks(
                    EC_JWK_WITHOUT_COORDINATES,
                    ecJwkOnUnknownCurve,
                    // `x5c` is not a certificate.
                    """{"kty":"RSA","kid":"test-bad-x5c-key-1","n":"${rsaSigningKey.modulus}","e":"AQAB","x5c":["not-a-certificate"]}""",
                    // No modulus.
                    """{"kty":"RSA","kid":"test-broken-rsa-key-1","e":"AQAB"}""",
                    // `x` is a JSON number.
                    """{"kty":"EC","crv":"P-256","kid":"test-broken-ec-key-2","x":12345,"y":"AAAA"}""",
                    // The point is not on the curve.
                    """{"kty":"EC","crv":"P-256","kid":"test-broken-ec-key-3","x":"${ecSigningKey.x}","y":"${ecSigningKey.x}"}""",
                    // No key type.
                    """{"kid":"test-no-kty-key-1"}""",
                    // Entries that are not objects.
                    "\"text\"",
                    "null",
                    "42",
                    "[]",
                    rsaJwk(),
                    ecJwk(),
                )
            keySetServer(keys).use { server ->
                val client = keySetClient(server)
                assertIs<AuthenticateSessionResult.Success>(client.authenticateToken(rs256Jwt()))
                assertIs<AuthenticateSessionResult.Success>(client.authenticateToken(es256Jwt()))
            }
        }

    // ---------------------------------------------------------------- unusable JWKS

    @Test
    fun `a token whose kid names a malformed key is invalid`() =
        runTest {
            // The published EC key signed this token, but the header names the EC entry that has no coordinates.
            val token = es256Jwt(kid = "test-broken-ec-key-1")
            assertEquals(invalidJwt, authenticate(token, rsaJwk(), ecJwk(), EC_JWK_WITHOUT_COORDINATES))
        }

    @Test
    fun `a JWKS document without usable keys gives an invalid token result`() =
        runTest {
            val documents =
                listOf(
                    """{"keys":[]}""",
                    """{"keys":"text"}""",
                    """{"message":"no keys here"}""",
                    "<html>maintenance</html>",
                    "null",
                    "[]",
                )
            for (document in documents) {
                keySetServer(document).use { server ->
                    assertEquals(invalidJwt, keySetClient(server).authenticateToken(rs256Jwt()), document)
                    assertEquals(invalidJwt, keySetClient(server).authenticateToken(es256Jwt()), document)
                }
            }
        }

    @Test
    fun `a JWKS endpoint that answers with an error gives an invalid token result`() =
        runTest {
            for (status in listOf(404, 500, 503)) {
                val server = MockWebServer()
                server.enqueue(MockResponse().setResponseCode(status).setBody("""{"message":"unavailable"}"""))
                server.start()
                server.use {
                    assertEquals(invalidJwt, keySetClient(server).authenticateToken(es256Jwt()), "HTTP $status")
                    assertEquals(1, server.requestCount)
                }
            }
        }

    // ---------------------------------------------------------------- algorithm bound to the key

    @Test
    fun `a key whose alg member differs from the token algorithm does not verify`() =
        runTest {
            val cases =
                listOf(
                    rs256Jwt() to rsaJwk(extra = mapOf("alg" to "RS384")),
                    rs256Jwt() to rsaJwk(extra = mapOf("alg" to "PS256")),
                    rs256Jwt() to rsaJwk(extra = mapOf("alg" to "ES256")),
                    rs256Jwt() to rsaJwk(extra = mapOf("alg" to "rs256")),
                    es256Jwt() to ecJwk(extra = mapOf("alg" to "ES384")),
                    es256Jwt() to ecJwk(extra = mapOf("alg" to "RS256")),
                    es256Jwt() to ecJwk(extra = mapOf("alg" to "es256")),
                )
            for ((token, key) in cases) {
                assertEquals(invalidJwt, authenticate(token, key), key)
            }
        }

    @Test
    fun `a key whose use member is not sig does not verify`() =
        runTest {
            assertEquals(invalidJwt, authenticate(rs256Jwt(), rsaJwk(extra = mapOf("use" to "enc"))))
            assertEquals(invalidJwt, authenticate(es256Jwt(), ecJwk(extra = mapOf("use" to "enc"))))
        }

    @Test
    fun `an RS256 header whose kid names the EC key is rejected`() =
        runTest {
            val kid = ecSigningKey.keyID
            val header = """{"alg":"RS256","kid":"$kid"}"""
            val ecPrivateKey = ecSigningKey.toECPrivateKey()
            val tokens =
                listOf(
                    // A good RSA signature by the published RSA key.
                    rs256Jwt(kid = kid),
                    // A good ECDSA signature by the published EC key, in the raw form and in the DER form.
                    compactJwt(header, jcaSignature("SHA256withECDSAinP1363Format", ecPrivateKey)),
                    compactJwt(header, jcaSignature("SHA256withECDSA", ecPrivateKey)),
                )
            for (token in tokens) {
                assertEquals(invalidJwt, authenticate(token, rsaJwk(), ecJwk()), token)
            }
        }

    @Test
    fun `an ES256 header whose kid names the RSA key is rejected`() =
        runTest {
            val kid = rsaSigningKey.keyID
            val tokens =
                listOf(
                    // A good ECDSA signature by the published EC key.
                    es256Jwt(kid = kid),
                    // A good RSA signature by the published RSA key.
                    compactJwt("""{"alg":"ES256","kid":"$kid"}""", jcaSignature("SHA256withRSA", rsaSigningKey.toRSAPrivateKey())),
                )
            for (token in tokens) {
                assertEquals(invalidJwt, authenticate(token, rsaJwk(), ecJwk()), token)
            }
        }

    @Test
    fun `an HMAC token signed with a public key as the secret is rejected`() =
        runTest {
            val rsaDer = rsaSigningKey.toRSAPublicKey().encoded
            val rsaPem =
                "-----BEGIN PUBLIC KEY-----\n" +
                    java.util.Base64
                        .getMimeEncoder(64, "\n".toByteArray())
                        .encodeToString(rsaDer) +
                    "\n-----END PUBLIC KEY-----\n"
            val secrets =
                listOf(
                    rsaSigningKey.keyID to rsaDer,
                    rsaSigningKey.keyID to rsaPem.toByteArray(),
                    rsaSigningKey.keyID to rsaSigningKey.modulus.decode(),
                    ecSigningKey.keyID to ecSigningKey.toECPublicKey().encoded,
                )
            for ((kid, secret) in secrets) {
                for (algorithm in listOf(JWSAlgorithm.HS256, JWSAlgorithm.HS384, JWSAlgorithm.HS512)) {
                    val token = jwt(algorithm, kid, MACSigner(secret))
                    assertEquals(invalidJwt, authenticate(token, rsaJwk(), ecJwk()), "$algorithm with $kid")
                }
            }
        }

    @Test
    fun `a token with the algorithm none is rejected`() =
        runTest {
            val rsaSignature = jcaSignature("SHA256withRSA", rsaSigningKey.toRSAPrivateKey())
            for (alg in listOf("none", "None", "NONE", "nOnE")) {
                val header = """{"alg":"$alg","kid":"${rsaSigningKey.keyID}"}"""
                // No signature.
                assertEquals(invalidJwt, authenticate(compactJwt(header) { ByteArray(0) }, rsaJwk(), ecJwk()), alg)
                // The RSA signature that a good RS256 token has.
                assertEquals(invalidJwt, authenticate(compactJwt(header, rsaSignature), rsaJwk(), ecJwk()), alg)
            }
        }

    @Test
    fun `an algorithm that is not RS256 or ES256 is rejected although the signature is good`() =
        runTest {
            val keys = arrayOf(rsaJwk(), ecJwk(), ecJwk(p384Key))
            val tokens =
                mapOf(
                    "RS384" to jwt(JWSAlgorithm.RS384, rsaSigningKey.keyID, RSASSASigner(rsaSigningKey)),
                    "RS512" to jwt(JWSAlgorithm.RS512, rsaSigningKey.keyID, RSASSASigner(rsaSigningKey)),
                    "PS256" to jwt(JWSAlgorithm.PS256, rsaSigningKey.keyID, RSASSASigner(rsaSigningKey)),
                    "ES384" to jwt(JWSAlgorithm.ES384, p384Key.keyID, ECDSASigner(p384Key)),
                    // Algorithm names are case-sensitive.
                    "rs256" to
                        compactJwt(
                            """{"alg":"rs256","kid":"${rsaSigningKey.keyID}"}""",
                            jcaSignature("SHA256withRSA", rsaSigningKey.toRSAPrivateKey()),
                        ),
                    "es256" to
                        compactJwt(
                            """{"alg":"es256","kid":"${ecSigningKey.keyID}"}""",
                            jcaSignature("SHA256withECDSAinP1363Format", ecSigningKey.toECPrivateKey()),
                        ),
                )
            for ((name, token) in tokens) {
                assertEquals(invalidJwt, authenticate(token, *keys), name)
            }
        }

    @Test
    fun `an ES256 token whose kid names a P-384 key is rejected`() =
        runTest {
            val keys = arrayOf(rsaJwk(), ecJwk(), ecJwk(p384Key))
            // A good ECDSA SHA-256 signature by the published P-384 key. ES256 is bound to P-256.
            val signedByP384 =
                compactJwt(
                    """{"alg":"ES256","kid":"${p384Key.keyID}"}""",
                    jcaSignature("SHA256withECDSAinP1363Format", p384Key.toECPrivateKey()),
                )
            assertEquals(96, signatureOf(signedByP384).size)
            assertEquals(invalidJwt, authenticate(signedByP384, *keys))
            // A good ES256 signature by the published P-256 key, but the header names the P-384 key.
            assertEquals(invalidJwt, authenticate(es256Jwt(kid = p384Key.keyID), *keys))
        }

    @Test
    fun `the key selector keeps only the keys that agree with the token algorithm`() {
        val otherKeys =
            listOf(
                p384Key.toPublicJWK(),
                JWK.parse(OKP_JWK),
                OctetSequenceKey.Builder(ByteArray(64) { 7 }).keyID("test-oct-key-1").build(),
                JWK.parse(rsaJwk(extra = mapOf("alg" to "RS384"))),
                JWK.parse(rsaJwk(extra = mapOf("alg" to "ES256"))),
                JWK.parse(rsaJwk(extra = mapOf("use" to "enc"))),
                JWK.parse(ecJwk(extra = mapOf("alg" to "ES384"))),
                JWK.parse(ecJwk(extra = mapOf("alg" to "RS256"))),
                JWK.parse(ecJwk(extra = mapOf("use" to "enc"))),
            )
        // This source gives all keys for each request. Thus only the selector can remove a key.
        val allKeys = otherKeys + rsaSigningKey.toPublicJWK() + ecSigningKey.toPublicJWK()
        val selector = AccessTokenKeySelector(JWKSource<SecurityContext> { _, _ -> allKeys })

        assertEquals(
            listOf<Key>(rsaSigningKey.toRSAPublicKey()),
            selector.selectJWSKeys(JWSHeader(JWSAlgorithm.RS256), null),
        )
        assertEquals(
            listOf<Key>(ecSigningKey.toECPublicKey()),
            selector.selectJWSKeys(JWSHeader(JWSAlgorithm.ES256), null),
        )
        val otherAlgorithms =
            listOf(
                JWSAlgorithm.HS256,
                JWSAlgorithm.HS384,
                JWSAlgorithm.HS512,
                JWSAlgorithm.RS384,
                JWSAlgorithm.RS512,
                JWSAlgorithm.PS256,
                JWSAlgorithm.ES384,
                JWSAlgorithm.ES256K,
                JWSAlgorithm.ES512,
                JWSAlgorithm.EdDSA,
                JWSAlgorithm.Ed25519,
                JWSAlgorithm("rs256"),
                JWSAlgorithm("es256"),
            )
        for (algorithm in otherAlgorithms) {
            assertEquals(emptyList(), selector.selectJWSKeys(JWSHeader(algorithm), null), algorithm.name)
        }
    }

    // ---------------------------------------------------------------- key selection by kid

    @Test
    fun `a token with an unknown kid is rejected`() =
        runTest {
            // The published keys signed these tokens. Only the kid is unknown.
            assertEquals(invalidJwt, authenticate(rs256Jwt(kid = "unknown-key"), rsaJwk(), ecJwk()))
            assertEquals(invalidJwt, authenticate(es256Jwt(kid = "unknown-key"), rsaJwk(), ecJwk()))
        }

    @Test
    fun `a token signed by an unpublished EC key is rejected`() =
        runTest {
            val other = ECKeyGenerator(Curve.P_256).keyID(ecSigningKey.keyID).generate()
            assertEquals(invalidJwt, authenticate(es256Jwt(key = other), rsaJwk(), ecJwk()))
        }

    @Test
    fun `an unknown kid refetches the JWKS one time and then the cooldown applies`() =
        runTest {
            keySetServer(jwks(rsaJwk(), ecJwk())).use { server ->
                val client = keySetClient(server)
                repeat(5) {
                    assertEquals(invalidJwt, client.authenticateToken(es256Jwt(kid = "unknown-key")))
                }
                // One request loaded the key set. One more looked for the unknown kid.
                assertEquals(2, server.requestCount)
                // A known kid still verifies with the cached key set.
                assertIs<AuthenticateSessionResult.Success>(client.authenticateToken(es256Jwt()))
                assertEquals(2, server.requestCount)
            }
        }

    @Test
    fun `a key that the JWKS adds later is found with one refetch`() =
        runTest {
            keySetServer(jwks(rsaJwk()), jwks(rsaJwk(), ecJwk())).use { server ->
                val client = keySetClient(server)
                assertIs<AuthenticateSessionResult.Success>(client.authenticateToken(rs256Jwt()))
                assertEquals(1, server.requestCount)
                assertIs<AuthenticateSessionResult.Success>(client.authenticateToken(es256Jwt()))
                assertEquals(2, server.requestCount)
            }
        }

    // ---------------------------------------------------------------- ES256 signatures

    @Test
    fun `a tampered ES256 signature is rejected`() =
        runTest {
            val token = es256Jwt()
            assertIs<AuthenticateSessionResult.Success>(authenticate(token, rsaJwk(), ecJwk()))

            val signature = signatureOf(token)
            assertEquals(64, signature.size)
            val flipped = signature.copyOf().also { it[63] = (it[63].toInt() xor 0x01).toByte() }
            assertEquals(invalidJwt, authenticate(withSignature(token, flipped), rsaJwk(), ecJwk()))

            // A good signature, but for a different payload.
            val parts = token.split(".")
            val otherPayload = Base64URL.encode(sessionClaims(extra = mapOf("sid" to "session_attacker")).toString())
            assertEquals(invalidJwt, authenticate("${parts[0]}.$otherPayload.${parts[2]}", rsaJwk(), ecJwk()))
        }

    @Test
    fun `an ES256 signature that is not 64 bytes is rejected`() =
        runTest {
            val token = es256Jwt()
            val signature = signatureOf(token)
            val der =
                compactJwt(
                    """{"alg":"ES256","kid":"${ecSigningKey.keyID}"}""",
                    jcaSignature("SHA256withECDSA", ecSigningKey.toECPrivateKey()),
                )
            val tokens =
                mapOf(
                    "63 bytes" to withSignature(token, signature.copyOf(63)),
                    "65 bytes, zero byte at the end" to withSignature(token, signature + byteArrayOf(0)),
                    "65 bytes, zero byte at the start" to withSignature(token, byteArrayOf(0) + signature),
                    "128 bytes" to withSignature(token, signature + signature),
                    "empty" to withSignature(token, ByteArray(0)),
                    // The DER form, which JWS does not use.
                    "DER" to der,
                )
            assertTrue(signatureOf(der).size != 64, "the DER form must not be 64 bytes")
            for ((name, candidate) in tokens) {
                assertEquals(invalidJwt, authenticate(candidate, rsaJwk(), ecJwk()), name)
            }
        }

    // ---------------------------------------------------------------- checks that stay

    @Test
    fun `an expired ES256 token is rejected`() =
        runTest {
            val token = es256Jwt(claims = sessionClaims(expiresInSeconds = -120))
            assertEquals(invalidJwt, authenticate(token, rsaJwk(), ecJwk()))
        }

    @Test
    fun `ES256 tokens that are not user access tokens are rejected`() =
        runTest {
            val nonUserClaims =
                listOf(
                    mapOf("sub_profile" to "ai_agent"),
                    mapOf("sub_type" to "authkit"),
                    mapOf("sid" to null),
                    mapOf("auth_time" to null),
                )
            for (claims in nonUserClaims) {
                val token = es256Jwt(claims = sessionClaims(extra = claims))
                assertEquals(invalidJwt, authenticate(token, rsaJwk(), ecJwk()), "accepted $claims")
            }
        }

    @Test
    fun `a token with a crit header is rejected`() =
        runTest {
            val rsaKid = rsaSigningKey.keyID
            val rsaSignature = jcaSignature("SHA256withRSA", rsaSigningKey.toRSAPrivateKey())
            val ecSignature = jcaSignature("SHA256withECDSAinP1363Format", ecSigningKey.toECPrivateKey())

            // RFC 7797: with `b64` false, the signature covers the payload without base64url encoding.
            val b64Header = Base64URL.encode("""{"alg":"RS256","kid":"$rsaKid","b64":false,"crit":["b64"]}""")
            val payload = sessionClaims().toString()
            val b64Signature = rsaSignature("$b64Header.$payload".toByteArray())

            // Each signature is good. Only the `crit` header makes the token invalid.
            val tokens =
                mapOf(
                    "RS256, unknown extension" to
                        compactJwt("""{"alg":"RS256","kid":"$rsaKid","crit":["urn:example:ext"],"urn:example:ext":true}""", rsaSignature),
                    "ES256, unknown extension" to
                        compactJwt(
                            """{"alg":"ES256","kid":"${ecSigningKey.keyID}","crit":["urn:example:ext"],"urn:example:ext":true}""",
                            ecSignature,
                        ),
                    "RS256, empty list" to compactJwt("""{"alg":"RS256","kid":"$rsaKid","crit":[]}""", rsaSignature),
                    "RS256, null" to compactJwt("""{"alg":"RS256","kid":"$rsaKid","crit":null}""", rsaSignature),
                    "RS256, b64 false" to "$b64Header.${Base64URL.encode(payload)}.${Base64URL.encode(b64Signature)}",
                )
            for ((name, token) in tokens) {
                assertEquals(invalidJwt, authenticate(token, rsaJwk(), ecJwk()), name)
            }
        }

    // ---------------------------------------------------------------- helpers

    /**
     * A JWKS endpoint that answers request N with entry N of [documents], and then
     * repeats the last entry.
     */
    private fun keySetServer(vararg documents: String): MockWebServer {
        val served = AtomicInteger()
        val server = MockWebServer()
        server.dispatcher =
            object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse =
                    MockResponse()
                        .setResponseCode(200)
                        .addHeader("Content-Type", "application/json")
                        .setBody(documents[minOf(served.getAndIncrement(), documents.lastIndex)])
            }
        server.start()
        return server
    }

    /**
     * A client that reads its JWKS from [server].
     *
     * The key set cache is keyed by base URL and client ID. A client ID of its own
     * gives each client a cache and a refetch budget of its own, also when a later
     * server gets the port of an earlier server.
     */
    private fun keySetClient(server: MockWebServer) =
        WorkOSClient(
            Configuration(
                apiKey = "sk_test_123",
                baseUrl = server.url("/").toString().trimEnd('/'),
                maxRetries = 0,
                clientId = "client_test_keys_${keySetClientNumber.incrementAndGet()}",
            ),
        )

    /** Authenticate [token] through the public session API, with the real JWKS verifier. */
    private suspend fun WorkOSClient.authenticateToken(token: String): AuthenticateSessionResult {
        val sealed = Iron.seal(encodeSessionCookie(SessionCookieData(token, "tok_r")), PASSWORD)
        return session.authenticateWithSessionCookie(sealed, PASSWORD)
    }

    /** Authenticate [token] against a new JWKS endpoint that publishes [keys]. */
    private suspend fun authenticate(
        token: String,
        vararg keys: String,
    ): AuthenticateSessionResult = keySetServer(jwks(*keys)).use { server -> keySetClient(server).authenticateToken(token) }
}

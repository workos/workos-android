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
import com.nimbusds.jose.jwk.JWKSet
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
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec
import java.util.Date
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

private const val PASSWORD = "this-is-at-least-thirty-two-chars!"

/** Generated once. RSA key generation is the slowest step in this suite. */
private val rsaSigningKey: RSAKey = RSAKeyGenerator(2048).keyID("test-rsa-key-1").generate()

private val rsa3072Key: RSAKey = RSAKeyGenerator(3072).keyID("test-rsa-3072-key-1").generate()

private val rsa4096Key: RSAKey = RSAKeyGenerator(4096).keyID("test-rsa-4096-key-1").generate()

private val ecSigningKey: ECKey = ECKeyGenerator(Curve.P_256).keyID("test-ec-key-1").generate()

/** A published EC key on a curve that ES256 does not use. */
private val p384Key: ECKey = ECKeyGenerator(Curve.P_384).keyID("test-p384-key-1").generate()

/** A published EC key on the curve that ES512 uses. */
private val p521Key: ECKey = ECKeyGenerator(Curve.P_521).keyID("test-p521-key-1").generate()

/** An Ed25519 key pair from the JCA provider of the test runtime. */
private val ed25519KeyPair: KeyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()

private const val ED25519_KID = "test-ed25519-key-1"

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

/** The public key of [ed25519KeyPair] as an OKP JWK with `kty`, `crv`, `kid` and `x` only, plus the members in [extra]. */
private fun ed25519Jwk(extra: Map<String, String> = emptyMap()): String {
    // The last 32 bytes of the X.509 form are the key.
    val x509 = ed25519KeyPair.public.encoded
    return buildJsonObject {
        put("kty", "OKP")
        put("crv", "Ed25519")
        put("kid", ED25519_KID)
        put("x", Base64URL.encode(x509.copyOfRange(x509.size - 32, x509.size)).toString())
        for ((name, value) in extra) put(name, value)
    }.toString()
}

/** A symmetric JWK with `kty`, `kid` and `k` only, plus the members in [extra]. No real JWKS has such an entry. */
private fun octJwk(
    kid: String,
    secret: ByteArray,
    extra: Map<String, String> = emptyMap(),
): String =
    buildJsonObject {
        put("kty", "oct")
        put("kid", kid)
        put("k", Base64URL.encode(secret).toString())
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

/** A token with an RSA [algorithm], signed by [key]. The header names [kid]. */
private fun rsaJwt(
    algorithm: JWSAlgorithm,
    key: RSAKey = rsaSigningKey,
    kid: String = key.keyID,
): String = jwt(algorithm, kid, RSASSASigner(key))

/** A token with an ECDSA [algorithm], signed by [key]. The header names [kid]. */
private fun ecJwt(
    algorithm: JWSAlgorithm,
    key: ECKey,
    kid: String = key.keyID,
): String = jwt(algorithm, kid, ECDSASigner(key))

/** A token with a good Ed25519 signature by [ed25519KeyPair]. The header has [alg] and names [kid]. */
private fun ed25519Jwt(
    alg: String,
    kid: String = ED25519_KID,
): String = compactJwt("""{"alg":"$alg","kid":"$kid"}""", jcaSignature("Ed25519", ed25519KeyPair.private))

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

/** A signature function for [compactJwt]: RSASSA-PSS with [hash], MGF1 with the same hash, and a salt of [saltBytes] bytes. */
private fun pssSignature(
    hash: String,
    saltBytes: Int,
    key: PrivateKey,
): (ByteArray) -> ByteArray =
    { signingInput ->
        Signature.getInstance("RSASSA-PSS").run {
            setParameter(PSSParameterSpec(hash, "MGF1", MGF1ParameterSpec(hash), saltBytes, 1))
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
    fun `RS256 tokens authenticate with RSA keys of 2048, 3072 and 4096 bits`() =
        runTest {
            for ((bits, key) in mapOf(2048 to rsaSigningKey, 3072 to rsa3072Key, 4096 to rsa4096Key)) {
                assertEquals(bits, key.size())
                val token = rs256Jwt(key)
                val success = assertIs<AuthenticateSessionResult.Success>(authenticate(token, rsaJwk(key)), "$bits bits")
                assertEquals(token, success.accessToken)
            }
        }

    @Test
    fun `an ES384 access token authenticates with a P-384 key`() =
        runTest {
            val token = ecJwt(JWSAlgorithm.ES384, p384Key)
            assertEquals(96, signatureOf(token).size)
            val success = assertIs<AuthenticateSessionResult.Success>(authenticate(token, ecJwk(p384Key)))
            assertEquals("session_01ABC", success.sessionId)
            assertEquals(token, success.accessToken)
        }

    @Test
    fun `the published key decides the algorithm and each algorithm of its key type authenticates`() =
        runTest {
            // The JWKS has no `alg` members. The main source of the SDK names none of these algorithms.
            val keys = arrayOf(rsaJwk(), ecJwk(), ecJwk(p384Key), ecJwk(p521Key))
            val tokens =
                mapOf(
                    "RS384" to rsaJwt(JWSAlgorithm.RS384),
                    "RS512" to rsaJwt(JWSAlgorithm.RS512),
                    "PS256" to rsaJwt(JWSAlgorithm.PS256),
                    "PS384" to rsaJwt(JWSAlgorithm.PS384),
                    "PS512" to rsaJwt(JWSAlgorithm.PS512),
                    "ES384" to ecJwt(JWSAlgorithm.ES384, p384Key),
                    "ES512" to ecJwt(JWSAlgorithm.ES512, p521Key),
                )
            assertEquals(132, signatureOf(tokens.getValue("ES512")).size)
            for ((name, token) in tokens) {
                val success = assertIs<AuthenticateSessionResult.Success>(authenticate(token, *keys), name)
                assertEquals(token, success.accessToken, name)
            }
        }

    @Test
    fun `tokens of each key type authenticate from one key set`() =
        runTest {
            keySetServer(jwks(ecJwk(p521Key), rsaJwk(rsa3072Key), ecJwk(p384Key), rsaJwk(), ecJwk())).use { server ->
                val client = keySetClient(server)
                val tokens =
                    listOf(
                        rs256Jwt(),
                        rsaJwt(JWSAlgorithm.PS256, rsa3072Key),
                        es256Jwt(),
                        ecJwt(JWSAlgorithm.ES384, p384Key),
                        ecJwt(JWSAlgorithm.ES512, p521Key),
                    )
                for (token in tokens) {
                    assertIs<AuthenticateSessionResult.Success>(client.authenticateToken(token), token)
                }
                // One request loaded the key set for all tokens.
                assertEquals(1, server.requestCount)
            }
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
    fun `a key with an alg member verifies a token with the same algorithm`() =
        runTest {
            val cases =
                listOf(
                    rsaJwt(JWSAlgorithm.RS384) to rsaJwk(extra = mapOf("alg" to "RS384", "use" to "sig")),
                    rsaJwt(JWSAlgorithm.PS256) to rsaJwk(extra = mapOf("alg" to "PS256", "use" to "sig")),
                    rsaJwt(JWSAlgorithm.PS512) to rsaJwk(extra = mapOf("alg" to "PS512")),
                    ecJwt(JWSAlgorithm.ES384, p384Key) to ecJwk(p384Key, extra = mapOf("alg" to "ES384", "use" to "sig")),
                    ecJwt(JWSAlgorithm.ES512, p521Key) to ecJwk(p521Key, extra = mapOf("alg" to "ES512")),
                )
            for ((token, key) in cases) {
                assertIs<AuthenticateSessionResult.Success>(authenticate(token, key), key)
            }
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

    @Test
    fun `entries that are not usable keys do not stop verification with keys of each type`() =
        runTest {
            val keys =
                jwks(
                    akpJwk,
                    UNKNOWN_KTY_JWK,
                    ecJwkOnUnknownCurve,
                    EC_JWK_WITHOUT_COORDINATES,
                    octJwk("test-oct-key-1", ByteArray(64) { 7 }),
                    "null",
                    rsaJwk(),
                    OKP_JWK,
                    ecJwk(),
                    ecJwk(p384Key),
                    ecJwk(p521Key),
                    akpJwk,
                )
            keySetServer(keys).use { server ->
                val client = keySetClient(server)
                val tokens =
                    mapOf(
                        "RS256" to rs256Jwt(),
                        "PS384" to rsaJwt(JWSAlgorithm.PS384),
                        "ES256" to es256Jwt(),
                        "ES384" to ecJwt(JWSAlgorithm.ES384, p384Key),
                        "ES512" to ecJwt(JWSAlgorithm.ES512, p521Key),
                    )
                for ((name, token) in tokens) {
                    assertIs<AuthenticateSessionResult.Success>(client.authenticateToken(token), name)
                }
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
    fun `a token whose kid names an entry that is not a usable key is invalid`() =
        runTest {
            val keys =
                arrayOf(
                    rsaJwk(),
                    ecJwk(),
                    akpJwk,
                    UNKNOWN_KTY_JWK,
                    ecJwkOnUnknownCurve,
                    OKP_JWK,
                    octJwk("test-oct-key-1", ByteArray(64) { 7 }),
                )
            val ecSignature = jcaSignature("SHA256withECDSAinP1363Format", ecSigningKey.toECPrivateKey())
            val tokens =
                mapOf(
                    // The published keys signed these tokens. Each header names an entry that is not a usable key.
                    "ES256, AKP entry" to es256Jwt(kid = "test-akp-key-1"),
                    "RS256, AKP entry" to rs256Jwt(kid = "test-akp-key-1"),
                    "ES256, unknown key type" to es256Jwt(kid = "test-future-key-1"),
                    "ES256, unknown curve" to es256Jwt(kid = "test-brainpool-key-1"),
                    "ES256, OKP entry" to es256Jwt(kid = "test-okp-key-1"),
                    "RS256, oct entry" to rs256Jwt(kid = "test-oct-key-1"),
                    // The algorithm names of the entries. The library does not know them.
                    "ML-DSA-44, AKP entry" to compactJwt("""{"alg":"ML-DSA-44","kid":"test-akp-key-1"}""") { ByteArray(2420) { 1 } },
                    "FUTURE-1, unknown key type" to compactJwt("""{"alg":"FUTURE-1","kid":"test-future-key-1"}""", ecSignature),
                )
            for ((name, token) in tokens) {
                assertEquals(invalidJwt, authenticate(token, *keys), name)
            }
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
                    // The key type permits the algorithm of each token below. Only the `alg` member of the key stops it.
                    rsaJwt(JWSAlgorithm.RS384) to rsaJwk(extra = mapOf("alg" to "RS256")),
                    rsaJwt(JWSAlgorithm.RS512) to rsaJwk(extra = mapOf("alg" to "RS256")),
                    rsaJwt(JWSAlgorithm.PS256) to rsaJwk(extra = mapOf("alg" to "RS256")),
                    rsaJwt(JWSAlgorithm.PS256) to rsaJwk(extra = mapOf("alg" to "PS384")),
                    rsaJwt(JWSAlgorithm.PS256) to rsaJwk(extra = mapOf("alg" to "ps256")),
                    ecJwt(JWSAlgorithm.ES384, p384Key) to ecJwk(p384Key, extra = mapOf("alg" to "ES256")),
                    ecJwt(JWSAlgorithm.ES384, p384Key) to ecJwk(p384Key, extra = mapOf("alg" to "es384")),
                    ecJwt(JWSAlgorithm.ES512, p521Key) to ecJwk(p521Key, extra = mapOf("alg" to "ES384")),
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
            assertEquals(invalidJwt, authenticate(rsaJwt(JWSAlgorithm.PS256), rsaJwk(extra = mapOf("use" to "enc"))))
            assertEquals(invalidJwt, authenticate(ecJwt(JWSAlgorithm.ES384, p384Key), ecJwk(p384Key, extra = mapOf("use" to "enc"))))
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
    fun `a token algorithm that does not fit the type of the key is rejected`() =
        runTest {
            val keys = arrayOf(rsaJwk(), ecJwk(), ecJwk(p384Key), ecJwk(p521Key), ed25519Jwk())
            val rsaKid = rsaSigningKey.keyID
            val tokens =
                mapOf(
                    // A good RSA signature by the published RSA key. The header names a key of a different type.
                    "RS384, P-256 key" to rsaJwt(JWSAlgorithm.RS384, kid = ecSigningKey.keyID),
                    "PS256, P-384 key" to rsaJwt(JWSAlgorithm.PS256, kid = p384Key.keyID),
                    "PS512, P-521 key" to rsaJwt(JWSAlgorithm.PS512, kid = p521Key.keyID),
                    "RS256, Ed25519 key" to rs256Jwt(kid = ED25519_KID),
                    // A good ECDSA signature by a published EC key. The header names a key of a different type.
                    "ES384, RSA key" to ecJwt(JWSAlgorithm.ES384, p384Key, kid = rsaKid),
                    "ES512, RSA key" to ecJwt(JWSAlgorithm.ES512, p521Key, kid = rsaKid),
                    "ES256, Ed25519 key" to es256Jwt(kid = ED25519_KID),
                    // The named key made the signature, but not with the algorithm of the header.
                    "ES384 header, RSA signature" to
                        compactJwt("""{"alg":"ES384","kid":"$rsaKid"}""", jcaSignature("SHA384withRSA", rsaSigningKey.toRSAPrivateKey())),
                    "PS256 header, ECDSA signature" to
                        compactJwt(
                            """{"alg":"PS256","kid":"${p384Key.keyID}"}""",
                            jcaSignature("SHA256withECDSAinP1363Format", p384Key.toECPrivateKey()),
                        ),
                    "EdDSA header, RSA signature" to
                        compactJwt("""{"alg":"EdDSA","kid":"$rsaKid"}""", jcaSignature("SHA256withRSA", rsaSigningKey.toRSAPrivateKey())),
                )
            for ((name, token) in tokens) {
                assertEquals(invalidJwt, authenticate(token, *keys), name)
            }
        }

    @Test
    fun `an RSA signature with a different padding, hash or salt is rejected`() =
        runTest {
            val kid = rsaSigningKey.keyID
            val privateKey = rsaSigningKey.toRSAPrivateKey()
            // The helper makes a signature that verifies when the header agrees with it.
            val good = compactJwt("""{"alg":"PS256","kid":"$kid"}""", pssSignature("SHA-256", 32, privateKey))
            assertIs<AuthenticateSessionResult.Success>(authenticate(good, rsaJwk()))

            // The published key made each signature. Only the header algorithm does not agree.
            val tokens =
                mapOf(
                    "PS256 header, PKCS#1 v1.5 signature" to compactJwt("""{"alg":"PS256","kid":"$kid"}""", jcaSignature("SHA256withRSA", privateKey)),
                    "RS256 header, PSS signature" to compactJwt("""{"alg":"RS256","kid":"$kid"}""", pssSignature("SHA-256", 32, privateKey)),
                    "PS256 header, PSS signature with SHA-384" to compactJwt("""{"alg":"PS256","kid":"$kid"}""", pssSignature("SHA-384", 48, privateKey)),
                    "PS256 header, salt of 0 bytes" to compactJwt("""{"alg":"PS256","kid":"$kid"}""", pssSignature("SHA-256", 0, privateKey)),
                    "RS256 header, SHA-384 signature" to compactJwt("""{"alg":"RS256","kid":"$kid"}""", jcaSignature("SHA384withRSA", privateKey)),
                    "RS384 header, SHA-256 signature" to compactJwt("""{"alg":"RS384","kid":"$kid"}""", jcaSignature("SHA256withRSA", privateKey)),
                )
            for ((name, token) in tokens) {
                assertEquals(invalidJwt, authenticate(token, rsaJwk()), name)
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
    fun `an HMAC token is rejected when the JWKS has an oct key with the kid of the token`() =
        runTest {
            val rsaKid = rsaSigningKey.keyID
            val rsaDer = rsaSigningKey.toRSAPublicKey().encoded
            val secret = ByteArray(64) { (it * 7 + 1).toByte() }
            for (algorithm in listOf(JWSAlgorithm.HS256, JWSAlgorithm.HS384, JWSAlgorithm.HS512)) {
                val members = mapOf("alg" to algorithm.name, "use" to "sig")
                // Each case: the `kid` of the token, the secret that signed it, and a JWKS whose oct entry has that `kid` and that secret.
                val cases =
                    mapOf(
                        "an oct entry after the public keys" to
                            Triple("test-oct-key-1", secret, jwks(rsaJwk(), ecJwk(), octJwk("test-oct-key-1", secret))),
                        "an oct entry with alg and use members" to
                            Triple("test-oct-key-1", secret, jwks(octJwk("test-oct-key-1", secret, members), rsaJwk())),
                        "only an oct entry" to
                            Triple("test-oct-key-1", secret, jwks(octJwk("test-oct-key-1", secret))),
                        "the public key bytes as the secret, oct entry first" to
                            Triple(rsaKid, rsaDer, jwks(octJwk(rsaKid, rsaDer), rsaJwk())),
                        "the public key bytes as the secret, oct entry last" to
                            Triple(rsaKid, rsaDer, jwks(rsaJwk(), octJwk(rsaKid, rsaDer, members))),
                    )
                for ((name, case) in cases) {
                    val (kid, key, document) = case
                    keySetServer(document).use { server ->
                        val token = jwt(algorithm, kid, MACSigner(key))
                        assertEquals(invalidJwt, keySetClient(server).authenticateToken(token), "$algorithm, $name")
                    }
                }
            }
            // The oct entry does not stop the RSA key that has the same `kid`.
            assertIs<AuthenticateSessionResult.Success>(authenticate(rs256Jwt(), octJwk(rsaKid, rsaDer), rsaJwk()))
        }

    @Test
    fun `a token with a MAC algorithm, the algorithm none or an unknown algorithm makes no JWKS request`() =
        runTest {
            val secret = ByteArray(64) { 7 }
            val rsaKid = rsaSigningKey.keyID
            val rsaSignature = jcaSignature("SHA256withRSA", rsaSigningKey.toRSAPrivateKey())
            keySetServer(jwks(rsaJwk(), octJwk("test-oct-key-1", secret), akpJwk)).use { server ->
                val client = keySetClient(server)
                val tokens =
                    mapOf(
                        "HS256" to jwt(JWSAlgorithm.HS256, "test-oct-key-1", MACSigner(secret)),
                        "HS384" to jwt(JWSAlgorithm.HS384, "test-oct-key-1", MACSigner(secret)),
                        "HS512" to jwt(JWSAlgorithm.HS512, rsaKid, MACSigner(secret)),
                        "none" to compactJwt("""{"alg":"none","kid":"$rsaKid"}""", rsaSignature),
                        "None" to compactJwt("""{"alg":"None","kid":"$rsaKid"}""", rsaSignature),
                        "rs256" to compactJwt("""{"alg":"rs256","kid":"$rsaKid"}""", rsaSignature),
                        "ML-DSA-44" to compactJwt("""{"alg":"ML-DSA-44","kid":"test-akp-key-1"}""") { ByteArray(2420) { 1 } },
                    )
                for ((name, token) in tokens) {
                    assertEquals(invalidJwt, client.authenticateToken(token), name)
                    assertEquals(0, server.requestCount, name)
                }
                // The endpoint works. A token that a published key can verify loads the key set.
                assertIs<AuthenticateSessionResult.Success>(client.authenticateToken(rs256Jwt()))
                assertEquals(1, server.requestCount)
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
    fun `an algorithm that fits the key verifies and a name in a different case does not`() =
        runTest {
            val keys = arrayOf(rsaJwk(), ecJwk(), ecJwk(p384Key))
            // The type of the named key permits each of these algorithms.
            val accepted =
                mapOf(
                    "RS384" to jwt(JWSAlgorithm.RS384, rsaSigningKey.keyID, RSASSASigner(rsaSigningKey)),
                    "RS512" to jwt(JWSAlgorithm.RS512, rsaSigningKey.keyID, RSASSASigner(rsaSigningKey)),
                    "PS256" to jwt(JWSAlgorithm.PS256, rsaSigningKey.keyID, RSASSASigner(rsaSigningKey)),
                    "ES384" to jwt(JWSAlgorithm.ES384, p384Key.keyID, ECDSASigner(p384Key)),
                )
            for ((name, token) in accepted) {
                assertIs<AuthenticateSessionResult.Success>(authenticate(token, *keys), name)
            }
            // Algorithm names are case-sensitive. Each signature is good.
            val rsaSignature = jcaSignature("SHA256withRSA", rsaSigningKey.toRSAPrivateKey())
            val rejected =
                mapOf(
                    "rs256" to compactJwt("""{"alg":"rs256","kid":"${rsaSigningKey.keyID}"}""", rsaSignature),
                    "Rs256" to compactJwt("""{"alg":"Rs256","kid":"${rsaSigningKey.keyID}"}""", rsaSignature),
                    "es256" to
                        compactJwt(
                            """{"alg":"es256","kid":"${ecSigningKey.keyID}"}""",
                            jcaSignature("SHA256withECDSAinP1363Format", ecSigningKey.toECPrivateKey()),
                        ),
                    "es384" to
                        compactJwt(
                            """{"alg":"es384","kid":"${p384Key.keyID}"}""",
                            jcaSignature("SHA384withECDSAinP1363Format", p384Key.toECPrivateKey()),
                        ),
                    "ps256" to
                        compactJwt(
                            """{"alg":"ps256","kid":"${rsaSigningKey.keyID}"}""",
                            pssSignature("SHA-256", 32, rsaSigningKey.toRSAPrivateKey()),
                        ),
                )
            for ((name, token) in rejected) {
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
    fun `an ECDSA algorithm whose kid names a key on a different curve is rejected`() =
        runTest {
            val keys = arrayOf(ecJwk(), ecJwk(p384Key), ecJwk(p521Key))
            val keyOf = mapOf(JWSAlgorithm.ES256 to ecSigningKey, JWSAlgorithm.ES384 to p384Key, JWSAlgorithm.ES512 to p521Key)
            val hashOf = mapOf(JWSAlgorithm.ES256 to "SHA256", JWSAlgorithm.ES384 to "SHA384", JWSAlgorithm.ES512 to "SHA512")
            for ((algorithm, fittingKey) in keyOf) {
                for (namedKey in keyOf.values - fittingKey) {
                    val case = "$algorithm header, ${namedKey.curve} key"
                    // A good ECDSA signature by the named key, with the hash of the header algorithm.
                    val signedByNamedKey =
                        compactJwt(
                            """{"alg":"$algorithm","kid":"${namedKey.keyID}"}""",
                            jcaSignature("${hashOf.getValue(algorithm)}withECDSAinP1363Format", namedKey.toECPrivateKey()),
                        )
                    assertEquals(invalidJwt, authenticate(signedByNamedKey, *keys), case)
                    // A good signature by the key that fits the algorithm, but the header names the other key.
                    assertEquals(invalidJwt, authenticate(ecJwt(algorithm, fittingKey, kid = namedKey.keyID), *keys), case)
                }
            }
        }

    @Test
    fun `the key selector keeps only the keys that agree with the token algorithm`() {
        val otherKeys =
            listOf(
                p384Key.toPublicJWK(),
                p521Key.toPublicJWK(),
                JWK.parse(OKP_JWK),
                OctetSequenceKey.Builder(ByteArray(64) { 7 }).keyID("test-oct-key-1").build(),
                JWK.parse(rsaJwk(extra = mapOf("alg" to "RS384"))),
                JWK.parse(rsaJwk(extra = mapOf("alg" to "ES256"))),
                JWK.parse(rsaJwk(extra = mapOf("use" to "enc"))),
                JWK.parse(ecJwk(extra = mapOf("alg" to "ES384"))),
                JWK.parse(ecJwk(extra = mapOf("alg" to "RS256"))),
                JWK.parse(ecJwk(extra = mapOf("use" to "enc"))),
            )
        // This source has all keys. It applies the matcher of each request, as each Nimbus source does, and counts the requests.
        val keySet = JWKSet(otherKeys + rsaSigningKey.toPublicJWK() + ecSigningKey.toPublicJWK())
        val requests = AtomicInteger()
        val selector =
            AccessTokenKeySelector(
                JWKSource<SecurityContext> { jwkSelector, _ ->
                    requests.incrementAndGet()
                    jwkSelector.select(keySet)
                },
            )

        assertEquals(
            listOf<Key>(rsaSigningKey.toRSAPublicKey()),
            selector.selectJWSKeys(JWSHeader(JWSAlgorithm.RS256), null),
        )
        assertEquals(
            listOf<Key>(ecSigningKey.toECPublicKey()),
            selector.selectJWSKeys(JWSHeader(JWSAlgorithm.ES256), null),
        )
        assertEquals(2, requests.get())

        val rsaKey: Key = rsaSigningKey.toRSAPublicKey()
        val keysOfOtherAlgorithms =
            mapOf(
                // The RSA entry with the `alg` member RS384, and the RSA entry with no `alg` member.
                JWSAlgorithm.RS384 to listOf(rsaKey, rsaKey),
                JWSAlgorithm.RS512 to listOf(rsaKey),
                JWSAlgorithm.PS256 to listOf(rsaKey),
                JWSAlgorithm.PS384 to listOf(rsaKey),
                JWSAlgorithm.PS512 to listOf(rsaKey),
                // Not the P-256 entry with the `alg` member ES384: its curve does not fit.
                JWSAlgorithm.ES384 to listOf<Key>(p384Key.toECPublicKey()),
                JWSAlgorithm.ES512 to listOf<Key>(p521Key.toECPublicKey()),
                // The key set has no key on the curve of ES256K.
                JWSAlgorithm.ES256K to emptyList(),
                // Nimbus cannot change an OKP entry into a key of the runtime.
                JWSAlgorithm.EdDSA to emptyList(),
                JWSAlgorithm.Ed25519 to emptyList(),
            )
        for ((algorithm, keys) in keysOfOtherAlgorithms) {
            requests.set(0)
            assertEquals(keys, selector.selectJWSKeys(JWSHeader(algorithm), null), algorithm.name)
            assertEquals(1, requests.get(), algorithm.name)
        }

        // No key, and no request to the source.
        val algorithmsWithoutKeys =
            listOf(
                JWSAlgorithm.HS256,
                JWSAlgorithm.HS384,
                JWSAlgorithm.HS512,
                JWSAlgorithm("rs256"),
                JWSAlgorithm("es256"),
                JWSAlgorithm("ML-DSA-44"),
            )
        requests.set(0)
        for (algorithm in algorithmsWithoutKeys) {
            assertEquals(emptyList(), selector.selectJWSKeys(JWSHeader(algorithm), null), algorithm.name)
            assertEquals(0, requests.get(), algorithm.name)
        }
    }

    @Test
    fun `the key selector gives public keys only`() {
        // These entries have private members. No real JWKS has such an entry.
        val privateKeys = listOf<JWK>(rsaSigningKey, ecSigningKey, p384Key)
        assertTrue(privateKeys.all { it.isPrivate })
        val keySet = JWKSet(privateKeys)
        val selector = AccessTokenKeySelector(JWKSource<SecurityContext> { jwkSelector, _ -> jwkSelector.select(keySet) })

        val keysOfAlgorithms =
            mapOf(
                JWSAlgorithm.RS256 to listOf<Key>(rsaSigningKey.toRSAPublicKey()),
                JWSAlgorithm.PS256 to listOf<Key>(rsaSigningKey.toRSAPublicKey()),
                JWSAlgorithm.ES256 to listOf<Key>(ecSigningKey.toECPublicKey()),
                JWSAlgorithm.ES384 to listOf<Key>(p384Key.toECPublicKey()),
            )
        for ((algorithm, keys) in keysOfAlgorithms) {
            assertEquals(keys, selector.selectJWSKeys(JWSHeader(algorithm), null), algorithm.name)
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
    fun `a token with no kid verifies with the key of its type and curve`() =
        runTest {
            // Each JWKS lists keys of other types and on other curves before the key that signed the token.
            val cases =
                listOf(
                    Triple(
                        "RS256",
                        jcaSignature("SHA256withRSA", rsaSigningKey.toRSAPrivateKey()),
                        arrayOf(ecJwk(), rsaJwk(rsa3072Key), rsaJwk()),
                    ),
                    Triple(
                        "ES256",
                        jcaSignature("SHA256withECDSAinP1363Format", ecSigningKey.toECPrivateKey()),
                        arrayOf(rsaJwk(), ecJwk(p384Key), ecJwk(p521Key), ecJwk()),
                    ),
                    Triple(
                        "ES384",
                        jcaSignature("SHA384withECDSAinP1363Format", p384Key.toECPrivateKey()),
                        arrayOf(ecJwk(), ecJwk(p521Key), ecJwk(p384Key)),
                    ),
                    Triple(
                        "ES512",
                        jcaSignature("SHA512withECDSAinP1363Format", p521Key.toECPrivateKey()),
                        arrayOf(ecJwk(), ecJwk(p384Key), ecJwk(p521Key)),
                    ),
                )
            for ((alg, signature, keys) in cases) {
                assertIs<AuthenticateSessionResult.Success>(authenticate(compactJwt("""{"alg":"$alg"}""", signature), *keys), alg)
            }

            // No published key signed this token.
            val other = ECKeyGenerator(Curve.P_256).generate()
            val unpublished = compactJwt("""{"alg":"ES256"}""", jcaSignature("SHA256withECDSAinP1363Format", other.toECPrivateKey()))
            assertEquals(invalidJwt, authenticate(unpublished, rsaJwk(), ecJwk(p384Key), ecJwk()))
        }

    @Test
    fun `a key in the token header has no effect`() =
        runTest {
            // The header of each token carries a key that is not in the JWKS, or points to it.
            val other = ECKeyGenerator(Curve.P_256).keyID(ecSigningKey.keyID).generate()
            val otherJwk = other.toPublicJWK().toJSONString()
            val otherSignature = jcaSignature("SHA256withECDSAinP1363Format", other.toECPrivateKey())
            val publishedSignature = jcaSignature("SHA256withECDSAinP1363Format", ecSigningKey.toECPrivateKey())
            keySetServer(jwks(otherJwk)).use { otherServer ->
                val url = otherServer.url("/jwks.json")
                val members =
                    listOf(
                        """"jwk":$otherJwk""",
                        """"jku":"$url"""",
                        """"x5u":"$url"""",
                        """"x5c":["${java.util.Base64.getEncoder().encodeToString(other.toECPublicKey().encoded)}"]""",
                    )
                for (member in members) {
                    val header = """{"alg":"ES256","kid":"${ecSigningKey.keyID}",$member}"""
                    // The key of the header signed this token.
                    assertEquals(invalidJwt, authenticate(compactJwt(header, otherSignature), rsaJwk(), ecJwk()), member)
                    assertEquals(invalidJwt, authenticate(compactJwt("""{"alg":"ES256",$member}""", otherSignature), rsaJwk(), ecJwk()), member)
                    // The published key signed this token.
                    assertIs<AuthenticateSessionResult.Success>(authenticate(compactJwt(header, publishedSignature), rsaJwk(), ecJwk()), member)
                }
                assertEquals(0, otherServer.requestCount)
            }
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

    @Test
    fun `an ES384 or ES512 signature with a wrong length is rejected`() =
        runTest {
            val cases =
                listOf(
                    Triple(JWSAlgorithm.ES384, p384Key, "SHA384withECDSA"),
                    Triple(JWSAlgorithm.ES512, p521Key, "SHA512withECDSA"),
                )
            for ((algorithm, key, derAlgorithm) in cases) {
                val keys = arrayOf(rsaJwk(), ecJwk(), ecJwk(key))
                val token = ecJwt(algorithm, key)
                assertIs<AuthenticateSessionResult.Success>(authenticate(token, *keys), algorithm.name)

                val signature = signatureOf(token)
                val der = compactJwt("""{"alg":"$algorithm","kid":"${key.keyID}"}""", jcaSignature(derAlgorithm, key.toECPrivateKey()))
                assertTrue(signatureOf(der).size != signature.size, "the DER form must not have the raw length")
                val tokens =
                    mapOf(
                        "one byte short" to withSignature(token, signature.copyOf(signature.size - 1)),
                        "zero byte at the end" to withSignature(token, signature + byteArrayOf(0)),
                        "zero byte at the start" to withSignature(token, byteArrayOf(0) + signature),
                        "two signatures" to withSignature(token, signature + signature),
                        "the length of ES256" to withSignature(token, signature.copyOf(64)),
                        "all zero" to withSignature(token, ByteArray(signature.size)),
                        // The DER form, which JWS does not use.
                        "DER" to der,
                    )
                for ((name, candidate) in tokens) {
                    assertEquals(invalidJwt, authenticate(candidate, *keys), "$algorithm, $name")
                }
            }
        }

    @Test
    fun `a tampered signature is rejected for each algorithm`() =
        runTest {
            val keys = arrayOf(rsaJwk(), ecJwk(), ecJwk(p384Key), ecJwk(p521Key))
            val tokens =
                mapOf(
                    "RS256" to rs256Jwt(),
                    "RS512" to rsaJwt(JWSAlgorithm.RS512),
                    "PS256" to rsaJwt(JWSAlgorithm.PS256),
                    "ES384" to ecJwt(JWSAlgorithm.ES384, p384Key),
                    "ES512" to ecJwt(JWSAlgorithm.ES512, p521Key),
                )
            for ((name, token) in tokens) {
                assertIs<AuthenticateSessionResult.Success>(authenticate(token, *keys), name)

                val signature = signatureOf(token)
                val flipped = signature.copyOf().also { it[it.lastIndex] = (it[it.lastIndex].toInt() xor 0x01).toByte() }
                assertEquals(invalidJwt, authenticate(withSignature(token, flipped), *keys), name)

                // A good signature, but for a different payload.
                val parts = token.split(".")
                val otherPayload = Base64URL.encode(sessionClaims(extra = mapOf("sid" to "session_attacker")).toString())
                assertEquals(invalidJwt, authenticate("${parts[0]}.$otherPayload.${parts[2]}", *keys), name)
            }
        }

    // ---------------------------------------------------------------- algorithms that this build cannot verify

    @Test
    fun `an EdDSA token is invalid because the library cannot verify it in this build`() =
        runTest {
            // Nimbus needs an optional dependency for Ed25519, and this SDK does not have it.
            // The result must be the usual failure and not an error.
            for (alg in listOf("EdDSA", "Ed25519")) {
                val token = ed25519Jwt(alg)
                // The signature is good: the runtime of the test verifies it with the published key.
                val verifier = Signature.getInstance("Ed25519")
                verifier.initVerify(ed25519KeyPair.public)
                verifier.update(token.substringBeforeLast('.').toByteArray(Charsets.US_ASCII))
                assertTrue(verifier.verify(signatureOf(token)), alg)

                assertEquals(invalidJwt, authenticate(token, rsaJwk(), ecJwk(), ed25519Jwk()), alg)
                assertEquals(invalidJwt, authenticate(token, ed25519Jwk(extra = mapOf("alg" to alg, "use" to "sig"))), alg)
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

# WorkOS Android SDK

The WorkOS Android SDK provides access to AuthKit from Kotlin applications. Use
`PublicClient` to sign users in with PKCE using only your application's client ID.

The SDK is a public client. It contains only the operations the WorkOS API
accepts without an API key: the authorization URLs, the PKCE code exchange, the
refresh-token exchange, the device-code flow, the JWKS, and the SSO profile. It
sends no `Authorization` header of its own. Server-side calls belong in a server
SDK, for example [workos-kotlin](https://github.com/workos/workos-kotlin).

> **Never include a WorkOS API key or client secret in an Android app.** Anything
> shipped in an APK is extractable. API keys belong only in trusted server
> environments.

## Requirements

- Android 8.0 (API level 26) or later
- Kotlin 2.4 or later
- JDK 17

## Installation

Add Maven Central to your repositories, then add the SDK to your app module's
`build.gradle.kts`:

```kotlin
dependencies {
    implementation("com.workos:workos-android:x.x.x")
}
```

## Quickstart

Create a [WorkOS account](https://dashboard.workos.com/), copy your application's
client ID, and register a redirect URI in the Dashboard. Use the same URI in your
app's callback intent filter and when starting sign-in.

```kotlin
import com.workos.android.helpers.PublicClient

val workos = PublicClient.create(clientId = "client_...")
val authorization = workos.getAuthorizationUrlWithPkce(
    redirectUri = "com.example.myapp://callback",
)
```

Securely persist `authorization.codeVerifier` and `authorization.state` before
opening `authorization.url` in a Custom Tab, not a WebView. Both values must
survive Android process death while the browser is open.

When the callback arrives, handle cancellation and errors, and reject a missing
or mismatched `state`. After validating it against the saved state, exchange the
authorization code using the saved verifier from a coroutine:

```kotlin
val authentication = workos.authenticateWithCode(
    code = authorizationCode,
    codeVerifier = savedCodeVerifier,
)
```

Clear the pending verifier and state after the exchange, including on failure.
Keep access tokens in memory and refresh tokens in Keystore-backed storage; never
log either token.

## Keep the session

`SessionManager` stores the tokens, refreshes the access token when it expires,
and signs the user out only when the API says the session is gone. Give it a
`SessionStore` backed by EncryptedSharedPreferences or DataStore.

```kotlin
import com.workos.android.helpers.SessionManager

val session = SessionManager(client = workos, store = myKeystoreBackedStore)

// At launch: publish the stored session, if there is one.
session.restore()

// After the redirect: store the tokens.
session.signIn(authentication)

// Before each call to your own backend: a valid access token, or null when
// the user is signed out.
val token = session.accessToken()
```

`accessToken()` refreshes the token when it is about to expire. Concurrent callers
share one refresh. Only an `invalid_grant` answer signs the user out. A network
failure, a 5xx, or a 429 keeps the session and throws, so try again later. Observe
`session.state` to drive your UI.

A store read that throws signs nobody out either. `restore()` and `accessToken()`
pass the exception on and keep the stored session, so try again later. A
`SessionStore` returns `null` only when there is no session.

## Native sign-in on Android

The `workos-android-authkit` artifact is the Android layer: it opens AuthKit in a
Custom Tab, receives the redirect, keeps the PKCE state while the browser is in
front, and stores the session encrypted. It depends on the core artifact above,
so this one dependency is sufficient.

Add the dependency:

```kotlin
dependencies {
    implementation("com.workos:workos-android-authkit:x.x.x")
}
```

Set the scheme and host of your redirect URI as manifest placeholders. The
module's redirect Activity listens on them:

```kotlin
android {
    defaultConfig {
        manifestPlaceholders["workosAuthKitScheme"] = "myapp"
        manifestPlaceholders["workosAuthKitHost"] = "callback"
    }
}
```

Set the two placeholders in each app that uses this artifact. Without them, the
build stops at the manifest merge.

Build the launcher once, with the session manager and the encrypted store. Both
stores key on the client ID, on Android and on iOS:

```kotlin
val client = PublicClient.create(clientId = "client_123")
val sessions = SessionManager(client, KeystoreSessionStore(context, clientId = "client_123"))
val launcher = AuthKitLauncher(context, client, redirectUri = "myapp://callback", sessions = sessions)
```

`KeystoreSessionStore` returns no session only when no retry can decrypt the
stored value: the key is gone, or something changed the stored value. When the
Keystore does not answer, the read throws an `IOException` and the session
stays, so the user is not signed out.

Start the sign-in from an Activity. Name the Activity that receives the result:

```kotlin
val activity = this
lifecycleScope.launch {
    launcher.start(activity, ComponentName(activity, MainActivity::class.java))
}
```

Complete it in that Activity. The redirect arrives in `onNewIntent`, or in
`onCreate` after a cold start:

```kotlin
override fun onNewIntent(intent: Intent) {
    super.onNewIntent(intent)
    lifecycleScope.launch {
        try {
            launcher.complete(intent)
            // sessions.state is now SignedIn.
        } catch (e: AuthKitSignInException.Denied) {
            // The user declined, or AuthKit refused: e.error, e.description.
        }
    }
}
```

A user who closes the browser sends no redirect. In `onResume`, `launcher.isPending`
tells that case from a cold start; call `launcher.cancel()` to clear it. It is
false while an exchange runs, so this does not cancel the exchange that
`onNewIntent` just started:

```kotlin
override fun onResume() {
    super.onResume()
    lifecycleScope.launch { if (launcher.isPending) launcher.cancel() }
}
```

`start`, `prepare`, and `cancel` are suspend functions. An app that opens the
URL itself calls `launcher.prepare()` instead of `start` and passes its own
redirect intent to `complete`.

A redirect is accepted only when its `state` matches the pending sign-in. A
stray redirect from another app never clears it. When a newer sign-in starts
while an older one exchanges its code, the newer one wins and the older
`complete` throws `AuthKitSignInException.Superseded`. `prepare` and `cancel`
wait for the last step of a running exchange, so an older exchange never signs
the session in after a newer sign-in started or a cancel returned. A second
`complete` for the same redirect, while the first still runs, waits for that
exchange and returns the same response, from this or from another launcher
instance in the process, so the single-use code is sent once. A launcher with
another session manager signs that manager in as well, unless a newer sign-in
started, or `cancel` returned, since that `complete` began; then it throws
`Superseded`. The exchange runs to its end when the caller is cancelled, for
example when the Activity is recreated, so the sign-in is not lost.

## Use your app's OkHttpClient

Pass your app's `OkHttpClient` to the SDK. The SDK derives its own client from it
with `newBuilder()`, so your interceptors, proxy, TLS settings, and timeouts apply
to SDK requests.

```kotlin
val workos = PublicClient.create(
    clientId = "client_...",
    okHttpClient = yourClient,
)
```

## Upgrading from the full-surface SDK

Versions before this one generated the full WorkOS API. This version generates
the public-client surface only.

- The resources that need an API key are removed: organizations, directory sync,
  audit logs, and the rest of the server API. Call them from your backend with
  `workos-kotlin`.
- The server-side helpers are removed: `Session`, `Iron`, `Actions`,
  `WebhookVerification`, `Passwordless`, and `VaultCrypto`. They need an API key
  or a cookie password that an app cannot hold. `workos-kotlin` has them.
- `Configuration` no longer takes `apiKey`. Its first parameter is `clientId`.
  `WorkOSClient(apiKey = ...)` is replaced by `WorkOSClient(clientId = ...)`.
  `PublicClient.create(clientId = ...)` is unchanged.
- `POST /sso/token` is not available: the API reads an API key from
  `client_secret` on that endpoint. Use AuthKit with PKCE for a complete flow.
- The SDK no longer depends on `nimbus-jose-jwt`.
- The SDK no longer depends on `kotlinx-datetime`. The timestamps of `User`
  (`createdAt`, `updatedAt`, `lastSignInAt`) are `kotlin.time.Instant` from the
  Kotlin standard library, not `kotlinx.datetime.Instant`. kotlinx-datetime 0.7
  and later uses the same standard library type, so no conversion is necessary
  there. The minimum `kotlinx-serialization-json` version is 1.9.0.
- The core artifact is an AAR, not a JAR. An Android project needs no change.
  The AAR declares API level 26 as its minimum, so an app with a lower `minSdk`
  fails at build time. A project that does not use the Android Gradle plugin
  cannot use an AAR.
- `SSO` is renamed `Sso` and `SSOProvider` is renamed `SsoProvider`.

## Next steps

- [Android sign-in tutorial](https://workos.com/blog/sign-in-to-an-android-app-with-the-workos-android-sdk): callback handling, secure storage, token refresh, and sign-out.
- [AuthKit documentation](https://workos.com/docs/authkit)
- [Android SDK API reference](https://workos.github.io/workos-android/)
- [GitHub Releases](https://github.com/workos/workos-android/releases): review the release notes before upgrading.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development and generated-code guidance.

## License

MIT

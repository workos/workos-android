// @oagen-ignore-file
package com.workos.android

import com.workos.android.internal.Transport

/**
 * The SDK entry point.
 *
 * Resource accessors are generated into `WorkOSClientResources.kt` as extension
 * properties on this class — same module, so they can read [transport] without it
 * becoming public API. Hand-maintained helpers in `helpers/` mount the same way.
 *
 * The client holds no API key: this SDK is a public client. Most apps use
 * `PublicClient.create` instead of this class directly.
 *
 * ```kotlin
 * val client = WorkOSClient(clientId = "client_...")
 * val device = client.userManagement.createDevice(clientId = client.configuration.clientId)
 * ```
 */
public class WorkOSClient(
    public val configuration: Configuration,
) {
    public constructor(
        clientId: String,
        baseUrl: String = Configuration.DEFAULT_BASE_URL,
    ) : this(Configuration(clientId = clientId, baseUrl = baseUrl))

    internal val transport: Transport = Transport(configuration)
}

// @oagen-ignore-file
package com.workos.android.authkit

import com.workos.android.enums.UserManagementAuthenticationProvider
import com.workos.android.enums.UserManagementAuthenticationScreenHint

/** The optional parameters of the AuthKit authorization URL. */
public data class AuthorizationOptions(
    /** Start with a specific provider, for example `AuthKit` or `GoogleOAuth`. */
    val provider: UserManagementAuthenticationProvider? = null,
    /** Start with a specific SSO connection. */
    val connectionId: String? = null,
    /** Start with a specific organization. */
    val organizationId: String? = null,
    /** Pick the SSO connection by email domain. */
    val domainHint: String? = null,
    /** Prefill the email address. */
    val loginHint: String? = null,
    /** Open the sign-up or the sign-in screen. */
    val screenHint: UserManagementAuthenticationScreenHint? = null,
)

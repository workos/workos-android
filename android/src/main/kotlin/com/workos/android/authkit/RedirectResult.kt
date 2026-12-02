// @oagen-ignore-file
package com.workos.android.authkit

import java.net.URI
import java.net.URLDecoder

/** What an AuthKit redirect URL carries. Plain Kotlin, so it is testable without a device. */
internal sealed class RedirectResult {
    /** The redirect carries an authorization code. */
    data class Code(
        val code: String,
        val state: String?,
    ) : RedirectResult()

    /** The redirect carries an OAuth error. */
    data class Error(
        val error: String,
        val description: String?,
        val state: String?,
    ) : RedirectResult()

    /** The URL is not an AuthKit redirect. */
    object Invalid : RedirectResult()

    companion object {
        /** Parse a redirect URL of any scheme, for example `myapp://callback?code=…&state=…`. */
        fun parse(redirect: String): RedirectResult {
            val query = runCatching { URI(redirect).rawQuery }.getOrNull() ?: return Invalid
            val params = parseQuery(query)
            val error = params["error"]
            if (error != null) return Error(error, params["error_description"], params["state"])
            val code = params["code"] ?: return Invalid
            return Code(code, params["state"])
        }

        private fun parseQuery(query: String): Map<String, String> =
            query
                .split('&')
                .filter { it.isNotEmpty() }
                .associate { pair ->
                    val key = pair.substringBefore('=')
                    val value = pair.substringAfter('=', "")
                    URLDecoder.decode(key, "UTF-8") to URLDecoder.decode(value, "UTF-8")
                }
    }
}

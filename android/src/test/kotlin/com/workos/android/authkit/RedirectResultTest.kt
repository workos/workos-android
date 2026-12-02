// @oagen-ignore-file
package com.workos.android.authkit

import org.junit.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

class RedirectResultTest {
    @Test
    fun `parses a code and its state`() {
        val result = RedirectResult.parse("myapp://callback?code=code_123&state=state_456")
        assertEquals(RedirectResult.Code("code_123", "state_456"), result)
    }

    @Test
    fun `parses an OAuth error and its description`() {
        val result = RedirectResult.parse("myapp://callback?error=access_denied&error_description=User%20declined&state=s")
        assertEquals(RedirectResult.Error("access_denied", "User declined", "s"), result)
    }

    @Test
    fun `decodes percent-encoded values`() {
        val result = RedirectResult.parse("https://example.com/cb?code=a%2Bb%3D&state=x%20y")
        assertEquals(RedirectResult.Code("a+b=", "x y"), result)
    }

    @Test
    fun `a redirect with neither code nor error is invalid`() {
        assertIs<RedirectResult.Invalid>(RedirectResult.parse("myapp://callback?foo=bar"))
        assertIs<RedirectResult.Invalid>(RedirectResult.parse("myapp://callback"))
        assertIs<RedirectResult.Invalid>(RedirectResult.parse("not a url"))
    }
}

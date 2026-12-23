package org.akdbx.provider

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class PolicyTest {
    @Test fun chromeFormsCannotAssumeTheDefaultPort() {
        // A ViewNode for either https://example.com or https://example.com:8443 has the same host.
        val form = Caller("com.android.chrome", "", "https://example.com")
        for (kind in listOf("password", "totp")) {
            assertThrows(IllegalArgumentException::class.java) {
                form.verified(kind, "example.com", null, null)
            }
            assertThrows(IllegalArgumentException::class.java) {
                form.verified(kind, "example.com", null, null, "other.example.com")
            }
            val approved = form.verified(kind, "example.com", null, null, "example.com")
            assertEquals("https://example.com", approved.getString("origin"))
            val exact = Caller("com.android.chrome", "", "https://example.com:8443", completeOrigin = true)
            assertEquals("https://example.com:8443",
                exact.verified(kind, "example.com:8443", null, null).getString("origin"))
        }
    }

    @Test fun exactSecureOrigins() {
        assertEquals("https://login.example.com:8443", site("https://login.example.com:8443/path?a=1"))
        for (url in listOf("http://example.com", "https://user@example.com", "file:///tmp")) {
            assertThrows(Exception::class.java) { site(url) }
        }
    }

    @Test fun webPasskeysNeedTheRelyingPartyAndBrowserHash() {
        val caller = Caller("browser", "", "https://accounts.example.com", completeOrigin = true)
        val hash = ByteArray(32)
        fun options(rp: String) = JSONObject().put("rpId", rp).toString()
        val request = caller.verified("get", "example.com", options("example.com"), hash)
        assertEquals("https://accounts.example.com", request.getString("origin"))
        for (rp in listOf("com", "ample.com", "example.net", "EXAMPLE.com", "co.uk")) {
            assertThrows(Exception::class.java) { caller.verified("get", rp, options(rp), hash) }
        }
        assertThrows(Exception::class.java) { caller.verified("get", "example.com", options("example.com"), null) }
        assertThrows(Exception::class.java) { caller.verified("get", "example.com", options("example.com"), ByteArray(31)) }
    }

    @Test fun linksMustAuthorizeThatAppAndSignerForLogins() {
        val signer = "synthetic cert".toByteArray().hash().hex()
        val target = JSONObject().put("namespace", "android_app").put("package_name", "com.example.login")
            .put("sha256_cert_fingerprints", JSONArray().put(signer.chunked(2).joinToString(":").uppercase()))
        val item = JSONObject().put("target", target)
        val statements = JSONArray().put(item)
        item.put("relation", JSONArray().put("delegate_permission/common.handle_all_urls"))
        assertFalse(permits(statements, "com.example.login", signer))
        item.put("relation", JSONArray().put("delegate_permission/common.get_login_creds"))
        assertFalse(permits(statements, "com.example.other", signer))
        assertFalse(permits(statements, "com.example.login", "ba".repeat(32)))
        assertTrue(permits(statements, "com.example.login", signer))
    }

    @Test fun rfc6238() {
        val uri = "otpauth://totp/Lab?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8"
        assertEquals("94287082", otp(uri, 59))
        assertEquals("07081804", otp(uri, 1111111109))
        for (bad in listOf(uri.replace("totp", "hotp"), "$uri&digits=6", "$uri&period=0", "$uri&algorithm=MD5")) {
            assertThrows(Exception::class.java) { otp(bad, 59) }
        }
    }
}

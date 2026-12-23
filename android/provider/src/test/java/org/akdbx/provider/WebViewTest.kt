package org.akdbx.provider

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test
import java.io.IOException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

class WebViewTest {
    private val signer = "synthetic certificate".toByteArray().hash()
    private val origin = "android:apk-key-hash:${signer.url64()}"

    private val app = "org.example.hybrid"
    private val rp = "accounts.example.com"
    private val caller = Caller(app, signer.url64(), null, completeOrigin = true)
    private val fingerprint = signer.hex().chunked(2).joinToString(":").uppercase()
    private val challenge = ByteArray(32) { it.toByte() }

    private fun options(kind: String) = JSONObject().apply {
        if (kind == "get") put("rpId", rp) else {
            put("rp", JSONObject().put("id", rp).put("name", "Example"))
            put("user", JSONObject().put("name", "Lab").put("id", "AQI"))
            put("pubKeyCredParams", JSONArray("""[{"type":"public-key","alg":-7}]"""))
        }
        put("challenge", challenge.url64())
    }

    private fun links(pkg: String = app, hash: String = fingerprint,
                      relation: String = "delegate_permission/common.get_login_creds") = """
        [{"relation":["$relation"],"target":{"namespace":"android_app",
          "package_name":"$pkg","sha256_cert_fingerprints":["$hash"]}}]
    """.trimIndent()

    // Stop before DNS. Only the exact RP's public, unauthenticated URL may be read.
    private fun transport(body: String = links(), status: Int = 200, type: String = "application/json") =
        http.newBuilder().addInterceptor { chain ->
            val request = chain.request()
            assertEquals("GET", request.method)
            assertEquals("https://$rp/.well-known/assetlinks.json", request.url.toString())
            assertNull(request.body)
            assertEquals(0, request.headers.size)
            Response.Builder().request(request).protocol(Protocol.HTTP_1_1).code(status)
                .message("Synthetic").body(body.toResponseBody(type.toMediaType())).build()
        }.build()

    @Test fun closingTheScreenCancelsItsWebsiteCheckOnly() {
        val started = CountDownLatch(1)
        val resume = CountDownLatch(1)
        val slow = WebsiteCheck(http.newBuilder().addInterceptor { chain ->
            started.countDown()
            check(resume.await(5, TimeUnit.SECONDS))
            assertTrue(chain.call().isCanceled())
            throw IOException("Cancelled test response")
        }.build())
        val worker = Executors.newSingleThreadExecutor()
        val options = options("get").toString()
        try {
            val pending = worker.submit {
                assertThrows(IOException::class.java) {
                    caller.verified("get", rp, options, null, transport = slow)
                }
            }
            assertTrue(started.await(5, TimeUnit.SECONDS))
            slow.close()
            val next = worker.submit<String> {
                caller.verified("get", rp, options, null, transport = WebsiteCheck(transport())).getString("origin")
            }
            resume.countDown()
            pending.get(5, TimeUnit.SECONDS)
            assertEquals(origin, next.get(5, TimeUnit.SECONDS))
            val late = slow.newCall(okhttp3.Request.Builder().url("https://$rp/").build())
            assertTrue(late.isCanceled())
        } finally {
            resume.countDown()
            worker.shutdownNow()
        }
    }

    @Test fun createAndGetUseTheAuthorizedHostAppAndNeverThePageOrigin() {
        for (kind in listOf("create", "get")) {
            val json = options(kind).put("origin", "https://other.example.com")
                .put("app", "org.example.other").put("clientDataHash", ByteArray(32).url64())
            val request = caller.verified(kind, rp, json.toString(), null,
                transport = transport(type = "application/json; charset=utf-8"))
            assertEquals(origin, request.getString("origin"))
            assertEquals(app, request.getString("app"))
            assertFalse(request.has("hash"))
            assertEquals(rp, passkeyRp(kind, JSONObject(request.getString("options"))))
        }
    }

    @Test fun appCannotSupplyABrowserHashOrUseAnAutofillTicket() {
        val never = http.newBuilder().addInterceptor { error("Must refuse before fetching") }.build()
        for (kind in listOf("create", "get")) {
            val json = options(kind).toString()
            assertThrows(IllegalArgumentException::class.java) {
                caller.verified(kind, rp, json, ByteArray(32), transport = never)
            }
            assertThrows(IllegalArgumentException::class.java) {
                Caller(app, signer.url64(), null).verified(kind, rp, json, null, transport = never)
            }
            assertThrows(IllegalArgumentException::class.java) {
                caller.verified(kind, "example.com", json, null, transport = never)
            }
        }
    }

    @Test fun needsTheExactPackageSignerAndLoginGrantOnTheRp() {
        val invalid = listOf(
            transport("[]"), transport(links(pkg = "org.example.other")),
            transport(links(hash = "AB:".repeat(31) + "AB")), transport(links(hash = ":$fingerprint")),
            transport(links(relation = "delegate_permission/common.handle_all_urls")),
            transport(type = "text/html"), transport(status = 302), transport(status = 404),
            transport(links() + " ".repeat(262145))
        )
        for (kind in listOf("create", "get")) for (client in invalid) {
            assertThrows(IllegalArgumentException::class.java) {
                caller.verified(kind, rp, options(kind).toString(), null, transport = client)
            }
        }
    }

    @Test fun appClientDataMatchesTheWebAuthnLimitedVerifier() {
        for (kind in listOf("get", "create")) {
            val expected = """{"type":"webauthn.$kind","challenge":"${challenge.url64()}","origin":"$origin","crossOrigin":false}"""
            assertArrayEquals(expected.toByteArray(), appClientData(kind, challenge, origin))
        }
    }

    @Test fun verificationIsBoundToTheRelyingPartyInTheOptions() {
        val browser = Caller("browser", "", "https://accounts.example.com", completeOrigin = true)
        val options = JSONObject().put("rpId", "other.example.com").toString()
        assertThrows(IllegalArgumentException::class.java) {
            browser.verified("get", "example.com", options, ByteArray(32))
        }
    }
}

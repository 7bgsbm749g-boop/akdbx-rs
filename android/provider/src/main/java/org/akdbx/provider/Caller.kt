package org.akdbx.provider

import androidx.credentials.provider.CallingAppInfo
import okhttp3.Call
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import java.net.InetAddress

// Release Chrome from Google's privileged-caller list. Never accept a package name alone.
private const val CHROME = "com.android.chrome"
private const val SIGNER = "F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83"
private const val BROWSERS = """{"apps":[{"type":"android","info":{"package_name":"$CHROME",
    "signatures":[{"build":"release","cert_fingerprint_sha256":"$SIGNER"}]}}]}"""

internal fun validDomain(domain: String): String {
    require(domain.length <= 253 && domain.matches(Regex("[a-z0-9.-]+")) && !domain.endsWith('.'))
    val url = "https://$domain/".toHttpUrl()
    require(url.host == domain && url.topPrivateDomain() != null)
    return domain
}

internal fun passkeyRp(kind: String, options: JSONObject): String {
    val id = when (kind) {
        "create" -> options.getJSONObject("rp").get("id")
        "get" -> options.get("rpId")
        else -> error("Unexpected passkey operation")
    }
    require(id is String)
    return validDomain(id)
}

internal fun permits(statements: JSONArray, app: String, signer: String): Boolean {
    require(signer.matches(Regex("[0-9a-f]{64}")))
    val fingerprint = signer.chunked(2).joinToString(":")
    for (i in 0 until statements.length()) {
        val statement = statements.optJSONObject(i) ?: continue
        val target = statement.optJSONObject("target") ?: continue
        val relations = statement.optJSONArray("relation") ?: continue
        val hashes = target.optJSONArray("sha256_cert_fingerprints") ?: continue
        if (target.optString("namespace") == "android_app" && target.optString("package_name") == app &&
            (0 until relations.length()).any { relations.optString(it) == "delegate_permission/common.get_login_creds" } &&
            (0 until hashes.length()).any {
                val hash = hashes.opt(it) as? String
                hash?.lowercase() == fingerprint || hash?.lowercase() == signer
            }) return true
    }
    return false
}

private val assetLinksClient = http.newBuilder().dns(object : okhttp3.Dns {
    override fun lookup(hostname: String) = InetAddress.getAllByName(hostname).toList().also { ips ->
        require(ips.none { it.isAnyLocalAddress || it.isLoopbackAddress || it.isSiteLocalAddress ||
            it.isLinkLocalAddress || it.isMulticastAddress || (it.address.size == 16 && it.address[0].toInt() and 254 == 252) })
    }
}).build()

// A screen can close while its website check waits on the single provider
// worker. Keep cancellation local to the activity, including a late start.
internal class WebsiteCheck(private val client: Call.Factory = assetLinksClient) : Call.Factory {
    private var current: Call? = null
    private var closed = false

    @Synchronized override fun newCall(request: Request): Call =
        client.newCall(request).also { if (closed) it.cancel() else current = it }

    @Synchronized fun close() {
        closed = true
        current?.cancel()
        current = null
    }
}

private fun verifyApp(domain: String, app: String, signer: String, transport: Call.Factory) {
    val request = Request.Builder().url("https://${validDomain(domain)}/.well-known/assetlinks.json").build()
    transport.newCall(request).execute().use {
        val body = requireNotNull(it.body)
        val type = body.contentType()
        require(it.code == 200 && type?.type == "application" && type.subtype == "json")
        val source = body.source()
        require(!source.request(262145))
        require(permits(JSONArray(source.readUtf8()), app, signer))
    }
}

internal data class Caller(
    val app: String, val current: String, val web: String?, private val completeOrigin: Boolean = false
) {
    // Autofill's ViewNode exposes scheme and hostname only, even for non-default ports.
    // In that flow web identifies the saved credential, never a verified receiving port.
    val formHost get() = if (completeOrigin) null else web?.toHttpUrl()?.host
    val destination get() = formHost?.let { "$it · any HTTPS port" } ?: web ?: app

    companion object {
        fun from(info: CallingAppInfo): Caller {
            val sig = info.signingInfo
            val current = sig.apkContentsSigners.single().toByteArray().hash()
            val origin = info.getOrigin(BROWSERS)
            if (origin != null) require(origin == site(origin) || origin == site(origin) + "/")
            return Caller(info.packageName, current.url64(), origin?.let(::site), completeOrigin = true)
        }

        fun form(app: String, signature: android.content.pm.SigningInfo, domain: String?): Caller {
            val cert = signature.apkContentsSigners.single().toByteArray().hash()
            val web = if (domain == null) null else {
                require(app == CHROME && cert.hex() == SIGNER.replace(":", "").lowercase())
                "https://${validDomain(domain)}"
            }
            return Caller(app, cert.url64(), web)
        }
    }

    fun verified(kind: String, rp: String, options: String?, hash: ByteArray?,
                 approvedHost: String? = null, transport: Call.Factory = assetLinksClient): JSONObject {
        val passkey = kind == "get" || kind == "create"
        val request = if (passkey) {
            require(completeOrigin && approvedHost == null)
            val json = JSONObject(requireNotNull(options))
            require(passkeyRp(kind, json) == rp)
            // Both vaults must parse exactly the options checked here.
            json.toString()
        } else {
            require(kind in setOf("password", "totp") && options == null && hash == null)
            null
        }
        val address = if (web == null) {
            // WebView FOR_APP and native requests identify the host APK. Only a
            // privileged browser may supply an origin or a client data hash.
            require(hash == null)
            verifyApp(rp, app, current.bytes64().hex(), transport)
            if (passkey) "android:apk-key-hash:$current" else "https://$rp"
        } else {
            if (!completeOrigin) {
                require(approvedHost == rp && rp == formHost && web == "https://$rp")
            } else if (passkey) {
                val host = web.toHttpUrl().host
                require(hash?.size == 32 && (host == rp || host.endsWith(".$rp")))
            }
            web
        }
        return JSONObject().put("kind", kind).put("origin", address).put("app", app)
            .put("options", request).put("hash", hash?.url64())
    }
}

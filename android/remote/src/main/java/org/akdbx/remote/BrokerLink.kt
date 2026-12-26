package org.akdbx.remote

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import okhttp3.Call
import okhttp3.CertificatePinner
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.io.IOException
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.concurrent.TimeUnit

/** The broker answered and refused: the pairing or the session is over. */
internal class Refused : Exception()

/**
 * The pinned, signed connection to one broker. The key signs with no unlock, because a session polls all the time.
 * The broker gives it no vault access.
 */
internal class BrokerLink private constructor(val origin: String, private val pin: String, val code: String) {
    companion object {
        private const val KEY = "akdbx-remote-v1"
        private val DOMAIN = "akdbx-android-remote-v1\u0000".toByteArray()
        private val http = OkHttpClient.Builder()
            .followRedirects(false).followSslRedirects(false).retryOnConnectionFailure(false)
            .callTimeout(12, TimeUnit.SECONDS).build()

        private fun prefs(context: Context) = context.getSharedPreferences("remote", Context.MODE_PRIVATE)
        private fun store() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        private fun ByteArray.url64() = Base64.getUrlEncoder().withoutPadding().encodeToString(this)

        fun load(context: Context): BrokerLink? = with(prefs(context)) {
            BrokerLink(getString("origin", null) ?: return null, getString("pin", null) ?: return null,
                getString("code", null) ?: return null)
        }

        fun forget(context: Context) {
            store().deleteEntry(KEY)
            prefs(context).edit().clear().apply()
        }

        // Only the public broker identity endpoint is used before pinning.
        fun discover(context: Context, address: String): BrokerLink {
            val url = address.toHttpUrl()
            require(url.isHttps && url.username.isEmpty() && url.password.isEmpty() && url.encodedPath == "/" &&
                url.query == null && url.fragment == null)
            val origin = url.toString().dropLast(1)
            val cert = http.newCall(Request.Builder().url("$origin/.well-known/akdbx-identity").build())
                .execute().use { response ->
                    require(response.isSuccessful)
                    response.handshake!!.peerCertificates.first()
                }
            if (!store().containsAlias(KEY)) {
                KeyPairGenerator.getInstance("EC", "AndroidKeyStore").apply {
                    initialize(KeyGenParameterSpec.Builder(KEY, KeyProperties.PURPOSE_SIGN)
                        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                        .setDigests(KeyProperties.DIGEST_SHA256).build())
                    generateKeyPair()
                }
            }
            val public = store().getCertificate(KEY).publicKey.encoded
            val code = MessageDigest.getInstance("SHA-256").digest(DOMAIN + cert.publicKey.encoded + public)
                .joinToString("") { "%02x".format(it) }.take(32)
            prefs(context).edit().putString("origin", origin).putString("pin", CertificatePinner.pin(cert))
                .putString("code", code).apply()
            return BrokerLink(origin, CertificatePinner.pin(cert), code)
        }
    }

    private val client = http.newBuilder().certificatePinner(
        CertificatePinner.Builder().add(origin.toHttpUrl().host, pin).build()).build()

    @Volatile private var active: Call? = null

    private fun post(body: JSONObject, wanted: () -> Boolean): JSONObject {
        body.put("remote", true).put("public", store().getCertificate(KEY).publicKey.encoded.url64())
        val request = Request.Builder().url("$origin/android/v1")
            .post(body.toString().toByteArray().toRequestBody("application/json".toMediaType())).build()
        val call = client.newCall(request).also { active = it }
        // An earlier cancel shows here, and a later one ends this call.
        if (!wanted()) throw IOException("cancelled")
        return call.execute().use {
            if (it.code == 403) throw Refused()
            // Another status comes from a proxy or a broker that restarts.
            if (!it.isSuccessful) throw IOException("HTTP ${it.code}")
            val source = it.body!!.source()
            if (source.request(64 * 1024)) throw Refused()
            JSONObject(source.readUtf8()).also { reply -> if (!reply.getBoolean("ok")) throw Refused() }
        }
    }

    /** Ends the call in progress, also one that sends a picture. After this, [call] must see that it is not wanted. */
    fun cancel() { active?.cancel() }

    fun call(request: JSONObject, wanted: () -> Boolean = { true }): JSONObject {
        val data = JSONObject(request.toString()).put("nonce", post(JSONObject(), wanted).getString("nonce")).toString()
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(store().getKey(KEY, null) as PrivateKey)
            update(DOMAIN)
            update(data.toByteArray())
            sign()
        }
        return post(JSONObject().put("message", data).put("signature", signature.url64()), wanted)
    }
}

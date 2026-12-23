package org.akdbx.provider

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import org.json.JSONArray
import okhttp3.CertificatePinner
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.UnrecoverableKeyException
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.concurrent.TimeUnit

fun ByteArray.hash() = MessageDigest.getInstance("SHA-256").digest(this)
fun ByteArray.url64(): String = Base64.getUrlEncoder().withoutPadding().encodeToString(this)
fun String.bytes64(): ByteArray = Base64.getUrlDecoder().decode(this)
fun ByteArray.hex() = joinToString("") { "%02x".format(it) }

private const val CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"

/** The 8-character code for a 32-digit device hash, such as ABCD-EFGH: its first 40 bits, 5 at a time. */
fun shortCode(device: String): String {
    val bits = device.take(10).toLong(16)
    val letters = (35 downTo 0 step 5).map { CODE_ALPHABET[((bits shr it) and 31).toInt()] }.joinToString("")
    return letters.take(4) + "-" + letters.drop(4)
}
private fun ByteArray.has(part: ByteArray) = (0..size - part.size).any { i -> part.indices.all { this[i + it] == part[it] } }

val Context.config get() = getSharedPreferences("provider", Context.MODE_PRIVATE)
val Context.localMode get() = config.getBoolean("local", false)
val Context.ready get() = if (localMode) vaultFile.exists() else config.contains("pin") && Remote.hasKey()

// Last confirmed grant controls the chooser. The broker still checks every operation.
val Context.canFillPasswords get() = ready && (localMode || config.getBoolean("passwords", false))
val Context.canRegister get() = ready && (localMode || config.getBoolean("register", false))

// The device key needs the user's biometric or screen lock; the key of older versions did not.
private const val DEVICE = "akdbx-device-v2"
private const val OLD_DEVICE = "akdbx-device-v1"
// A saved pairing records the version of its key, so that the update finds older pairings without a Keystore read.
private const val PAIRING_VERSION = 2
// One unlock lets the key sign for this long: a sign-in signs twice (the account list, then the choice).
const val AUTH_SECONDS = 60
private val domain = "akdbx-android-v1\u0000".toByteArray()
private const val ATTESTATION = "1.3.6.1.4.1.11129.2.1.17"
internal val http = OkHttpClient.Builder()
    .followRedirects(false).followSslRedirects(false).retryOnConnectionFailure(false)
    .callTimeout(15, TimeUnit.SECONDS).build()

fun site(raw: String): String {
    require(raw.length <= 4096 && raw.all { it.code in 33..126 && it != '\\' })
    require(raw.startsWith("https://", ignoreCase = true))
    val url = raw.toHttpUrl()
    require(url.isHttps && url.username.isEmpty() && url.password.isEmpty() && '*' !in url.host)
    return url.newBuilder().encodedPath("/").query(null).fragment(null).build().toString().dropLast(1)
}

internal fun JSONObject.array(name: String): List<JSONObject> {
    val list = getJSONArray(name)
    return List(list.length()) { list.getJSONObject(it) }
}

internal fun interface Vault {
    fun call(request: JSONObject): JSONObject
}

/** A refusal whose text the user can act on. */
class Refusal(message: String) : Exception(message)

internal class Remote private constructor(val origin: String, val pin: String, val code: String, transport: OkHttpClient = http) : Vault {
    companion object {
        private fun store() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

        fun hasKey() = runCatching { store().containsAlias(DEVICE) }.getOrDefault(false)

        /** A pairing of an older version, whose key works without the user's unlock, is removed. */
        fun upgrade(context: Context): Boolean {
            if (!context.config.contains("pin") || context.config.getInt("pairing", 1) >= PAIRING_VERSION) return false
            return runCatching { forget(context) }.isSuccess
        }

        // The key of an unfinished pairing with this broker stays, so that an approval of its device code still works.
        // A missing key, a key that cannot be used and one made for another broker are replaced; another failed
        // Keystore read stops the connection and keeps the key.
        private fun reusable(challenge: ByteArray, userAuth: Boolean): Boolean {
            val leaf = store().getCertificate(DEVICE) as X509Certificate? ?: return false
            val key = try {
                store().getKey(DEVICE, null) as PrivateKey? ?: return false
            } catch (e: UnrecoverableKeyException) {
                return false
            }
            val info = KeyFactory.getInstance(key.algorithm, "AndroidKeyStore").getKeySpec(key, KeyInfo::class.java)
            return info.isUserAuthenticationRequired == userAuth &&
                leaf.getExtensionValue(ATTESTATION)?.has(challenge) == true
        }

        // The key is made in the phone's secure hardware and attested for this broker's TLS key. Each use needs
        // the user's biometric or screen lock, except in the instrumented lab, which cannot unlock.
        private fun generate(challenge: ByteArray, userAuth: Boolean) {
            KeyPairGenerator.getInstance("EC", "AndroidKeyStore").apply {
                initialize(KeyGenParameterSpec.Builder(DEVICE, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setAttestationChallenge(challenge)
                    .apply {
                        if (userAuth) {
                            setUserAuthenticationRequired(true)
                            setUserAuthenticationParameters(AUTH_SECONDS,
                                KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
                            setInvalidatedByBiometricEnrollment(false)
                        }
                    }.build())
                generateKeyPair()
            }
        }

        // Only the public broker identity endpoint is used before pinning.
        internal fun discover(address: String, transport: OkHttpClient = http, userAuth: Boolean = true): Remote {
            val origin = site(address)
            require(address.trimEnd('/') == origin)
            val cert = transport.newCall(Request.Builder().url("$origin/.well-known/akdbx-identity").build())
                .execute().use { response ->
                    require(response.isSuccessful)
                    response.handshake!!.peerCertificates.first()
                }
            // A connection to another broker gets a new key, attested for that broker.
            val challenge = (domain + cert.publicKey.encoded).hash()
            val public = try {
                if (!reusable(challenge, userAuth)) {
                    store().deleteEntry(OLD_DEVICE)
                    store().deleteEntry(DEVICE)
                    generate(challenge, userAuth)
                }
                store().getCertificate(DEVICE).publicKey.encoded
            } catch (e: Exception) {
                throw Refusal("This phone could not make its device key in its secure hardware. Connect the phone " +
                    "to the internet and try again, also after a system update. A device vault works without it.")
            }
            val device = (domain + cert.publicKey.encoded + public).hash().hex().take(32)
            return Remote(origin, CertificatePinner.pin(cert), device, transport)
        }

        fun load(context: Context) = with(context.config) {
            Remote(getString("origin", null)!!, getString("pin", null)!!, getString("code", null)!!)
        }

        fun forget(context: Context) {
            store().deleteEntry(OLD_DEVICE)
            store().deleteEntry(DEVICE)
            context.config.edit().remove("code").remove("pin").remove("origin").remove("pairing")
                .remove("register").remove("passwords").apply()
        }
    }

    private val client = transport.newBuilder().certificatePinner(
        CertificatePinner.Builder().add(origin.toHttpUrl().host, pin).build()).build()

    // A passkey registration makes the broker commit the vault, which re-runs the vault's Argon2
    // KDF; a hardened vault (e.g. 119 iterations) holds the socket open, without writing a byte,
    // well past the default timeouts, so the READ timeout must cover it. Only the signed create
    // call uses these longer deadlines: discovery, Digital Asset Links checks and sign-in keep the
    // short ones, so a slow site or broker cannot tie up the provider's worker for minutes.
    private val registerClient = client.newBuilder()
        .connectTimeout(30, TimeUnit.SECONDS).writeTimeout(60, TimeUnit.SECONDS)
        .readTimeout(150, TimeUnit.SECONDS).callTimeout(180, TimeUnit.SECONDS).build()

    fun save(context: Context, status: JSONObject) {
        context.config.edit().putString("origin", origin).putString("pin", pin)
            .putBoolean("register", status.getBoolean("register"))
            .putBoolean("passwords", status.getBoolean("passwords"))
            .putString("code", code).putInt("pairing", PAIRING_VERSION).putBoolean("local", false).apply()
    }

    private fun post(body: JSONObject, slow: Boolean = false): JSONObject {
        body.put("public", store().getCertificate(DEVICE).publicKey.encoded.url64())
        val req = Request.Builder().url("$origin/android/v1")
            .post(body.toString().toByteArray().toRequestBody("application/json".toMediaType())).build()
        return (if (slow) registerClient else client).newCall(req).execute().use {
            val source = it.body!!.source()
            require(!source.request(1024 * 1024))
            val reply = JSONObject(source.readUtf8())
            val error = reply.optString("error")
            if (error.startsWith("attestation: ")) {
                // The broker never accepts this key: the next connection makes a new one.
                runCatching { store().deleteEntry(DEVICE) }
                throw Refusal("The broker refused this phone's key: ${error.removePrefix("attestation: ")}. " +
                    "Update AKDBX if you can, then connect to the broker again for a new device code " +
                    "(first Forget this broker, if the app shows it).")
            }
            require(it.isSuccessful && reply.getBoolean("ok"))
            reply
        }
    }

    /** The short code once the broker knows this phone's key; null for a broker that takes only the full code. */
    var short: String? = null
        private set

    // The broker learns the device hash for the short code; it grants nothing.
    fun announce(): Remote = apply {
        short = runCatching { post(JSONObject().put("announce", true)).getString("code") }.getOrNull()
            ?.takeIf { it == shortCode(code) }
    }

    // The first call after an approval sends the key's attestation; the broker answers nothing before it.
    fun check(): JSONObject {
        val chain = store().getCertificateChain(DEVICE) ?: throw Refusal("This phone cannot read its device key. " +
            "Try again; if this continues, connect to the broker again for a new device code.")
        return call(JSONObject().put("kind", "status").put("attestation", JSONArray(chain.map { it.encoded.url64() })))
    }

    // The key signs only within its unlock: initSign throws UserNotAuthenticatedException before any request.
    private fun signer(): Signature = try {
        Signature.getInstance("SHA256withECDSA").apply { initSign(store().getKey(DEVICE, null) as PrivateKey) }
    } catch (e: KeyPermanentlyInvalidatedException) {
        throw Refusal("The device key stopped working because the screen lock was removed or reset. " +
            "Forget this broker and pair again.")
    } catch (e: UnrecoverableKeyException) {
        // Android reports a key that the screen lock reset invalidated this way too.
        throw Refusal("This phone cannot use its device key. If you removed or reset the screen lock, forget this " +
            "broker and pair again; otherwise try again.")
    }

    override fun call(request: JSONObject): JSONObject {
        // Only a registration commits the vault and can take minutes; the nonce fetch stays quick.
        val slow = request.optString("kind") == "create"
        val signer = signer()
        val data = JSONObject(request.toString()).put("nonce", post(JSONObject()).getString("nonce")).toString()
        val signature = signer.run {
            update(domain)
            update(data.toByteArray())
            sign()
        }
        return post(JSONObject().put("message", data).put("signature", signature.url64()), slow = slow)
    }
}

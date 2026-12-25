package org.akdbx.provider

import android.content.Context
import app.keemobile.kotpass.cryptography.EncryptedValue
import app.keemobile.kotpass.database.*
import app.keemobile.kotpass.database.modifiers.modifyContent
import app.keemobile.kotpass.database.header.KdfParameters.Argon2
import app.keemobile.kotpass.models.*
import com.upokecenter.cbor.CBORObject
import okhttp3.HttpUrl.Companion.toHttpUrl
import org.apache.commons.codec.binary.Base32
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.StandardCopyOption.*
import java.security.*
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

val Context.vaultFile get() = File(noBackupFilesDir, "device.kdbx")
private const val PREFIX = "KPEX_PASSKEY_"
// akdbx's provider ID in new credentials; the desktop broker writes the same value.
internal val AAGUID: ByteArray = UUID.fromString("dc7e23c2-babe-49f3-a060-9b92e818e504").let {
    ByteBuffer.allocate(16).putLong(it.mostSignificantBits).putLong(it.leastSignificantBits).array()
}
private val excluded = setOf("akdbx.card", "akdbx.identity", "akdbx.secret-record", "akdbx.version-capsules")
private val passwordless = setOf("akdbx.passwordless", "akdbx.passwordless-sso", "akdbx.auth-method")
private fun Entry.field(name: String) = fields[name]?.content.orEmpty()
private fun Entry.pass(name: String) = field(PREFIX + name)
private fun Entry.credentialId() = pass("GENERATED_USER_ID").ifEmpty { pass("CREDENTIAL_ID") }
private fun Entry.flag(name: String) = fields[PREFIX + name]?.content?.let { it in setOf("1", "true", "True") } ?: true
private val additionalUrl = Regex("KP2A_URL(_[1-9][0-9]{0,3})?")
private fun Entry.matches(origin: String): Boolean {
    val keys = fields.keys.filter { additionalUrl.matches(it) }
        .sortedBy { it.removePrefix("KP2A_URL_").toIntOrNull() ?: -1 }.take(32)
    return (keys + "URL").any { runCatching { site(field(it)) == origin }.getOrDefault(false) }
}
private fun protected(text: String) = EntryValue.Encrypted(EncryptedValue.fromString(text))
private fun KeePassDatabase.entries() = content.group.findChildEntries(true, content.meta.recycleBinUuid) {
    it.fields.keys.none { key -> key in excluded }
}.flatMap { it.second }

internal class Candidate(val source: String, val entry: Entry) {
    val selection = "$source/${entry.uuid}"
}

/** A desktop merge preserves UUIDs. Deduplicate by RP and credential ID, never by UUID alone. */
internal fun candidates(device: List<Entry>, snapshot: List<Entry>, kind: String, origin: String,
                        rp: String?, allowed: Set<String>): Pair<List<Candidate>, Boolean> {
    val matches = (device.map { Candidate("Device", it) } + snapshot.map { Candidate("Snapshot", it) })
        .filter { candidate ->
            val entry = candidate.entry
            when (kind) {
                "get" -> entry.pass("RELYING_PARTY") == rp && entry.credentialId().isNotBlank() &&
                    entry.pass("PRIVATE_KEY_PEM").isNotEmpty() &&
                    (allowed.isEmpty() || entry.credentialId() in allowed)
                "password" -> entry.fields.keys.none { it in passwordless } &&
                    entry.field("Password").isNotBlank() && entry.matches(origin)
                "totp" -> entry.field("otp").isNotBlank() && entry.matches(origin)
                else -> false
            }
        }
    require(matches.distinctBy { it.selection }.size == matches.size)
    if (kind != "get") return matches to false
    var conflict = false
    val available = matches.groupBy { it.entry.credentialId() }.values.mapNotNull { copies ->
        val first = copies.first().entry
        if (copies.drop(1).any { copy ->
                copy.entry.pass("USER_HANDLE") != first.pass("USER_HANDLE") ||
                    copy.entry.pass("PRIVATE_KEY_PEM").trim() != first.pass("PRIVATE_KEY_PEM").trim()
            }) {
            conflict = true
            null
        } else copies.first()
    }
    return available to conflict
}

internal fun otp(raw: String, time: Long): String {
    require(raw.startsWith("otpauth://totp/"))
    val uri = raw.replaceFirst("otpauth://", "https://").toHttpUrl()
    require(uri.host == "totp" && uri.querySize == uri.queryParameterNames.size)
    val digits = (uri.queryParameter("digits") ?: "6").toInt()
    val period = (uri.queryParameter("period") ?: "30").toLong()
    val algorithm = (uri.queryParameter("algorithm") ?: "SHA1").uppercase()
    require(digits in setOf(6, 8) && period in 1..3600 && algorithm in setOf("SHA1", "SHA256", "SHA512"))
    val secret = uri.queryParameter("secret")!!.uppercase().replace(" ", "").trimEnd('=')
    require(secret.matches(Regex("[A-Z2-7]{16,205}")))
    val decoder = Base32()
    val key = decoder.decode(secret)
    require(decoder.encodeToString(key).trimEnd('=') == secret)
    val mac = Mac.getInstance("Hmac$algorithm")
    mac.init(SecretKeySpec(key, mac.algorithm))
    val result = mac.doFinal(ByteBuffer.allocate(8).putLong(time / period).array())
    val n = ByteBuffer.wrap(result).getInt(result.last().toInt() and 15) and Int.MAX_VALUE
    return n.toString().padStart(digits, '0').takeLast(digits)
}

// The WebAuthn limited verifier compares a byte prefix. JSONObject does not
// guarantee member order. Keep the broker's type, challenge, origin, crossOrigin order.
internal fun appClientData(kind: String, challenge: ByteArray, origin: String): ByteArray {
    require(kind == "create" || kind == "get")
    require(origin.matches(Regex("android:apk-key-hash:[A-Za-z0-9_-]{43}")))
    return """{"type":"webauthn.$kind","challenge":"${challenge.url64()}","origin":"$origin","crossOrigin":false}"""
        .toByteArray()
}

/** Only AKDBX's own KDBX is writable. A linked snapshot stays byte-for-byte intact. */
internal class Local private constructor(
    private val file: File, private val db: KeePassDatabase, private val linked: KeePassDatabase?,
    private val revision: String
) : Vault {
    companion object {
        fun credentials(password: String) = Credentials.from(EncryptedValue.fromString(password))
        fun snapshot(file: File) = File(file.parentFile, "linked.kdbx")

        @Synchronized fun init(file: File, password: String, source: ByteArray? = null) {
            require(password.isNotEmpty() && !file.exists())
            val keys = credentials(password)
            source?.let { KeePassDatabase.decode(it.inputStream(), keys, kdfProvider = VaultKdf) }
            val empty = KeePassDatabase.Ver4x.create("AKDBX", Meta(name = "AKDBX"), keys)
            val kdf = empty.header.kdfParameters as Argon2
            val db = empty.copy(header = empty.header.copy(kdfParameters = kdf.copy(
                variant = Argon2.Variant.Argon2id)))
            // A stopped first import can leave only an orphan snapshot. Never attach it to a new vault.
            if (source != null) replace(snapshot(file), source) else Files.deleteIfExists(snapshot(file).toPath())
            save(file, db, null)
        }

        @Synchronized fun refresh(file: File, password: String, source: ByteArray) {
            val keys = credentials(password)
            KeePassDatabase.decode(file.inputStream(), keys, kdfProvider = VaultKdf)
            val before = KeePassDatabase.decode(snapshot(file).inputStream(), keys, kdfProvider = VaultKdf)
            val after = KeePassDatabase.decode(source.inputStream(), keys, kdfProvider = VaultKdf)
            require(before.content.group.uuid == after.content.group.uuid)
            replace(snapshot(file), source)
        }

        @Synchronized fun open(file: File, password: String): Local {
            val keys = credentials(password)
            val db = KeePassDatabase.decode(file.inputStream(), keys, kdfProvider = VaultKdf)
            val linked = snapshot(file).takeIf { it.exists() }?.let { KeePassDatabase.decode(it.inputStream(), keys, kdfProvider = VaultKdf) }
            return Local(file, db, linked, revision(file))
        }

        private fun revision(file: File) = file.readBytes().hash().url64() +
            (snapshot(file).takeIf { it.exists() }?.readBytes()?.hash()?.url64() ?: "")

        private fun replace(file: File, bytes: ByteArray) {
            val tmp = File.createTempFile("vault", ".tmp", file.parentFile)
            try {
                tmp.outputStream().use { it.write(bytes); it.fd.sync() }
                Files.move(tmp.toPath(), file.toPath(), ATOMIC_MOVE, REPLACE_EXISTING)
            } finally { tmp.delete() }
        }

        private fun save(file: File, db: KeePassDatabase, added: Entry?) {
            val output = java.io.ByteArrayOutputStream()
            db.encode(output, kdfProvider = VaultKdf)
            val data = output.toByteArray()
            val read = KeePassDatabase.decode(data.inputStream(), db.credentials, kdfProvider = VaultKdf)
            require(read.content.group.entries.map { it.uuid } == db.content.group.entries.map { it.uuid })
            if (added != null) {
                val entry = read.content.group.entries.single { it.uuid == added.uuid }
                require(added.fields.all { (k, v) -> entry.field(k) == v.content })
            }
            replace(file, data)
        }
    }

    override fun call(request: JSONObject): JSONObject = synchronized(Companion) {
        require(revision(file) == revision)
        val kind = request.getString("kind")
        val origin = request.getString("origin")
        val opts = request.optString("options").takeIf { it.isNotBlank() }?.let { JSONObject(it) }
        val device = db.entries()
        val imported = linked?.entries().orEmpty()
        if (kind == "create") return@synchronized create(request, opts!!, device + imported)
        val choices = JSONArray()
        val allow = opts?.takeIf { it.has("allowCredentials") }?.array("allowCredentials").orEmpty()
        val (matches, conflict) = candidates(device, imported, kind, origin, opts?.getString("rpId"),
            allow.map { it.getString("id") }.toSet())
        for (candidate in matches) {
            val entry = candidate.entry
            val id = candidate.selection
            val name = if (kind == "get") entry.field("KPXC_PASSKEY_USERNAME").ifEmpty { entry.pass("USERNAME") }.ifEmpty { entry.field("UserName") }
                else entry.field("UserName")
            if (request.optString("selection") == id) {
                return@synchronized when (kind) {
                    "password" -> JSONObject().put("username", name).put("password", entry.field("Password"))
                    "totp" -> JSONObject().put("code", otp(entry.field("otp"), System.currentTimeMillis() / 1000))
                    "get" -> assertion(request, opts!!, entry)
                    else -> error("Unsupported")
                }
            }
            val title = entry.field("Title") + if (linked != null) " · ${candidate.source}" else ""
            choices.put(JSONObject().put("username", name).put("title", title).put("selection", id))
        }
        JSONObject().put("choices", choices).put("conflict", conflict)
    }

    private fun response(request: JSONObject, options: JSONObject, rp: String, id: String, flags: Int,
                         build: (JSONObject, ByteArray, ByteArray) -> Unit): JSONObject {
        val kind = request.getString("kind")
        val challenge = options.getString("challenge").bytes64()
        require(challenge.size in 16..1024)
        val hash = request.optString("hash").takeIf { it.isNotEmpty() }?.bytes64()
        val client = if (hash == null) appClientData(kind, challenge, request.getString("origin")) else byteArrayOf()
        val auth = rp.toByteArray().hash() + flags.toByte() + ByteArray(4)
        val body = JSONObject().put("clientDataJSON", client.url64())
        build(body, auth, hash ?: client.hash())
        return JSONObject().put("credential", JSONObject().put("rawId", id).put("id", id).put("type", "public-key")
            .put("response", body).put("authenticatorAttachment", "platform").put("clientExtensionResults", JSONObject()))
    }

    private fun assertion(request: JSONObject, options: JSONObject, entry: Entry): JSONObject {
        val bytes = Base64.getMimeDecoder().decode(entry.pass("PRIVATE_KEY_PEM")
            .substringAfter("-----BEGIN PRIVATE KEY-----").substringBefore("-----END PRIVATE KEY-----"))
        val key = listOf("EC", "RSA", "Ed25519").firstNotNullOf { alg ->
            runCatching { KeyFactory.getInstance(alg).generatePrivate(PKCS8EncodedKeySpec(bytes)) }.getOrNull()
        }
        val algorithm = when (key.algorithm) {
            "EC" -> "SHA256withECDSA"
            "RSA" -> "SHA256withRSA"
            else -> "Ed25519"
        }
        val flags = 5 + (if (entry.flag("FLAG_BE")) 8 else 0) + (if (entry.flag("FLAG_BS")) 16 else 0)
        return response(request, options, options.getString("rpId"), entry.credentialId(), flags) { body, auth, hash ->
            val signature = Signature.getInstance(algorithm).run { initSign(key); update(auth + hash); sign() }
            body.put("authenticatorData", auth.url64()).put("signature", signature.url64())
                .put("userHandle", entry.pass("USER_HANDLE"))
        }
    }

    private fun create(request: JSONObject, options: JSONObject, entries: List<Entry>): JSONObject {
        val rp = options.getJSONObject("rp").getString("id")
        val user = options.getJSONObject("user")
        val username = user.getString("name")
        require(user.getString("id").bytes64().size in 1..64)
        require(options.array("pubKeyCredParams").isEmpty() || options.array("pubKeyCredParams").any { it.getInt("alg") == -7 && it.getString("type") == "public-key" })
        require(options.optJSONObject("authenticatorSelection")?.optString("authenticatorAttachment") != "cross-platform")
        if (options.has("excludeCredentials")) require(options.array("excludeCredentials").none { item ->
            entries.any { it.pass("RELYING_PARTY") == rp && it.credentialId() == item.getString("id") }
        })
        val key = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        val point = (key.public as ECPublicKey).w
        val cose = CBORObject.NewMap().Add(1, 2).Add(3, -7).Add(-1, 1)
            .Add(-2, point.affineX.toByteArray().fixed()).Add(-3, point.affineY.toByteArray().fixed()).EncodeToBytes()
        val id = ByteArray(32).also(SecureRandom()::nextBytes)
        val result = response(request, options, rp, id.url64(), 0x4d) { body, auth, _ ->
            val data = auth + AAGUID + byteArrayOf(0, 32) + id + cose
            val attestation = CBORObject.NewMap().Add("fmt", "none").Add("attStmt", CBORObject.NewMap())
                .Add("authData", data).EncodeToBytes()
            body.put("attestationObject", attestation.url64()).put("authenticatorData", data.url64())
                .put("publicKey", key.public.encoded.url64()).put("publicKeyAlgorithm", -7)
                .put("transports", JSONArray().put("internal"))
        }
        val pem = "-----BEGIN PRIVATE KEY-----\n" + Base64.getEncoder().encodeToString(key.private.encoded)
            .chunked(64).joinToString("\n") + "\n-----END PRIVATE KEY-----\n"
        val added = Entry(UUID.randomUUID(), tags = listOf("Passkey"), fields = EntryFields(mapOf(
            "Title" to EntryValue.Plain(rp), "UserName" to EntryValue.Plain(username),
            "URL" to EntryValue.Plain("https://$rp"), "Password" to protected(""),
            PREFIX + "USERNAME" to EntryValue.Plain(username), PREFIX + "RELYING_PARTY" to EntryValue.Plain(rp),
            PREFIX + "PRIVATE_KEY_PEM" to protected(pem), PREFIX + "CREDENTIAL_ID" to protected(id.url64()),
            PREFIX + "USER_HANDLE" to protected(user.getString("id")), PREFIX + "FLAG_BE" to EntryValue.Plain("1"),
            PREFIX + "FLAG_BS" to EntryValue.Plain("0")
        )))
        save(file, db.modifyContent { copy(group = group.copy(entries = group.entries + added)) }, added)
        return result
    }

    private fun ByteArray.fixed() = (ByteArray(32) + this).takeLast(32).toByteArray()
}

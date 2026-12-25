package org.akdbx.provider

import android.content.Context
import android.content.pm.PackageManager
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.ProviderCreateCredentialRequest
import androidx.credentials.provider.ProviderGetCredentialRequest
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import org.json.JSONObject
import java.io.File
import java.nio.file.Files
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

/** The Credential Manager side of WebView FOR_APP. No web page, network or configured vault. */
internal fun webViewPasskeyLab(context: Context) {
    val app = context.packageName
    check(app == "org.akdbx.provider.debug")
    val flags = PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong())
    val signing = checkNotNull(context.packageManager.getPackageInfo(app, flags).signingInfo)
    val signer = signing.apkContentsSigners.single().toByteArray().hash()
    val origin = "android:apk-key-hash:${signer.url64()}"
    val info = CallingAppInfo(app, signing, null)
    val rp = "accounts.example.com"
    check(runCatching { Caller.from(CallingAppInfo(app, signing, "https://$rp")) }.exceptionOrNull()
        is IllegalStateException)

    val links = """[{"relation":["delegate_permission/common.get_login_creds"],"target":{
        "namespace":"android_app","package_name":"$app",
        "sha256_cert_fingerprints":["${signer.hex().chunked(2).joinToString(":").uppercase()}"]}}]"""
    var checks = 0
    val transport = http.newBuilder().addInterceptor { chain ->
        check(chain.request().url.toString() == "https://$rp/.well-known/assetlinks.json")
        checks++
        Response.Builder().request(chain.request()).protocol(Protocol.HTTP_1_1).code(200).message("Lab")
            .body(links.toResponseBody("application/json".toMediaType())).build()
    }.build()

    val directory = Files.createTempDirectory(context.cacheDir.toPath(), "passkey-lab-").toFile()
    try {
        val vault = File(directory, "synthetic.kdbx")
        val password = "AKDBX synthetic test only"
        Local.init(vault, password)
        val first = ByteArray(32) { it.toByte() }.url64()
        val options = CreatePublicKeyCredentialRequest("""{
            "challenge":"$first","rp":{"id":"$rp","name":"Example"},
            "user":{"name":"lab","displayName":"Lab","id":"AQID"},
            "pubKeyCredParams":[{"type":"public-key","alg":-7}]}""")
        val create = ProviderCreateCredentialRequest.fromBundle(ProviderCreateCredentialRequest.asBundle(
            ProviderCreateCredentialRequest(options, info, null)))
        val registration = create.callingRequest as CreatePublicKeyCredentialRequest
        val save = Caller.from(create.callingAppInfo).verified("create", rp, registration.requestJson,
            registration.clientDataHash, transport = transport)
        val created = Local.open(vault, password).call(save).getJSONObject("credential")
        val response = created.getJSONObject("response")
        fun checkData(body: JSONObject, kind: String, challenge: String): ByteArray {
            val data = body.getString("clientDataJSON").bytes64()
            val expected = """{"type":"webauthn.$kind","challenge":"$challenge","origin":"$origin","crossOrigin":false}"""
            check(data.contentEquals(expected.toByteArray()))
            return data
        }
        checkData(response, "create", first)
        check(response.getString("authenticatorData").bytes64().copyOfRange(37, 53).contentEquals(AAGUID))
        val key = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(response.getString("publicKey").bytes64()))

        val second = ByteArray(32) { (it + 1).toByte() }.url64()
        val option = GetPublicKeyCredentialOption("""{"challenge":"$second","rpId":"$rp",
            "allowCredentials":[{"type":"public-key","id":"${created.getString("id")}"}]}""")
        val get = ProviderGetCredentialRequest.fromBundle(ProviderGetCredentialRequest.asBundle(
            ProviderGetCredentialRequest(listOf(option), info, null)))
        val assertion = get.credentialOptions.single() as GetPublicKeyCredentialOption
        val lookup = Caller.from(get.callingAppInfo).verified("get", rp, assertion.requestJson,
            assertion.clientDataHash, transport = transport)
        val local = Local.open(vault, password)
        val choice = local.call(lookup).array("choices").single()
        val used = local.call(lookup.put("selection", choice.getString("selection"))).getJSONObject("credential")
        check(used.getString("id") == created.getString("id") && checks == 2)
        val signed = used.getJSONObject("response")
        val data = checkData(signed, "get", second)
        val auth = signed.getString("authenticatorData").bytes64()
        check(auth.copyOfRange(0, 32).contentEquals(rp.toByteArray().hash()))
        check(Signature.getInstance("SHA256withECDSA").run {
            initVerify(key)
            update(auth + data.hash())
            verify(signed.getString("signature").bytes64())
        })
    } finally {
        check(directory.deleteRecursively())
    }
}

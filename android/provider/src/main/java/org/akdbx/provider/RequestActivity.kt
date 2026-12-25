package org.akdbx.provider

import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import android.service.autofill.Dataset
import android.service.autofill.Field
import android.service.autofill.Presentations
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.credentials.*
import androidx.credentials.provider.PendingIntentHandler as Handler
import org.json.JSONObject

class RequestActivity : Screen() {
    private val website = WebsiteCheck()
    private lateinit var kind: String
    private lateinit var caller: Caller
    private var options: String? = null
    private var hash: ByteArray? = null
    private var allowed = emptySet<String>()
    private var account = ""
    private val local by lazy { localMode }
    private val timeout = Runnable { finish() }

    override fun onStop() {
        super.onStop()
        // Discard any unlocked account picker when switched away or the screen locks.
        if (!prompting) finish()
    }

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        if (state != null || !ready) return finish()
        runCatching { start() }.onFailure { refused("The Android request or caller is not supported.") }
    }

    private fun start() {
        kind = intent.action!!
        when (kind) {
            "form" -> {
                kind = intent.getStringExtra("kind")!!
                val app = intent.getStringExtra("package")!!
                val info = packageManager.getPackageInfo(app, PackageManager.PackageInfoFlags.of(
                    PackageManager.GET_SIGNING_CERTIFICATES.toLong()))
                caller = Caller.form(app, info.signingInfo!!, intent.getStringExtra("domain"))
            }
            "create" -> {
                val request = Handler.retrieveProviderCreateCredentialRequest(intent)!!
                val opt = request.callingRequest as CreatePublicKeyCredentialRequest
                caller = Caller.from(request.callingAppInfo)
                options = opt.requestJson
                hash = opt.clientDataHash
            }
            "get", "password" -> {
                val request = Handler.retrieveProviderGetCredentialRequest(intent)!!
                caller = Caller.from(request.callingAppInfo)
                if (kind == "get") {
                    val opt = request.credentialOptions.filterIsInstance<GetPublicKeyCredentialOption>().single()
                    options = opt.requestJson
                    hash = opt.clientDataHash
                } else allowed = request.credentialOptions.filterIsInstance<GetPasswordOption>().single().allowedUserIds
            }
            else -> error("Unknown request")
        }
        val domain = options?.let {
            val json = JSONObject(it)
            if (kind == "create") account = json.getJSONObject("user").getString("name")
            passkeyRp(kind, json)
        } ?: caller.web?.removePrefix("https://")
        val formHost = caller.formHost
        if (formHost != null) {
            header("Check the website", formHost)
            val item = if (kind == "totp") "code" else "login"
            label("Android hides the port for this Chrome form. Your $item is saved for HTTPS port 443. " +
                "A different service on another port at $formHost could receive it.")
            label("Continue only if you trust every HTTPS service on this host.", bold = true)
            button("Cancel", true) { finish() }
            button("Allow once on any HTTPS port") { verify(formHost, approvedHost = formHost) }
        } else if (domain == null) {
            header("Verify the app", "Enter the website for ${caller.app}. The site must authorize this app to use its logins.")
            val host = edit("example.com")
            button("Verify website", true) { verify(host.text.toString().trim().lowercase()) }
            button("Cancel") { finish() }
        } else verify(domain)
    }

    private fun verify(domain: String, approvedHost: String? = null) {
        work("Verifying caller", "This site has not authorized the requesting app or browser.",
            { caller.verified(kind, domain, options, hash, approvedHost, website) }) { request ->
            val title = when (kind) {
                "create" -> "Save a passkey"
                "get" -> "Use a passkey"
                "password" -> "Fill a password"
                else -> "Fill a code"
            }
            header(title, domain)
            label(caller.destination)
            if (kind == "create") label(account, bold = true)
            if (local) {
                val password = edit("Device vault password", true)
                button(if (kind == "create") "Unlock and save" else "Unlock vault", true) {
                    val secret = password.text.toString()
                    password.text.clear()
                    use(request) { Local.open(vaultFile, secret) }
                }
            } else {
                val remote = Remote.load(this)
                label("Broker · ${remote.origin}")
                // The device key signs only after this unlock: the broker gets no request without it.
                button("Verify and continue", true) { unlockKey(title, domain) { use(request) { remote } } }
            }
            button("Cancel") { finish() }
        }
    }

    private fun use(request: JSONObject, open: () -> Vault) {
        val error = if (local) "Check the device vault password and request."
            else "Check your connection, pairing, permissions and broker lock."
        work(if (kind == "create") "Saving passkey" else "Looking up accounts", error, {
            val vault = open()
            vault to vault.call(request)
        }) { (vault, result) ->
            if (kind == "create") return@work deliver(result)
            val choices = result.array("choices").filter { allowed.isEmpty() || it.getString("username") in allowed }
            header("Choose an account", if (choices.isEmpty()) "No eligible credentials found." else caller.destination)
            if (result.optBoolean("conflict")) {
                label("A passkey has conflicting copies. Reconcile the keys in KeePass and refresh the snapshot.")
            }
            window.decorView.postDelayed(timeout, 120000)
            choices.forEach { choice ->
                val name = choice.getString("username").ifEmpty { "Unnamed account" }
                button(name + "\n" + choice.getString("title")) {
                    // The unlock of "Verify and continue" usually still holds; after it ends, the user unlocks again.
                    keyWork(name, caller.destination, "Completing request", error, {
                        vault.call(request.put("selection", choice.getString("selection")))
                    }, ::deliver)
                }
            }
            button("Cancel") { finish() }
        }
    }

    private fun deliver(result: JSONObject) {
        runCatching {
            val reply = Intent()
            when {
                intent.action == "form" -> {
                    val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1)
                    presentation.setTextViewText(android.R.id.text1, "AKDBX")
                    val data = Dataset.Builder(Presentations.Builder().setMenuPresentation(presentation).build())
                    val target = intent.getParcelableExtra("target", AutofillId::class.java)!!
                    fun field(name: String) = Field.Builder()
                        .setValue(AutofillValue.forText(result.getString(name))).build()
                    data.setField(target, field(if (kind == "totp") "code" else "password"))
                    intent.getParcelableExtra("username", AutofillId::class.java)?.let {
                        data.setField(it, field("username"))
                    }
                    reply.putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, data.build())
                    // Keep the locked suggestion in the session, never the returned values.
                    reply.putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT_EPHEMERAL_DATASET, true)
                }
                kind == "create" -> Handler.setCreateCredentialResponse(reply,
                    CreatePublicKeyCredentialResponse(result.getJSONObject("credential").toString()))
                else -> {
                    val credential = if (kind == "get") PublicKeyCredential(result.getJSONObject("credential").toString())
                        else PasswordCredential(result.getString("username"), result.getString("password"))
                    Handler.setGetCredentialResponse(reply, GetCredentialResponse(credential))
                }
            }
            setResult(RESULT_OK, reply)
            finish()
        }.onFailure { refused("Android could not use this credential.") }
    }

    override fun onDestroy() {
        window.decorView.removeCallbacks(timeout)
        website.close()
        super.onDestroy()
    }
}

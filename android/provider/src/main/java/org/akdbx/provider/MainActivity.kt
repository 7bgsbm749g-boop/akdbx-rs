package org.akdbx.provider

import android.content.Intent
import android.content.res.Configuration
import android.graphics.Typeface
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.widget.ImageButton
import android.widget.PopupMenu
import androidx.credentials.CredentialManager

class MainActivity : Screen() {
    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        home(if (Remote.upgrade(this)) "Pair this phone again: AKDBX now keeps a device key that each use " +
            "unlocks with your biometric or screen lock, and the broker checks it." else "")
    }

    private fun home(message: String = "") {
        val remote = config.getString("origin", null)
        val local = vaultFile.exists()
        header("Your credentials", when {
            localMode && local -> "On this device · Encrypted KDBX"
            remote != null -> "Paired broker · $remote"
            else -> "Use a broker to keep your vault remote, or open a KeePass vault on this device."
        }, themeButton())
        if (message.isNotEmpty()) label(message, bold = true)
        if (ready) {
            button("Enable passkeys", true) {
                runCatching { CredentialManager.create(this).createSettingsPendingIntent().send() }
                    .onFailure { home("Open Passwords & accounts in Android settings.") }
            }
            button("Enable form autofill") {
                runCatching { startActivity(Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, Uri.parse("package:$packageName"))) }
                    .onFailure { home("Select AKDBX as your preferred autofill service in Android settings.") }
            }
        }
        label("Broker", 19, bold = true)
        if (remote != null) {
            button(if (localMode) "Use paired broker" else "Check pairing") { check(Remote.load(this)) }
            button("Show device code") {
                work("Checking broker", "Check the connection to the broker.", { Remote.load(this).announce() }, ::pairing)
            }
            button("Forget this broker") {
                Remote.forget(this)
                home("The device key was removed. Lock the broker to end all active grants.")
            }
        } else button("Connect to a broker", true) { connect() }
        label("On this device", 19, bold = true)
        if (local) {
            if (!localMode) button("Use local vault") { config.edit().putBoolean("local", true).apply(); home() }
            if (Local.snapshot(vaultFile).exists()) {
                label("Imported logins stay in a read-only copy. Refresh from the same trusted file to get changes.")
                button("Refresh encrypted copy") { pick(REFRESH) }
            }
            label("New passkeys are saved in your device vault. Export a backup before uninstalling.")
            button("Export device KDBX") {
                startActivityForResult(Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
                    type = "application/octet-stream"
                    putExtra(Intent.EXTRA_TITLE, "AKDBX-device.kdbx")
                    addCategory(Intent.CATEGORY_OPENABLE)
                }, EXPORT)
            }
        } else {
            button("Open a KeePass file") { pick(IMPORT) }
            button("Create a device vault") { local(null, false) }
        }
        button("About AKDBX Remote ↗") {
            val guide = Uri.parse("https://docs.akdbx.org/android-remote/")
            runCatching { startActivity(Intent(Intent.ACTION_VIEW, guide).addCategory(Intent.CATEGORY_BROWSABLE)) }
                .onFailure { home("Open $guide in a browser.") }
        }
    }

    private fun themeButton() = ImageButton(this, null, android.R.attr.actionButtonStyle).apply {
        setImageResource(R.drawable.theme_mode)
        contentDescription = "Theme"
        tooltipText = contentDescription
        filterTouchesWhenObscured = true
        setOnClickListener { anchor ->
            val current = config.getInt("theme", Configuration.UI_MODE_NIGHT_UNDEFINED)
            PopupMenu(this@MainActivity, anchor).apply {
                menu.add(0, Configuration.UI_MODE_NIGHT_UNDEFINED, 0, "Use device theme")
                menu.add(0, Configuration.UI_MODE_NIGHT_NO, 1, "Light")
                menu.add(0, Configuration.UI_MODE_NIGHT_YES, 2, "Dark")
                menu.setGroupCheckable(0, true, true)
                menu.findItem(current)?.isChecked = true
                setOnMenuItemClickListener { item ->
                    if (item.itemId != current) {
                        config.edit().putInt("theme", item.itemId).apply()
                        recreate()
                    }
                    true
                }
                show()
            }
        }
    }

    private fun connect() {
        header("Connect a broker", "Enter the HTTPS address from the broker. Leave out the private unlock link.")
        val address = edit("https://your-broker.example")
        button("Get device code", true) {
            val text = address.text.toString().trim().trimEnd('/')
            work("Checking address", "Check the HTTPS address and the broker certificate.",
                { Remote.discover(text).announce() }, ::pairing)
        }
        button("Cancel") { home() }
    }

    // The full code is for an older broker and for a short code that another phone also shows.
    private fun pairing(remote: Remote, full: Boolean = false) {
        header("Pair this device", remote.origin)
        val short = remote.short.takeUnless { full }
        label(short ?: remote.code.chunked(4).joinToString(" "), if (short != null) 30 else 18, bold = true)
            .typeface = Typeface.MONOSPACE
        label("On the broker computer, run this command and open the private link it returns.")
        label("akdbx android pair ${short ?: remote.code}", 14).typeface = Typeface.MONOSPACE
        label("Check the device code and permissions before you approve. By default, this device can use and create passkeys and receive passwords and codes.")
        label("If the private page lists only passkey sign-in, add --register --passwords to the command and open the new link for full access.")
        if (remote.short == null) {
            label("The broker gave no short code: it is older than AKDBX 0.97.0, or it could not take this phone now. " +
                "The full code works. Try again for a short code.")
            button("Try again") { work("Checking broker", "Check the connection to the broker.", { remote.announce() }, ::pairing) }
        } else if (!full) button("Show full code") { pairing(remote, full = true) }
        button("Check approval", true) { check(remote) }
        button("Cancel") { home() }
    }

    private fun check(remote: Remote) = unlockKey("Check pairing", remote.origin) {
        work("Checking pairing", "No active approval. Check the broker address and pair again after a lock or restart.",
            { remote.check() }) { reply ->
            remote.save(this, reply)
            home(listOfNotNull("Passkey sign-in", if (reply.getBoolean("register")) "registration" else null,
                if (reply.getBoolean("passwords")) "passwords and codes" else null).joinToString(" · "))
        }
    }

    private fun pick(action: Int) {
        startActivityForResult(Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            type = "*/*"
            addCategory(Intent.CATEGORY_OPENABLE)
        }, action)
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (resultCode != RESULT_OK) return
        val uri = data?.data ?: return
        if (uri.scheme != "content") return
        when (requestCode) {
            IMPORT, REFRESH -> local(uri, requestCode == REFRESH)
            EXPORT -> work("Exporting encrypted file", "Could not export the device vault.", {
                checkNotNull(contentResolver.openOutputStream(uri, "wt")).use { output ->
                    vaultFile.inputStream().use { it.copyTo(output) }
                }
            }) { home("Encrypted device vault exported.") }
        }
    }

    private fun local(uri: Uri?, refresh: Boolean) {
        header(if (uri == null) "Create a vault" else "Open KeePass",
            if (uri == null) "Choose a strong master password. You will need it for every request."
            else "Choose only a trusted password-protected KDBX. AKDBX keeps an encrypted copy and saves new passkeys separately under the same password. The original file stays unchanged.")
        val password = edit("Master password", true)
        val repeat = if (uri == null) edit("Confirm master password", true) else null
        button(if (refresh) "Refresh" else "Use local vault", true) {
            val secret = password.text.toString()
            if (secret.isEmpty() || (repeat != null && (secret.length < 12 || repeat.text.toString() != secret))) {
                password.error = "Enter a password. New passwords must match and have at least 12 characters."
                return@button
            }
            password.text.clear()
            repeat?.text?.clear()
            work("Checking vault", "Check the password and file. Only password-only vaults up to 16 MiB are supported.", {
                val source = uri?.let {
                    checkNotNull(contentResolver.openInputStream(it)).use { stream ->
                        val max = 16 * 1024 * 1024
                        stream.readNBytes(max + 1).also { bytes -> require(bytes.size <= max) }
                    }
                }
                if (refresh) Local.refresh(vaultFile, secret, source!!) else Local.init(vaultFile, secret, source)
            }) {
                config.edit().putBoolean("local", true).apply()
                home("Vault verified.")
            }
        }
        button("Cancel") { home() }
    }

    override fun refused(reason: String) = home(reason)

    companion object {
        private const val IMPORT = 1
        private const val REFRESH = 2
        private const val EXPORT = 3
    }
}

package org.akdbx.provider

import android.app.Activity
import android.app.Instrumentation
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Canvas
import android.os.Bundle
import android.view.View
import android.view.ViewGroup
import android.widget.EditText
import android.widget.TextView
import app.keemobile.kotpass.database.KeePassDatabase
import app.keemobile.kotpass.database.encode
import app.keemobile.kotpass.database.modifiers.modifyContent
import app.keemobile.kotpass.models.Entry
import app.keemobile.kotpass.models.EntryFields
import app.keemobile.kotpass.models.EntryValue
import app.keemobile.kotpass.models.Meta
import java.io.ByteArrayOutputStream
import java.util.UUID

/** Standalone synthetic emulator fixture. Never packaged in an installable release. */
class Lab : Instrumentation() {
    private val synthetic = "Only the AKDBX test vault"
    private lateinit var args: Bundle
    private var command = ""

    override fun onCreate(arguments: Bundle?) {
        super.onCreate(arguments)
        args = arguments ?: Bundle()
        command = arguments?.getString("case").orEmpty()
        start()
    }

    private fun View.nodes(): Sequence<View> = sequence {
        yield(this@nodes)
        if (this@nodes is ViewGroup) for (i in 0 until childCount) yieldAll(getChildAt(i).nodes())
    }

    override fun onStart() {
        try {
            check(targetContext.packageName == "org.akdbx.provider.debug")
            when (command) {
                "webview-passkeys" -> webViewPasskeyLab(targetContext)
                "broker" -> {
                    // Only the lab CA and localhost. No real account, vault, or mobile app settings.
                    val cert = java.security.cert.CertificateFactory.getInstance("X.509")
                        .generateCertificate(args.getString("cert")!!.bytes64().inputStream())
                    val trust = java.security.KeyStore.getInstance(java.security.KeyStore.getDefaultType())
                    trust.load(null)
                    trust.setCertificateEntry("test", cert)
                    val factory = javax.net.ssl.TrustManagerFactory.getInstance(
                        javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm())
                    factory.init(trust)
                    val manager = factory.trustManagers.single() as javax.net.ssl.X509TrustManager
                    val tls = javax.net.ssl.SSLContext.getInstance("TLS")
                    tls.init(null, arrayOf(manager), null)
                    val client = http.newBuilder().sslSocketFactory(tls.socketFactory, manager).build()
                    // The lab cannot unlock a key, so its key needs no unlock; the broker side of the lab accepts that.
                    val remote = Remote.discover("https://localhost:" + args.getString("port")!!.toInt(), client,
                        userAuth = false)
                    sendStatus(1, Bundle().apply { putString("code", remote.code) })
                    val proceed = java.io.File(targetContext.cacheDir, "broker-approved")
                    val start = android.os.SystemClock.elapsedRealtime()
                    while (!proceed.exists() && android.os.SystemClock.elapsedRealtime() - start < 30000) Thread.sleep(200)
                    check(proceed.delete())
                    remote.check()
                    val request = org.json.JSONObject().put("origin", "https://login.example.com").put("kind", "password")
                    val choice = remote.call(request).array("choices").single { it.getString("username") == "mobile-test" }
                    val result = remote.call(request.put("selection", choice.getString("selection")))
                    check(result.getString("password") == "test-password")
                }
                "home" -> {
                    check(!targetContext.ready)
                    val screen = startActivitySync(Intent(targetContext, MainActivity::class.java)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                    waitForIdleSync()
                    runOnMainSync {
                        val view = screen.window.decorView
                        val image = Bitmap.createBitmap(view.width, view.height, Bitmap.Config.ARGB_8888)
                        view.draw(Canvas(image))
                        targetContext.openFileOutput("setup.png", 0).use {
                            image.compress(Bitmap.CompressFormat.PNG, 100, it)
                        }
                        screen.finish()
                    }
                }
                "setup", "setup-refill" -> {
                    check(!targetContext.vaultFile.exists() && !targetContext.ready)
                    val snapshot = if (command == "setup-refill") refillSnapshot() else null
                    Local.init(targetContext.vaultFile, synthetic, snapshot)
                    Local.open(targetContext.vaultFile, synthetic)
                    check(targetContext.config.edit().putBoolean("local", true).putBoolean("lab", true).commit())
                }
                "request", "refill" -> {
                    check(targetContext.localMode && targetContext.config.getBoolean("lab", false))
                    repeat(if (command == "refill") 2 else 1) {
                        answerRequest()
                    }
                }
                else -> error("Specify a lab case")
            }
            finish(Activity.RESULT_OK, Bundle().apply { putString("case", command) })
        } catch (e: Throwable) {
            finish(Activity.RESULT_CANCELED, Bundle().apply { putString("failure",
                e.javaClass.name + " " + e.stackTrace.take(4).joinToString()) })
        }
    }

    private fun refillSnapshot(): ByteArray {
        // Public RFC 6238 SHA-1 test key. Use the usual six digits and 30-second period.
        val entry = Entry(UUID.randomUUID(), fields = EntryFields(mapOf(
            "Title" to EntryValue.Plain("Refill test"),
            "UserName" to EntryValue.Plain("Lab"),
            "URL" to EntryValue.Plain("https://example.com"),
            "otp" to EntryValue.Plain("otpauth://totp/Lab?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        )))
        val database = KeePassDatabase.Ver4x.create("Lab", Meta(name = "Lab"), Local.credentials(synthetic))
            .modifyContent { copy(group = group.copy(entries = listOf(entry))) }
        val output = ByteArrayOutputStream()
        database.encode(output, kdfProvider = VaultKdf)
        return output.toByteArray()
    }

    private fun answerRequest() {
        // waitForMonitorWithTimeout removes the monitor after each launch.
        val monitor = addMonitor(RequestActivity::class.java.name, null, false)
        sendStatus(1, Bundle().apply { putString("state", "waiting for request") })
        val screen = checkNotNull(waitForMonitorWithTimeout(monitor, 90000))
        if (command == "refill") {
            check(screen.intent.action == "form" && screen.intent.getStringExtra("kind") == "totp")
            check(screen.intent.getStringExtra("domain") == "example.com")
        }
        val done = java.util.concurrent.CountDownLatch(1)
        runOnMainSync {
            val view = screen.window.decorView
            fun answer() {
                val input = view.nodes().filterIsInstance<EditText>().singleOrNull()
                if (input?.hint == "Device vault password" &&
                    view.nodes().filterIsInstance<TextView>().any { it.text == "example.com" }) {
                    input.setText(synthetic)
                    done.countDown()
                }
            }
            view.viewTreeObserver.addOnGlobalLayoutListener { if (done.count != 0L) answer() }
            answer()
        }
        check(done.await(30, java.util.concurrent.TimeUnit.SECONDS))
        sendStatus(1, Bundle().apply { putString("state", "ready for selection") })
        val stopped = java.util.concurrent.CountDownLatch(1)
        runOnMainSync { screen.window.decorView.addOnAttachStateChangeListener(object : View.OnAttachStateChangeListener {
            override fun onViewAttachedToWindow(v: View) {}
            override fun onViewDetachedFromWindow(v: View) = stopped.countDown()
        }) }
        check(stopped.await(90, java.util.concurrent.TimeUnit.SECONDS))
    }
}

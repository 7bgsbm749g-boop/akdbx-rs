package org.akdbx.remote

import android.app.Activity
import android.content.Intent
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.provider.Settings
import android.text.InputType
import android.view.View
import android.view.WindowInsets
import android.view.WindowManager
import android.widget.*
import org.json.JSONObject
import java.util.concurrent.Executors

internal val networking = Executors.newSingleThreadExecutor()

private val HOME = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_HOME)

class MainActivity : Activity() {
    private lateinit var page: LinearLayout
    private var version = 0
    private val Int.dp get() = (this * resources.displayMetrics.density).toInt()

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        window.setHideOverlayWindows(true)
        page = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        setContentView(ScrollView(this).apply {
            addView(page)
            setOnApplyWindowInsetsListener { _, insets ->
                val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.ime() or
                    WindowInsets.Type.displayCutout())
                setPadding(24.dp + bars.left, 24.dp + bars.top, 24.dp + bars.right, 24.dp + bars.bottom)
                insets
            }
        })
        home()
    }

    // The session and the accessibility setting change while another app is in front.
    override fun onRestart() {
        super.onRestart()
        home()
    }

    private fun header(title: String) {
        version++
        page.removeAllViews()
        page.addView(ImageView(this).apply {
            setImageResource(R.drawable.wordmark)
            contentDescription = "AKDBX"
            adjustViewBounds = true
        }, -2, -2)
        text(title, 28).setTypeface(null, Typeface.BOLD)
    }

    private fun text(value: String, size: Int = 16) = TextView(this).apply {
        text = value
        textSize = size.toFloat()
        setTextColor(getColor(if (size > 16) R.color.text_primary else R.color.text_secondary))
        setPadding(0, 8.dp, 0, 8.dp)
        setLineSpacing(2.dp.toFloat(), 1f)
        page.addView(this)
    }

    private fun button(label: String, primary: Boolean = true, action: () -> Unit) {
        page.addView(Button(this).apply {
            text = label
            textSize = 16f
            isAllCaps = false
            filterTouchesWhenObscured = true
            setTextColor(getColor(if (primary) R.color.on_accent else R.color.text_primary))
            background = GradientDrawable().apply {
                cornerRadius = 14.dp.toFloat()
                setColor(getColor(if (primary) R.color.accent else R.color.button_surface))
            }
            setOnClickListener { action() }
        }, LinearLayout.LayoutParams(-1, -2).apply { topMargin = 10.dp })
    }

    /** Shows [title] during [task], then its result unless the user left that page. */
    private fun <T> work(title: String, task: () -> T, done: (Result<T>) -> Unit) {
        header(title)
        val current = version
        networking.execute {
            val result = runCatching(task)
            runOnUiThread { if (!isDestroyed && !isFinishing && current == version) done(result) }
        }
    }

    private fun home(message: String = "") {
        val service = AssistanceService.current
        if (service?.active == true) {
            header("Session active")
            text("Your agent can see and use what you chose.")
            button("Stop session") { service.stop(); home() }
            return
        }
        val broker = BrokerLink.load(this) ?: return connect(message)
        header("Remote assistance")
        if (message.isNotEmpty()) text(message, 17)
        text("Your paired agent can see and use one app or this whole device. You choose which, and allow each session once.")
        if (service == null) {
            text("Accessibility access", 18)
            text(getString(R.string.disclosure))
            button("Open accessibility settings") {
                runCatching { startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) }
                    .onFailure { text("Open Accessibility in Android settings.") }
            }
        } else button("Start a session") { choose(broker) }
        text("Broker", 18)
        text(broker.origin)
        button("Show device code", false) { pairing(broker) }
        button("Forget this broker", false) { BrokerLink.forget(this); home() }
        if (service != null) button("Turn off accessibility access", false) {
            service.disableSelf()
            home("Accessibility access is off.")
        }
    }

    private fun connect(message: String) {
        header("Remote assistance")
        text("Let a paired agent see and use one app or this whole device. You choose which, and allow each session once.")
        if (message.isNotEmpty()) text(message, 17)
        text("Broker address", 18)
        val address = EditText(this).apply {
            hint = "https://your-broker.example"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            isSingleLine = true
            isSaveEnabled = false
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
            filterTouchesWhenObscured = true
            page.addView(this)
        }
        button("Get device code") {
            val origin = address.text.toString().trim()
            work("Checking broker…", { BrokerLink.discover(this, origin) }) { result ->
                result.fold(::pairing) { connect("Could not connect. Check the address and certificate.") }
            }
        }
        text("Use the public HTTPS address only. Keep the private unlock link on your computer. Remote has no vault access.")
    }

    private fun pairing(broker: BrokerLink) {
        header("Pair Remote")
        text(broker.origin)
        text(broker.code.chunked(4).joinToString(" "), 18).typeface = Typeface.MONOSPACE
        text("On the broker computer, run this command. Open the private page and approve the matching code.")
        text("akdbx android remote-pair ${broker.code}", 15).apply {
            typeface = Typeface.MONOSPACE
            setTextIsSelectable(true)
        }
        text("The pairing lasts until the vault locks or the broker restarts. The code stays the same.")
        button("Continue") { home() }
    }

    private fun choose(broker: BrokerLink) {
        header("What can your agent use?")
        val apps = Apps(applicationContext.packageManager)
        button("Whole device") { allow(broker, Scope("this device", apps), HOME) }
        text("Or only one app. Android settings and AKDBX are not in the list.")
        val all = apps.all().toList().sortedBy { it.second }
        if (all.isEmpty()) text("No apps found.")
        for ((app, label) in all) button("$label\n$app", false) {
            allow(broker, Scope(label, apps, app), packageManager.getLaunchIntentForPackage(app))
        }
        button("Back") { home() }
    }

    /** [launch] opens what the user chose, or is null when that app is gone. */
    private fun allow(broker: BrokerLink, scope: Scope, launch: Intent?) {
        val label = scope.label
        header("Allow this session?")
        text("For up to 60 minutes, the agent on ${broker.origin} can see $label" +
            (if (scope.whole) ", open its apps, and tap, scroll and type in them. " else " and tap, scroll and type in it. ") +
            "It does not ask again before an action.", 17)
        text("It sees everything that " + (if (scope.whole) "your apps show, such as messages, sign-in codes and account " +
            "details, also in a password manager that is unlocked. " else "$label shows, such as messages and account details. ") +
            "Remote covers the password fields that it recognizes, but the agent can get a password that you or the agent " +
            "makes visible. Select Stop before you show one.")
        text(if (scope.whole) "The session pauses in AKDBX, Android settings, Google Play, permission requests and other " +
            "screens of the system. The agent can only leave them, with Back or Home. You do these steps yourself."
            else "The session pauses while another app is in front.")
        text("Select Stop in the bar at the top of the screen, or lock the phone, to end the session.")
        button("Allow session") {
            work("Starting session…", { broker.call(JSONObject().put("kind", "remote-start").put("whole", scope.whole)) }) { result ->
                val service = AssistanceService.current
                result.fold({ reply ->
                    val session = reply.getString("session")
                    if (service == null || launch == null || !hasWindowFocus()) {
                        networking.execute { runCatching { broker.endSession(session) } }
                        home("The session did not start. Try again.")
                    } else runCatching {
                        service.begin(broker, session, reply.getLong("seconds"), scope)
                        startActivity(launch)
                    }.onFailure { service.stop(); home("Could not open $label.") }
                }) { error ->
                    if (error is Refused) {
                        pairing(broker)
                        text("The broker has no active pairing for this phone. Run the command and approve it, then try again.", 17)
                    } else home("Could not reach the broker. Check the connection and try again. " +
                        "If its address or certificate changed, select Forget this broker and connect again.")
                }
            }
        }
        button("Back", false) { choose(broker) }
    }
}

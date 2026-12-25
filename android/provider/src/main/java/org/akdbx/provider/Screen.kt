package org.akdbx.provider

import android.app.Activity
import android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
import android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import android.content.Context
import android.content.res.Configuration
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.security.keystore.UserNotAuthenticatedException
import android.text.InputType
import android.view.Gravity
import android.view.View
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.view.WindowInsets
import android.view.WindowManager
import android.view.inputmethod.EditorInfo
import android.widget.*
import java.util.concurrent.Executors

private val tasks = Executors.newSingleThreadExecutor()

abstract class Screen : Activity() {
    private lateinit var column: LinearLayout
    private var version = 0
    private val unlock = CancellationSignal()
    // A biometric or screen lock prompt is open: the activity stops while the screen lock is shown.
    protected var prompting = false
    private val Int.dp get() = (this * resources.displayMetrics.density).toInt()

    override fun attachBaseContext(base: Context) {
        super.attachBaseContext(base)
        val mode = base.config.getInt("theme", Configuration.UI_MODE_NIGHT_UNDEFINED)
        if (mode != Configuration.UI_MODE_NIGHT_UNDEFINED) {
            applyOverrideConfiguration(Configuration().apply { uiMode = mode })
        }
    }

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        window.setHideOverlayWindows(true)
        column = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val scroll = ScrollView(this).apply {
            addView(column)
            setOnApplyWindowInsetsListener { _, insets ->
                val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.ime())
                setPadding(24.dp + bars.left, 24.dp + bars.top, 24.dp + bars.right, 24.dp + bars.bottom)
                insets
            }
        }
        setContentView(scroll)
    }

    fun header(title: String, subtitle: String = "", action: View? = null) {
        version++
        column.removeAllViews()
        column.addView(FrameLayout(this).apply {
            setPadding(0, 0, 0, 12.dp)
            addView(ImageView(context).apply {
                setImageResource(R.drawable.wordmark)
                contentDescription = applicationInfo.loadLabel(packageManager)
                adjustViewBounds = true
            }, WRAP_CONTENT, WRAP_CONTENT)
            if (action != null) addView(action, FrameLayout.LayoutParams(
                48.dp, 48.dp, Gravity.END or Gravity.CENTER_VERTICAL))
        })
        label(title, 28, getColor(R.color.text_primary), true)
        if (subtitle.isNotEmpty()) label(subtitle)
    }

    fun label(text: String, size: Int = 15, color: Int = getColor(R.color.text_secondary), bold: Boolean = false): TextView =
        TextView(this).also {
            it.text = text
            it.textSize = size.toFloat()
            it.setTextColor(color)
            it.setLineSpacing(2.dp.toFloat(), 1f)
            it.setPadding(0, 6.dp, 0, 8.dp)
            if (bold) it.typeface = Typeface.DEFAULT_BOLD
            column.addView(it)
        }

    fun button(text: String, primary: Boolean = false, click: () -> Unit) {
        val view = Button(this).apply {
            this.text = text
            isAllCaps = false
            textSize = 16f
            setPadding(14.dp, 12.dp, 14.dp, 12.dp)
            setTextColor(getColor(if (primary) R.color.on_accent else R.color.text_primary))
            background = GradientDrawable().apply {
                cornerRadius = 14.dp.toFloat()
                setColor(getColor(if (primary) R.color.accent else R.color.button_surface))
            }
            filterTouchesWhenObscured = true
            setOnClickListener { click() }
        }
        column.addView(view, LinearLayout.LayoutParams(-1, -2).apply { topMargin = 10.dp })
    }

    fun edit(title: String, secret: Boolean = false) = EditText(this).apply {
        hint = title
        isSingleLine = true
        inputType = InputType.TYPE_CLASS_TEXT or if (secret) InputType.TYPE_TEXT_VARIATION_PASSWORD
            else InputType.TYPE_TEXT_VARIATION_URI
        importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        isSaveEnabled = false
        filterTouchesWhenObscured = true
        if (secret) {
            // Keep the password from accessibility services that do not declare themselves as tools for it,
            // and from the keyboard's learning.
            setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES)
            imeOptions = imeOptions or EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
        }
        setTextColor(getColor(R.color.text_primary))
        setHintTextColor(getColor(R.color.text_secondary))
        column.addView(this)
    }

    fun <T> work(title: String, failure: String, task: () -> T, done: (T) -> Unit) = perform(title, failure, task, done, null)

    /** [work] for a task that signs with the device key: after its unlock ended, ask again and run the task again. */
    fun <T> keyWork(prompt: String, subtitle: String, title: String, failure: String, task: () -> T, done: (T) -> Unit) =
        perform(title, failure, task, done) { unlockKey(prompt, subtitle) { perform(title, failure, task, done, null) } }

    private fun <T> perform(title: String, failure: String, task: () -> T, done: (T) -> Unit, again: (() -> Unit)?) {
        header(title)
        val current = version
        column.addView(ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            isIndeterminate = true
        })
        tasks.execute {
            if (isDestroyed || isFinishing) return@execute
            val result = runCatching(task)
            runOnUiThread {
                if (isDestroyed || isFinishing || current != version) return@runOnUiThread
                result.fold(done) { error ->
                    if (again != null && generateSequence(error) { it.cause }.any { it is UserNotAuthenticatedException }) {
                        again()
                    } else refused((error as? Refusal)?.message ?: failure)
                }
            }
        }
    }

    /** Ask for the biometric or screen lock that unlocks the device key, then run [then]. */
    fun unlockKey(title: String, subtitle: String, then: () -> Unit) {
        prompting = true
        BiometricPrompt.Builder(this).setTitle(title).setSubtitle(subtitle)
            .setAllowedAuthenticators(BIOMETRIC_STRONG or DEVICE_CREDENTIAL)
            .build().authenticate(unlock, mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    prompting = false
                    if (!isFinishing && !isDestroyed) then()
                }
                override fun onAuthenticationError(code: Int, message: CharSequence) {
                    prompting = false
                    if (!isFinishing && !isDestroyed) refused(message.toString())
                }
            })
    }

    override fun onDestroy() {
        unlock.cancel()
        super.onDestroy()
    }

    open fun refused(reason: String) {
        header("Could not continue", reason)
        button("Close") { finish() }
    }
}

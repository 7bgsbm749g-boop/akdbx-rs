package org.akdbx.remote

import android.content.Intent
import android.content.pm.PackageManager
import android.provider.Settings

/** The apps of the phone, by package and name, as Android reports them at each call: the user can install one during a session. */
internal class Apps(
    private val find: (action: String, category: String?, app: String?) -> Map<String, String>,
    private val holds: (permission: String, app: String) -> Boolean
) {
    constructor(packages: PackageManager) : this({ action, category, app ->
        // An app opens with its first icon, so the first name counts.
        packages.queryIntentActivities(Intent(action).setPackage(app).apply { category?.let(::addCategory) }, 0).reversed()
            .associate { it.activityInfo.packageName to it.loadLabel(packages).toString() }
    }, { permission, app -> packages.checkPermission(permission, app) == PackageManager.PERMISSION_GRANTED })

    // An agent there could change the protection of the phone.
    private val settings = find(Settings.ACTION_SETTINGS, null, null).keys

    /** Each app with an icon, or only [app], except Android settings and AKDBX. */
    fun all(app: String? = null) = find(Intent.ACTION_MAIN, Intent.CATEGORY_LAUNCHER, app)
        .filterKeys { it !in settings && !it.startsWith("org.akdbx.") }

    /** As [all], without the apps that can install others or give them access: Android does not ask the user then. */
    fun safe(app: String? = null) = all(app).filterKeys { name ->
        listOf("android.permission.INSTALL_PACKAGES", "android.permission.GRANT_RUNTIME_PERMISSIONS").none { holds(it, name) }
    }

    fun isHome(app: String) = app !in settings && app in find(Intent.ACTION_MAIN, Intent.CATEGORY_HOME, app)
}

/**
 * What the agent may use in a session: [only] one app, or the whole device, which is each safe app and the home screen.
 * A window of any other package pauses the session, such as a permission request or the notification panel.
 */
internal class Scope(val label: String, val apps: Apps, private val only: String? = null) {
    val whole get() = only == null
    operator fun contains(app: String) = if (only != null) app == only else apps.isHome(app) || app in apps.safe(app)
}

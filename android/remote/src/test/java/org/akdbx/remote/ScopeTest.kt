package org.akdbx.remote

import android.content.Intent
import android.provider.Settings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ScopeTest {
    private val icons = mutableListOf("org.example.mail", "org.example.store", "org.example.installer",
        "com.android.settings", "org.akdbx.provider", "org.akdbx.remote")
    private val apps = Apps({ action, category, app ->
        when (action to category) {
            Settings.ACTION_SETTINGS to null -> listOf("com.android.settings")
            Intent.ACTION_MAIN to Intent.CATEGORY_HOME -> listOf("org.example.home", "com.android.settings")
            Intent.ACTION_MAIN to Intent.CATEGORY_LAUNCHER -> icons
            else -> emptyList()
        }.filter { app == null || it == app }.associateWith { "Name of $it" }
    }, { permission, app ->
        permission == "android.permission.INSTALL_PACKAGES" && app == "org.example.store" ||
            permission == "android.permission.GRANT_RUNTIME_PERMISSIONS" && app == "org.example.installer"
    })

    @Test
    fun `one app does not include the home screen or another app`() {
        val scope = Scope("Mail", apps, "org.example.mail")
        assertFalse(scope.whole)
        assertEquals(listOf("org.example.mail"), (icons + "org.example.home").filter { it in scope })
    }

    @Test
    fun `the whole device is the safe apps and the home screen, and no system window`() {
        val scope = Scope("this device", apps)
        assertTrue(scope.whole)
        assertTrue("org.example.home" in scope)
        assertEquals(listOf("org.example.mail"), icons.filter { it in scope })
        assertEquals(mapOf("org.example.mail" to "Name of org.example.mail"), apps.safe())
        for (app in listOf("com.android.systemui", "com.android.permissioncontroller", "null")) assertFalse(app in scope)
    }

    @Test
    fun `an app that the user installs during the session is in it`() {
        val scope = Scope("this device", apps)
        assertFalse("org.example.maps" in scope)
        icons += "org.example.maps"
        assertTrue("org.example.maps" in scope && "org.example.maps" in apps.safe())
    }
}

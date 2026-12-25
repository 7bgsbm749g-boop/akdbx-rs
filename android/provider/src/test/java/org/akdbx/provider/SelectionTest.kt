package org.akdbx.provider

import app.keemobile.kotpass.models.Entry
import app.keemobile.kotpass.models.EntryFields
import app.keemobile.kotpass.models.EntryValue
import java.util.UUID
import org.junit.Assert.*
import org.junit.Test

class SelectionTest {
    private val id = UUID.randomUUID()
    private val site = "https://example.com"

    private fun login(key: String = "A", credential: String = "id", marker: String? = null): Entry {
        val fields = mutableMapOf("URL" to site, "Password" to "synthetic", "otp" to "synthetic",
            "KPEX_PASSKEY_RELYING_PARTY" to "example.com", "KPEX_PASSKEY_CREDENTIAL_ID" to credential,
            "KPEX_PASSKEY_PRIVATE_KEY_PEM" to key, "KPEX_PASSKEY_USER_HANDLE" to "user")
        if (marker != null) fields[marker] = ""
        return Entry(id, fields = EntryFields(fields.mapValues { EntryValue.Plain(it.value) }))
    }

    @Test fun refreshedCopyOfExport() {
        val (items, conflict) = candidates(listOf(login()), listOf(login()), "get", site, "example.com", emptySet())
        assertFalse(conflict)
        assertEquals("Device/$id", items.single().selection)
        val (different, _) = candidates(listOf(login()), listOf(login(credential = "new")), "get",
            site, "example.com", emptySet())
        assertEquals(2, different.map { it.selection }.distinct().size)
        val (refused, bad) = candidates(listOf(login()), listOf(login(key = "B")), "get", site, "example.com", emptySet())
        assertTrue(bad)
        assertTrue(refused.isEmpty())
    }

    @Test fun passwordlessDoesNotHideCodesOrPasskeys() {
        for (marker in listOf("akdbx.passwordless-sso", "akdbx.passwordless", "akdbx.auth-method")) {
            val imported = listOf(login(marker = marker))
            fun lookup(kind: String) = candidates(emptyList(), imported, kind, site, "example.com", emptySet()).first
            assertTrue(lookup("password").isEmpty())
            assertEquals(1, lookup("get").size)
            assertEquals(1, lookup("totp").size)
        }
    }
}

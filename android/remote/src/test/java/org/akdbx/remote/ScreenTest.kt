package org.akdbx.remote

import android.text.InputType
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ScreenTest {
    private val text = InputType.TYPE_CLASS_TEXT

    @Test
    fun `a password type stays one with other flags`() {
        val numbers = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
        for (type in listOf(text or InputType.TYPE_TEXT_VARIATION_PASSWORD, text or InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD,
            text or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD, numbers)) {
            assertTrue(isPasswordType(type))
            assertTrue(isPasswordType(type or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS))
        }
        for (type in listOf(InputType.TYPE_NULL, text, text or InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS,
            text or InputType.TYPE_TEXT_VARIATION_WEB_EDIT_TEXT, InputType.TYPE_CLASS_NUMBER, InputType.TYPE_CLASS_PHONE))
            assertFalse(isPasswordType(type))
    }
}

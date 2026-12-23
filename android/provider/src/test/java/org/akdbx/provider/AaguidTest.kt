package org.akdbx.provider

import org.junit.Assert.assertEquals
import org.junit.Test

class AaguidTest {
    // The desktop broker (src/akdbx/passkeys.py) writes the same 16 bytes.
    @Test fun providerIdMatchesTheDesktopBroker() {
        assertEquals("dc7e23c2babe49f3a0609b92e818e504", AAGUID.joinToString("") { "%02x".format(it) })
    }
}

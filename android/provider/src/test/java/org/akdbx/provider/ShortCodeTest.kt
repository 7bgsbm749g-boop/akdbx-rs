package org.akdbx.provider

import org.junit.Assert.assertEquals
import org.junit.Test

class ShortCodeTest {
    // The broker computes the same codes for its private page.
    @Test fun shortCodeMatchesTheBroker() {
        assertEquals("AAAA-AAAA", shortCode("0".repeat(32)))
        assertEquals("9999-9999", shortCode("f".repeat(32)))
        assertEquals("AETW-L36K", shortCode("0123456789abcdef0123456789abcdef"))
    }
}

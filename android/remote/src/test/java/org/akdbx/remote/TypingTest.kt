package org.akdbx.remote

import android.text.InputType
import android.view.KeyEvent
import android.view.inputmethod.EditorInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** A field with [tail] after its last place for the cursor. The options are the faults of real editors. */
private class Editor(
    var content: String = "", var start: Int = content.length, var end: Int = start, private val tail: String = "",
    override val multiLine: Boolean = true, override var composing: Boolean = false, override val action: Int? = null,
    private val selects: Boolean = true, private val knowsEnd: Boolean = true, private val placeholder: Boolean = false,
    private val sets: Boolean = true, private val keeps: (String) -> String = { it }, private val late: Int = 0,
    private val completes: String = "", private val rejects: Boolean = false, private val cursorFirst: Boolean = false,
    private val hidesText: Boolean = false
) : Field {
    val did = mutableListOf<String>()
    private var waiting = 0
    private var shown = content
    private val old = content
    override val text get() = shown.takeUnless { hidesText }

    /** Time goes by. An app can set its old text again some milliseconds after a new one. */
    fun later() { if (rejects && "commit" in did) { content = old; shown = old; start = old.length; end = start } }

    override fun around(): Around {
        if (waiting > 0 && --waiting == 0) shown = content
        val hidden = waiting > 0
        return if (hidden) Around(shown, shown.length, shown.length) else Around(content + tail, start, end)
    }
    override fun selectAll() { if (selects) { start = 0; end = if (placeholder) 0 else content.length } }
    override fun select(place: Int) { did += "select"; start = minOf(place, content.length); end = start }
    override fun commit(text: String) {
        did += "commit"
        composing = false
        content = content.replaceRange(start, end, keeps(text))
        start = if (cursorFirst) 0 else start + keeps(text).length
        end = start
        content += completes
        end += completes.length
        waiting = late
        if (late == 0) shown = content
    }
    override fun press(key: Int, with: Int) {
        if (key == KeyEvent.KEYCODE_ENTER) { did += if (composing) "enter for the keyboard" else "enter at $start"; return }
        assertEquals(KeyEvent.KEYCODE_MOVE_END, key)
        assertTrue(with and KeyEvent.META_CTRL_ON != 0)
        did += "end"
        if (knowsEnd) { start = content.length; end = start }
    }
    override fun perform(action: Int) { did += "action $action" }
    override fun set(text: String): Boolean {
        did += "set"
        if (sets) { content = text; shown = text }
        return sets
    }
}

class TypingTest {
    private fun run(op: String, field: Editor, text: String = "", steps: Int = 10): String? {
        val typing = Typing(op, text)
        repeat(steps) {
            (if (typing.sent) typing.seen(field) else typing.step(field))?.let { return it }
            field.later()
        }
        return null
    }

    @Test
    fun `type replaces the whole text in one edit`() {
        for (field in listOf(Editor("old text"), Editor("old text", 3), Editor("old text", 0, 4), Editor(""),
            Editor("old text", tail = "\n"), Editor("same"))) {
            assertEquals("performed", run("type", field, "same"))
            assertEquals("same" to listOf("commit"), field.content to field.did)
        }
    }

    @Test
    fun `type takes an empty web editor, also with characters that have no width`() {
        for (tail in listOf("\n", "\uFEFF", "\u200B\n")) {
            val field = Editor("", tail = tail)
            assertEquals("performed", run("type", field, "new"))
            assertEquals("new", field.content)
        }
    }

    @Test
    fun `a field that refuses the selection gets the text only when it has one line`() {
        val line = Editor("old", selects = false, multiLine = false)
        assertEquals("performed", run("type", line, "new"))
        assertEquals("new" to listOf("set"), line.content to line.did)
        val more = Editor("old", selects = false)
        assertEquals("unavailable", run("type", more, "new"))
        assertEquals("old" to emptyList<String>(), more.content to more.did)
        // Android reports a placeholder as text that nothing selects.
        assertEquals("unavailable", run("type", Editor("Write here", placeholder = true), "new"))
        assertEquals("unavailable", run("type", Editor("old", selects = false, multiLine = false, sets = false), "new"))
    }

    @Test
    fun `without a connection only type works, in a field with one line`() {
        for ((op, lines, result) in listOf(Triple("type", false, "performed"), Triple("type", true, "unavailable"),
            Triple("add", false, "unavailable"), Triple("enter", false, "unavailable"))) {
            val field = Editor("old", multiLine = lines)
            assertEquals(result, Typing(op, "new").run { whole(field) ?: seen(field) })
        }
    }

    @Test
    fun `add goes to the end first and keeps the text`() {
        for (field in listOf(Editor("old"), Editor("old", 0), Editor("old", 0, 3), Editor("old", 1, tail = "\n"))) {
            assertEquals("performed", run("add", field, " new"))
            assertEquals("old new" to listOf("end", "commit"), field.content to field.did)
        }
        // Jetpack Compose does not know the key.
        val compose = Editor("old", 0, knowsEnd = false)
        assertEquals("performed", run("add", compose, " new"))
        assertEquals("old new" to listOf("end", "select", "commit"), compose.content to compose.did)
    }

    @Test
    fun `nothing goes in before a text that stays behind the cursor`() {
        for (op in listOf("add", "enter")) for (tail in listOf("\nCard", "x", "\n\uFFFC", "\uFFFCx")) {
            val field = Editor("old", tail = tail)
            assertNull(run(op, field, "new"))
            assertEquals("old", field.content)
            assertFalse(field.did.any { it == "commit" || it.startsWith("enter") })
        }
        // Only an empty text says that a placeholder follows, not a missing one.
        assertNull(run("add", Editor("", tail = "x", hidesText = true), "new"))
        assertEquals("performed", run("add", Editor("", tail = "x"), "new"))
    }

    @Test
    fun `the image that an editor puts after a mention is not a text`() {
        val add = Editor("hi @Jane", tail = "\uFFFC\n\n")
        assertEquals("performed", run("add", add, " there"))
        assertEquals("hi @Jane there", add.content)
        val enter = Editor("hi @Jane", 2, tail = "\uFFFC\n\n")
        assertEquals("performed", run("enter", enter))
        assertEquals(listOf("end", "enter at 8"), enter.did)
        // Before the move, it can be a picture that the cursor is in front of.
        val picture = Editor("hi \uFFFC", 3)
        assertEquals("performed", run("enter", picture))
        assertEquals(listOf("end", "enter at 4"), picture.did)
    }

    @Test
    fun `enter presses the action of the field, or the key at the end of the text`() {
        val send = Editor("hi", 0, action = EditorInfo.IME_ACTION_SEND)
        assertEquals("performed", run("enter", send))
        assertEquals(listOf("action ${EditorInfo.IME_ACTION_SEND}"), send.did)
        // A terminal would take the move as input.
        val end = Editor("hi", tail = "\n")
        assertEquals("performed", run("enter", end))
        assertEquals(listOf("enter at 2"), end.did)
        val middle = Editor("hi", 1)
        assertEquals("performed", run("enter", middle))
        assertEquals(listOf("end", "enter at 2"), middle.did)
    }

    @Test
    fun `enter ends a composed word, also one that starts after the first look`() {
        for (starts in listOf(false, true)) for (action in listOf(null, EditorInfo.IME_ACTION_SEND)) {
            val field = Editor("hi", composing = !starts, action = action)
            val typing = Typing("enter", "")
            assertNull(typing.step(field))
            if (starts) field.composing = true
            assertEquals("performed", typing.step(field))
            assertEquals(listOf("commit", if (action == null) "enter at 2" else "action $action"), field.did)
        }
        // The move to the end can also start it, and the app can move the cursor after the first look.
        for (later in listOf(false, true)) {
            val field = Editor("hi", if (later) 2 else 1)
            val typing = Typing("enter", "")
            if (later) assertNull(typing.step(field))
            field.start = 1
            field.end = 1
            repeat(2) { assertNull(typing.step(field)) }
            field.composing = true
            assertEquals("performed", typing.step(field))
            assertEquals(listOf("end", "commit", "enter at 2"), field.did)
        }
    }

    @Test
    fun `enter deletes no word that the owner selected`() {
        val field = Editor("hi there", 3, 8, composing = true, action = EditorInfo.IME_ACTION_SEND)
        assertEquals("performed", run("enter", field))
        assertEquals(listOf("action ${EditorInfo.IME_ACTION_SEND}"), field.did)
    }

    @Test
    fun `a text that the field does not show is unseen`() {
        for (old in listOf("", "Card", "new")) assertEquals("unseen", run("add", Editor(old, tail = "\n", keeps = { "" }), "new"))
        assertEquals("unseen", run("type", Editor("", keeps = { "" }), "new"))
        assertEquals("unseen", run("add", Editor("12", keeps = { it.take(1) }), "345"))
        // An editor can change the spaces and line breaks.
        assertEquals("performed", run("type", Editor("old", keeps = { it.replace("\n", " ") }), "one\ntwo"))
        // An address bar completes the text and selects what it added.
        assertEquals("performed", run("type", Editor("old", completes = ".org"), "example"))
        assertEquals("performed", run("type", Editor("old"), ""))
        assertEquals("unseen", run("type", Editor("25", keeps = { "0.00" }), ""))
        assertEquals("performed", run("add", Editor("old"), "\n"))
        // Some apps set the text that they formatted, and the cursor is then before it.
        assertEquals("performed", run("type", Editor("old", cursorFirst = true), "new"))
    }

    @Test
    fun `a text that the app takes back is unseen`() {
        for (op in listOf("type", "add")) assertEquals("unseen", run(op, Editor("12", rejects = true), "x"))
    }

    @Test
    fun `a slow page shows the text later`() {
        for (late in 2..3) assertEquals("performed", run("add", Editor("old", late = late), " new"))
    }

    @Test
    fun `type does not replace a text that changed while it waited`() {
        for (focus in listOf(false, true)) {
            val typing = Typing("type", "new")
            val field = Editor("the address")
            repeat(2) { assertTrue(typing.same(field, focus)) }
            field.commit(" of the owner")
            assertFalse(typing.same(field, focus))
        }
        // A field can change its text when it gets the focus.
        assertTrue(Typing("type", "new").run { same(Editor("a.org"), false) && same(Editor("https://a.org"), true) })
        assertTrue(Typing("type", "new").run { same(Editor("a hint"), true) && same(Editor(""), true) })
        assertTrue(Typing("add", "new").run { same(Editor("a"), true) && same(Editor("b"), true) })
    }

    @Test
    fun `a type for a password counts with each flag`() {
        val text = InputType.TYPE_CLASS_TEXT
        val number = InputType.TYPE_CLASS_NUMBER
        for (flags in listOf(0, InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS, InputType.TYPE_TEXT_FLAG_AUTO_CORRECT,
            InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_CAP_SENTENCES)) {
            for (secret in listOf(InputType.TYPE_TEXT_VARIATION_PASSWORD, InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD,
                InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD)) assertTrue(isPasswordType(text or secret or flags))
            for (plain in listOf(0, InputType.TYPE_TEXT_VARIATION_URI)) assertFalse(isPasswordType(text or plain or flags))
        }
        assertTrue(isPasswordType(number or InputType.TYPE_NUMBER_VARIATION_PASSWORD or InputType.TYPE_NUMBER_FLAG_SIGNED))
        assertFalse(isPasswordType(number))
    }

    @Test
    fun `the key of the app counts before Android's own actions`() {
        val send = EditorInfo.IME_ACTION_SEND
        assertEquals(send, actionOf(send, null, 0))
        assertEquals(77, actionOf(EditorInfo.IME_ACTION_DONE, "Go!", 77))
        assertNull(actionOf(send or EditorInfo.IME_FLAG_NO_ENTER_ACTION, "Go!", 77))
        for (none in listOf(EditorInfo.IME_ACTION_NONE, EditorInfo.IME_ACTION_UNSPECIFIED)) assertNull(actionOf(none, null, 0))
    }
}

package org.akdbx.remote

import android.view.KeyEvent
import android.view.inputmethod.EditorInfo

/** The text around the cursor, as a keyboard gets it. [start] and [end] of the selection are places in [text]. */
internal class Around(val text: CharSequence, val start: Int, val end: Int, val offset: Int = 0)

/** A text field with the focus, through the connection that a keyboard has to it. */
internal interface Field {
    /** The text in the data of the screen: without a placeholder, but some time late. Null when the app gives none. */
    val text: CharSequence?
    val multiLine: Boolean
    /** True while the keyboard composes a word at the cursor. */
    val composing: Boolean
    /** The action of the last key of a keyboard, such as Search. Null when that key is Enter. */
    val action: Int?
    fun around(): Around?
    fun selectAll()
    fun select(place: Int)
    fun commit(text: String)
    fun press(key: Int, with: Int = 0)
    fun perform(action: Int)
    /** Sets the text without the connection. False when the field does not take that. */
    fun set(text: String): Boolean
}

/** An empty web editor, and an empty line in one, can report line breaks and characters without a width. */
private val CharSequence.empty get() = all { it in "\n\u200B\uFEFF" }

/** For a comparison: an app can change the spaces and the line breaks of a text. */
private fun CharSequence?.bare() = (this ?: "").filterNot { it.isWhitespace() || it in "\u200B\uFEFF" }.toString()

/** The key of a keyboard as Android's own one chooses it: the app can give it a label and an [id] of its own. */
internal fun actionOf(options: Int, label: CharSequence?, id: Int): Int? = when {
    options and EditorInfo.IME_FLAG_NO_ENTER_ACTION != 0 -> null
    label != null -> id
    else -> (options and EditorInfo.IME_MASK_ACTION).takeIf { it in EditorInfo.IME_ACTION_GO..EditorInfo.IME_ACTION_PREVIOUS }
}

/** One `type`, `add` or `enter` of the agent. [step] and [seen] give its result, or null to look again some time later. */
internal class Typing(private val op: String, private val text: String) {
    private var first: String? = null
    private var focused = false
    private var looked = false
    private var moved = false
    private var before = ""
    private var looks = 0
    /** The text went to the field. Nothing more goes into it. */
    var sent = false
        private set
    /** The result when Remote cannot look at the field again. */
    val failed get() = if (sent) "unseen" else "unavailable"

    /**
     * False when the text of the field changed while it waited for the connection: `type` would replace a text that the agent
     * did not see. A field can change its text when it gets the focus, as the address bar of Chrome does.
     */
    fun same(field: Field, focus: Boolean): Boolean {
        val now = field.text.bare()
        if (first == null || focus && !focused) first = now
        focused = focused || focus
        return op != "type" || now.isEmpty() || now == first
    }

    fun step(field: Field): String? {
        if (op == "type") return replace(field)
        val now = field.around() ?: return "unavailable"
        val action = field.action.takeIf { op == "enter" } ?: return atEnd(field, now)
        return enter(field, now) { field.perform(action) }
    }

    private fun enter(field: Field, now: Around, press: () -> Unit): String? {
        if (!looked) {
            // A keyboard can compose the last word again when the field gets the focus or the cursor moves.
            looked = true
            return null
        }
        // A web page leaves Enter to the keyboard while a word is composed. Only a text ends the word. An empty one would
        // delete a selection, and can move the cursor of a web editor.
        if (field.composing && now.start == now.end) field.commit("")
        press()
        return "performed"
    }

    /** Puts the text in place of everything in the field, as one edit: an app can fill a field that becomes empty. */
    private fun replace(field: Field): String? {
        field.selectAll()
        val all = field.around()
        // The text after the selection does not count: a web editor can report its placeholder there.
        if (all?.start == 0 && (all.end > 0 || all.text.empty)) return put(field, all)
        // Some fields move or refuse a selection. In Chrome, a web editor changes with this action, but its page gets no event.
        return whole(field)
    }

    /** Without a connection, and for a field that does not let Remote select its text. */
    fun whole(field: Field): String? {
        before = field.text.bare()
        if (op != "type" || field.multiLine || !field.set(text)) return "unavailable"
        sent = true
        return null
    }

    /** An app can refuse the text a short time after the field took it, so the first look comes with the next step. */
    private fun put(field: Field, now: Around): String? {
        before = now.text.take(now.end).bare()
        field.commit(text)
        sent = true
        return null
    }

    /**
     * Adds the text at the end, or presses Enter there. The key Ctrl+End goes to the end: a selection of everything would
     * tell where the end is, but some web editors do not hear when it ends, and the next text or key then replaces the whole
     * document. A web editor hears the new place of the cursor some time later, so [moved] is for the next step. Only line
     * breaks and characters without a width can follow the cursor: editors put these in empty lines and can keep the cursor
     * before them. Then Enter needs no move, which a terminal would take as input.
     */
    private fun atEnd(field: Field, now: Around): String? {
        // An object that stays behind the cursor is the image that ProseMirror puts after a mention.
        val rest = now.text.drop(now.end).let { if (moved) it.removePrefix("\uFFFC") else it }
        // The field's own text leaves out a placeholder, which Slate has after the cursor. Chrome can also give no text there
        // for an editor that has some, so it counts only after the move.
        val last = now.start == now.end && (rest.empty || moved && field.text?.empty == true)
        when {
            last && op == "enter" -> return enter(field, now) { field.press(KeyEvent.KEYCODE_ENTER) }
            last && moved -> return put(field, now)
            // Jetpack Compose and a field with one line in Firefox do not know Ctrl+End.
            moved -> field.select(maxOf(now.offset, 0) + now.text.length)
            else -> field.press(KeyEvent.KEYCODE_MOVE_END, KeyEvent.META_CTRL_ON or KeyEvent.META_CTRL_LEFT_ON)
        }
        moved = true
        looked = false
        return null
    }

    /** Android does not tell if the app kept the text, so this looks for it in the field. */
    fun seen(field: Field): String? {
        // An address bar selects the end that it adds to the text.
        val now = (field.around()?.let { it.text.take(it.start) } ?: field.text).bare()
        val new = text.bare()
        return when {
            // Some apps set the text that they changed, and the cursor is then before it.
            op == "type" && (now == new || field.text.bare() == new) -> "performed"
            // Spaces and line breaks do not count, so this does not notice when only these are missing.
            if (new.isEmpty()) op == "add" else now.endsWith(new) && now != before -> "performed"
            looks++ < 3 -> null
            else -> failed
        }
    }
}

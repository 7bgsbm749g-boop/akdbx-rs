package org.akdbx.remote

import android.graphics.Rect
import android.text.InputType
import android.view.accessibility.AccessibilityNodeInfo as Node

/** The type stays when an app makes the text of a password field visible. */
internal fun isPasswordType(type: Int) = type and (InputType.TYPE_MASK_CLASS or InputType.TYPE_MASK_VARIATION) in setOf(
    InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD,
    InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD,
    InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD,
    InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD)

internal val Node.isSecret get() = isPassword || isPasswordType(inputType)

/** The text of a field. Android can give the hint of an empty field as its text. */
internal val Node.ownText: CharSequence? get() = if (isShowingHintText) "" else text

/** An element the agent may refer to, as it was when the agent saw it. */
internal class Element(
    val node: Node, val text: String, val state: List<Any>, val box: Rect, val tap: Boolean, val scroll: Boolean, val type: Boolean,
    val empty: Boolean, val cut: Boolean)

/**
 * What an app's active window shows, and which parts of its picture to cover.
 * [passwords] holds the password fields of the whole session. An app can turn one into a plain field to show its text.
 * Without a picture there is nothing [covering], so the walk ends with the last element that fits in the list.
 */
internal class Screen(
    root: Node, private val passwords: MutableSet<Node>, private val covering: Boolean = true
) {
    val elements = mutableListOf<Element>()
    val covers = mutableListOf<Rect>()
    /** The name and state of each part up to the end of the list, also inside an element that can be tapped. */
    val shown = mutableListOf<List<Any>>()
    var truncated = false
        private set
    private var remaining = 3000
    private var long = 0

    private val app = root.packageName
    private val window = root.box()

    init { visit(root, "") }

    /** [within] is the text of the element around this one that can be tapped. */
    private fun visit(node: Node, within: String) {
        if (!covering && elements.size == LIMIT) return
        val box = node.box()
        // Before the check of the position: the app can show the text of a field further down before the agent sees it.
        val password = isPassword(node)
        // The picture also shows what is behind the keyboard. Android can report that as not visible.
        val visible = node.isVisibleToUser
        if (!visible && !Rect.intersects(box, window)) return
        if (password || node.isAccessibilityDataSensitive) cover(box)
        if (!readable(node)) return
        val tap = visible && node.isEnabled && node.isClickable
        val scroll = visible && node.isEnabled && node.isScrollable && node.actionList.any {
            it.id == Node.ACTION_SCROLL_FORWARD || it.id == Node.ACTION_SCROLL_BACKWARD
        }
        val type = visible && node.isEnabled && node.isEditable && !password
        val name = name(node)
        val state = listOf(name, node.stateDescription?.toString() ?: "", node.isChecked, node.isSelected)
        if (visible && elements.size < LIMIT && state != PLAIN) shown += state
        val full = if (tap) label(node) else name
        // The agent needs the complete text of a field to change a part of it. With more than ten long texts, the answer
        // can be too large for the broker.
        val text = full.take(if (type && full.length > 200 && long++ < 10) 4000 else 200)
        if (tap || scroll || type || visible && text.isNotEmpty() && text !in within) {
            if (elements.size < LIMIT) elements += Element(node, text, state, box, tap, scroll, type,
                type && node.ownText.isNullOrBlank(), text != full)
            else truncated = true
        }
        // Android does not tell a label or a button in a password field from a part that shows a character.
        if (password) return
        for (index in 0 until node.childCount) {
            if (remaining-- <= 0) {
                // The rest was not read, so it can hold a password field.
                truncated = true
                cover(box)
                break
            }
            visit(node.getChild(index) ?: continue, if (tap) text else within)
        }
    }

    // The box of a field that is scrolled out of its area is empty or inverted.
    private fun cover(box: Rect) { if (!box.isEmpty) covers += box }

    private fun readable(node: Node) = node.packageName == app && !node.isAccessibilityDataSensitive

    private fun isPassword(node: Node): Boolean {
        if (node.isSecret) passwords += node
        return node in passwords
    }

    private fun name(node: Node): String = when {
        !isPassword(node) -> (node.text?.ifBlank { null } ?: node.contentDescription?.ifBlank { null } ?: node.hintText ?: "")
            .toString().let { if (node.isEditable) it else it.trim() }
        node.isContentInvalid -> "Password field, error"
        else -> "Password field"
    }

    /** The element's own name, or the text inside it. */
    private fun label(node: Node): String {
        name(node).let { if (it.isNotEmpty()) return it }
        val texts = mutableListOf<String>()
        var remaining = 40
        fun visit(parent: Node) {
            for (index in 0 until parent.childCount) {
                if (remaining-- <= 0) return
                val child = parent.getChild(index)?.takeIf { readable(it) && it.isVisibleToUser } ?: continue
                name(child).let { if (it.isNotEmpty()) texts += it else visit(child) }
            }
        }
        visit(node)
        return texts.joinToString(" · ")
    }

    /** The same element as [old] of an earlier screen, only while it is in the same place and state. */
    fun find(old: Element) = elements.find { it.node == old.node }?.takeIf {
        it.box == old.box && it.tap == old.tap && it.scroll == old.scroll && it.type == old.type &&
            (!it.tap && !it.type || it.text == old.text && it.state == old.state)
    }

    companion object {
        private const val LIMIT = 300
        private val PLAIN = listOf("", "", false, false)

        fun Node.box() = Rect().also { getBoundsInScreen(it) }
    }
}

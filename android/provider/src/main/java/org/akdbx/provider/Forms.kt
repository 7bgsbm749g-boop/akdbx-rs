package org.akdbx.provider

import android.app.assist.AssistStructure
import android.os.CancellationSignal
import android.service.autofill.*
import android.text.InputType
import android.view.autofill.AutofillId
import android.widget.RemoteViews

/** Only send field IDs and app identity into the provider. Never read existing field contents. */
class Forms : AutofillService() {
    override fun onFillRequest(request: FillRequest, signal: CancellationSignal, callback: FillCallback) {
        val result = runCatching {
            if (!canFillPasswords) return@runCatching null
            val structure = request.fillContexts.last().structure
            val app = structure.activityComponent.packageName
            val root = structure.getWindowNodeAt(0).rootViewNode
            val fields = mutableMapOf<String, AutofillId>()
            val hosts = mutableSetOf<String>()
            val queue = ArrayDeque<AssistStructure.ViewNode>()
            queue.add(root)
            var count = 0
            while (queue.isNotEmpty()) {
                val node = queue.removeLast()
                require(++count <= 10000)
                for (i in 0 until node.childCount) queue.add(node.getChildAt(i))
                node.webDomain?.let {
                    require(node.webScheme == "https")
                    hosts.add(it)
                }
                if (node.autofillType != android.view.View.AUTOFILL_TYPE_TEXT || !node.isEnabled ||
                    node.visibility != android.view.View.VISIBLE) continue
                val hints = node.autofillHints.orEmpty().toSet()
                val type = node.inputType and (InputType.TYPE_MASK_CLASS or InputType.TYPE_MASK_VARIATION)
                // Chrome supplies HTML metadata and inputType=0 for its virtual fields.
                val webType = node.htmlInfo?.attributes?.singleOrNull { it.first == "type" }?.second
                val name = when {
                    hints.any { it == "newPassword" || it == "newUsername" || it == "new-password" } -> continue
                    "smsOTPCode" in hints || "one-time-code" in hints -> "totp"
                    node.webDomain != null && webType == "password" -> "password"
                    type == (InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD) ||
                    type == (InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD) -> "password"
                    "username" in hints || "emailAddress" in hints || "email" in hints -> "username"
                    else -> continue
                }
                if (app == "com.android.chrome") require(node.webDomain != null)
                require(fields.put(name, node.autofillId ?: continue) == null)
            }
            require(hosts.size <= 1 && structure.windowNodeCount == 1)
            val response = FillResponse.Builder()
            if ("password" !in fields && "totp" !in fields) return@runCatching null
            for (kind in listOf("password", "totp")) {
                val target = fields[kind] ?: continue
                val ticket = ticket("form") {
                    putExtra("package", app)
                    putExtra("domain", hosts.singleOrNull())
                    putExtra("kind", kind)
                    putExtra("target", target)
                    if (kind == "password") putExtra("username", fields["username"])
                }
                val view = RemoteViews(packageName, android.R.layout.simple_list_item_1)
                view.setTextViewText(android.R.id.text1, if (kind == "totp") "AKDBX code" else "AKDBX login")
                val presentation = Presentations.Builder().setMenuPresentation(view).build()
                val locked = Dataset.Builder(presentation).setAuthentication(ticket.intentSender)
                locked.setField(target, Field.Builder().build())
                if (kind == "password") fields["username"]?.let { locked.setField(it, Field.Builder().build()) }
                response.addDataset(locked.build())
            }
            response.build()
        }.getOrNull()
        if (!signal.isCanceled) callback.onSuccess(result)
    }
    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) = callback.onSuccess()
}

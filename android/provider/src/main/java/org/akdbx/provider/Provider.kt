package org.akdbx.provider

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.provider.*
import java.util.UUID

// Android adds the final request to the explicit, non-exported activity's intent.
internal fun Context.ticket(kind: String, configure: Intent.() -> Unit = {}): PendingIntent {
    val intent = Intent(this, RequestActivity::class.java).apply {
        action = kind
        identifier = UUID.randomUUID().toString()
        configure()
    }
    // Autofill retains the locked dataset for refills. Each invocation must start
    // a new approval. Credential Manager still receives a one-shot ticket.
    val flags = if (kind == "form") PendingIntent.FLAG_MUTABLE
        else PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_ONE_SHOT
    return PendingIntent.getActivity(this, 0, intent, flags)
}

class Provider : CredentialProviderService() {
    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest, cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>
    ) {
        // Never reveal availability or account names until the final verified request.
        val entries = if (!ready) emptyList() else request.beginGetCredentialOptions.mapNotNull {
            when (it) {
                is BeginGetPublicKeyCredentialOption -> PublicKeyCredentialEntry(
                    this, "Choose a passkey in AKDBX", ticket("get"), it)
                is BeginGetPasswordOption -> if (!canFillPasswords) null else PasswordCredentialEntry(
                    this, "Choose a password in AKDBX", ticket("password"), it)
                else -> null
            }
        }
        if (!cancellationSignal.isCanceled) callback.onResult(BeginGetCredentialResponse(entries))
    }

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest, cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>
    ) {
        val destinations = if (canRegister && request is BeginCreatePublicKeyCredentialRequest)
            listOf(CreateEntry.Builder(if (localMode) "On this device" else "Paired broker", ticket("create")).build())
        else emptyList()
        if (!cancellationSignal.isCanceled) callback.onResult(BeginCreateCredentialResponse(destinations))
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest, cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>
    ) = callback.onResult(null)
}

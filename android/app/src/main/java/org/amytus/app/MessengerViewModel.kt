package org.amytus.app

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import java.io.File
import kotlin.concurrent.thread
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.update
import uniffi.am_mobile.MobileEvents
import uniffi.am_mobile.MobileMessenger

data class Contact(val id: ULong, val alias: String)

data class Message(
    val mine: Boolean,
    val text: String,
    /** 16-hex-char id for own messages (empty for peer/legacy ones). */
    val id: String = "",
    /** Own messages: whether the peer's delivery ack arrived (✓ vs ✓✓). */
    val delivered: Boolean = !mine,
    /** Unix seconds (0 for legacy entries without one). */
    val timestamp: Long = 0,
)

/** Timezone-free relative age ("now", "5m", "3h", "2d"). */
fun relTime(timestamp: Long): String {
    if (timestamp <= 0) return ""
    val age = System.currentTimeMillis() / 1000 - timestamp
    return when {
        age < 60 -> "now"
        age < 3600 -> "${age / 60}m"
        age < 86400 -> "${age / 3600}h"
        else -> "${age / 86400}d"
    }
}

enum class Phase { LOCKED, CONNECTING, READY }

data class UiState(
    val phase: Phase = Phase.LOCKED,
    val status: String = "",
    val ownCard: String = "",
    val persistEnabled: Boolean = false,
    val contacts: List<Contact> = emptyList(),
    val messages: Map<ULong, List<Message>> = emptyMap(),
    val selected: ULong? = null,
    val unread: Map<ULong, Int> = emptyMap(),
    val ttls: Map<ULong, UInt> = emptyMap(),
    val safetyDigits: String = "",
    val safetyVerified: Boolean = false,
    val showSafety: Boolean = false,
    /** Message ids whose send FAILED — rendered ✗. */
    val failedIds: Set<String> = emptySet(),
)

/**
 * Holds UI state and bridges [MobileEvents] callbacks (which arrive on the
 * Rust runtime's threads) into a thread-safe [StateFlow]. The UI thread
 * never touches crypto or networking — same invariant as the desktop GUI.
 */
class MessengerViewModel(application: Application) :
    AndroidViewModel(application), MobileEvents {
    private val _state = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = _state

    private var messenger: MobileMessenger? = null

    fun unlock(storageDir: String, passphrase: String) {
        if (passphrase.isEmpty()) {
            _state.update { it.copy(status = "passphrase must not be empty") }
            return
        }
        // Double-unlock guard: a second tap while a start is in
        // flight would spawn a second engine over the same store. A leftover
        // instance whose startup FAILED (phase is back to LOCKED) is shut
        // down off the main thread before retrying.
        messenger?.let { old ->
            if (_state.value.phase != Phase.LOCKED) return
            messenger = null
            thread { runCatching { old.shutdown() } }
        }
        try {
            messenger = MobileMessenger.start(storageDir, passphrase, this)
            _state.update { it.copy(phase = Phase.CONNECTING, status = "connecting to the mixnet…") }
            // From here on the session must survive the app going to the
            // background (the activity is on screen now, as Android requires
            // for starting a foreground service).
            MessengerService.start(getApplication<Application>())
        } catch (e: Exception) {
            _state.update { it.copy(status = "start failed: ${e.message}") }
        }
    }

    /** UI-side notice (e.g. "card copied") surfaced in the status line. */
    fun note(text: String) = _state.update { it.copy(status = text) }

    fun addContact(card: String, alias: String) {
        runCatching { messenger?.addContact(card.trim(), alias.ifBlank { "unnamed" }) }
            .onFailure { e -> _state.update { it.copy(status = "add failed: ${e.message}") } }
    }

    fun sendText(text: String) {
        val id = _state.value.selected ?: return
        runCatching { messenger?.sendText(id, text) }
            .onSuccess { messageId ->
                append(id, mine = true, text = text, messageId = messageId.orEmpty())
            }
            .onFailure { e -> _state.update { it.copy(status = "send failed: ${e.message}") } }
    }

    fun select(id: ULong?) {
        _state.update { s ->
            s.copy(selected = id, unread = if (id != null) s.unread - id else s.unread)
        }
    }

    fun getSafetyNumber() {
        val id = _state.value.selected ?: return
        runCatching { messenger?.getSafetyNumber(id) }
    }

    fun setVerified(verified: Boolean) {
        val id = _state.value.selected ?: return
        runCatching { messenger?.setVerified(id, verified) }
    }

    fun dismissSafety() = _state.update { it.copy(showSafety = false) }

    fun renameContact(alias: String) {
        val id = _state.value.selected ?: return
        runCatching { messenger?.renameContact(id, alias) }
    }

    fun deleteContact() {
        val id = _state.value.selected ?: return
        runCatching { messenger?.deleteContact(id, block = true) }
    }

    fun cycleTtl() {
        val id = _state.value.selected ?: return
        val current = _state.value.ttls[id] ?: 0u
        val next = when (current) {
            0u -> 3600u
            3600u -> 86400u
            86400u -> 604800u
            else -> 0u
        }
        runCatching { messenger?.setTtl(id, next) }
    }

    fun togglePersistence(enabled: Boolean) {
        runCatching { messenger?.setPersistence(enabled) }
            .onFailure { e -> _state.update { it.copy(status = "toggle failed: ${e.message}") } }
    }

    /** Deletes the store and transport keys (locked screen only). */
    fun resetStore(storageDir: String) {
        File(storageDir).deleteRecursively()
        _state.update { it.copy(status = "store reset — choose a new passphrase") }
    }

    // ── MobileEvents (runtime threads; StateFlow.update is thread-safe) ──

    override fun onReady(ownCard: String) {
        _state.update {
            it.copy(phase = Phase.READY, ownCard = ownCard, status = "connected — share your card")
        }
    }

    override fun onNewContact(contactId: ULong, alias: String) {
        _state.update { s ->
            // Upsert: the engine reuses this event for renames.
            val contacts = if (s.contacts.any { it.id == contactId }) {
                s.contacts.map { if (it.id == contactId) it.copy(alias = alias) else it }
            } else {
                s.contacts + Contact(contactId, alias)
            }
            s.copy(contacts = contacts)
        }
    }

    override fun onMessage(contactId: ULong, text: String, messageId: String, timestamp: ULong) {
        append(contactId, mine = false, text = text, messageId = messageId, ts = timestamp.toLong())
        // No-op while the app is on screen.
        Notifications.newMessage(getApplication<Application>())
        _state.update { s ->
            if (s.selected == contactId) s
            else s.copy(unread = s.unread + (contactId to ((s.unread[contactId] ?: 0) + 1)))
        }
    }

    override fun onSafetyNumber(contactId: ULong, digits: String, verified: Boolean) {
        _state.update {
            if (it.selected == contactId) {
                it.copy(safetyDigits = digits, safetyVerified = verified, showSafety = true)
            } else {
                it
            }
        }
    }

    override fun onContactRemoved(contactId: ULong) {
        _state.update { s ->
            s.copy(
                contacts = s.contacts.filter { it.id != contactId },
                messages = s.messages - contactId,
                unread = s.unread - contactId,
                ttls = s.ttls - contactId,
                selected = if (s.selected == contactId) null else s.selected,
            )
        }
    }

    override fun onTtlChanged(contactId: ULong, seconds: UInt) {
        _state.update { it.copy(ttls = it.ttls + (contactId to seconds)) }
    }

    override fun onMessageExpired(contactId: ULong, messageId: String) {
        _state.update { s ->
            val trimmed = s.messages[contactId].orEmpty().filter { it.id != messageId }
            s.copy(messages = s.messages + (contactId to trimmed))
        }
    }

    override fun onHistoryMessage(
        contactId: ULong,
        mine: Boolean,
        text: String,
        messageId: String,
        delivered: Boolean,
        timestamp: ULong,
    ) = append(
        contactId,
        mine = mine,
        text = text,
        messageId = messageId,
        delivered = delivered,
        ts = timestamp.toLong(),
    )

    override fun onMessageState(contactId: ULong, messageId: String, state: String) {
        _state.update { s ->
            val updated = s.messages[contactId].orEmpty().map { message ->
                if (message.id == messageId) message.copy(delivered = state == "delivered")
                else message
            }
            s.copy(
                messages = s.messages + (contactId to updated),
                // A late ack can still arrive after the retries ran out.
                failedIds = when (state) {
                    "failed" -> s.failedIds + messageId
                    "delivered" -> s.failedIds - messageId
                    else -> s.failedIds
                },
            )
        }
    }

    override fun onPersistenceChanged(enabled: Boolean) {
        _state.update { it.copy(persistEnabled = enabled) }
    }

    override fun onStartupFailed(reason: String) {
        MessengerService.stop(getApplication<Application>())
        _state.update { it.copy(phase = Phase.LOCKED, status = reason) }
    }

    override fun onError(context: String) {
        _state.update { it.copy(status = context) }
    }

    private fun append(
        id: ULong,
        mine: Boolean,
        text: String,
        messageId: String = "",
        delivered: Boolean = !mine,
        ts: Long = System.currentTimeMillis() / 1000,
    ) {
        _state.update { s ->
            val message = Message(mine, text, messageId, delivered, ts)
            s.copy(messages = s.messages + (id to (s.messages[id].orEmpty() + message)))
        }
    }

    override fun onCleared() {
        // shutdown() lingers ~3 s draining the mixnet queue — off the main
        // thread, or the whole app freezes on ViewModel teardown.
        MessengerService.stop(getApplication<Application>())
        val m = messenger
        messenger = null
        if (m != null) {
            thread { runCatching { m.shutdown() } }
        }
    }
}

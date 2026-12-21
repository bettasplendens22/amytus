package org.amytus.app

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp

@Composable
fun App(viewModel: MessengerViewModel, storageDir: String) {
    val state by viewModel.state.collectAsState()

    AmytusTheme {
        Surface(
            modifier = Modifier.fillMaxSize(),
            color = MaterialTheme.colorScheme.background,
        ) {
            // safeDrawing = status bar + nav bar + IME: the layout shrinks
            // above the keyboard (with adjustResize in the manifest) instead
            // of panning the whole screen — the top bar stays visible.
            Box(Modifier.fillMaxSize().safeDrawingPadding()) {
                when {
                    state.phase == Phase.LOCKED -> LockedScreen(state, viewModel, storageDir)
                    // A running session that sat in the background for
                    // longer than the grace period stays covered until
                    // the PIN is entered.
                    state.appLocked -> PinLockScreen(state, viewModel)
                    state.phase == Phase.CONNECTING -> ConnectingScreen(state)
                    state.settingsOpen -> SettingsScreen(state, viewModel)
                    state.selected == null -> HomeScreen(state, viewModel)
                    else -> ChatScreen(state, viewModel)
                }
            }
        }
    }
}

@Composable
private fun LockedScreen(state: UiState, viewModel: MessengerViewModel, storageDir: String) {
    var passphrase by remember { mutableStateOf("") }
    var confirmReset by remember { mutableStateOf(false) }
    var saveForBiometrics by remember { mutableStateOf(false) }
    val context = LocalContext.current
    val biometricsAvailable = remember(state.resumeCount) { BiometricUnlock.isAvailable(context) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 24.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        LogoMark(96.dp)
        Spacer(Modifier.height(20.dp))
        Text("amytus", style = MaterialTheme.typography.headlineLarge)
        Spacer(Modifier.height(4.dp))
        Caption("private messaging over the Nym mixnet")
        Spacer(Modifier.height(32.dp))
        OutlinedTextField(
            value = passphrase,
            onValueChange = { passphrase = it },
            label = { Text("storage passphrase") },
            visualTransformation = PasswordVisualTransformation(),
            singleLine = true,
            shape = RoundedCornerShape(14.dp),
            modifier = Modifier.fillMaxWidth(),
        )
        if (biometricsAvailable && !state.biometricEnrolled) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Checkbox(
                    checked = saveForBiometrics,
                    onCheckedChange = { saveForBiometrics = it },
                )
                Caption("Unlock with biometrics next time")
            }
        } else {
            Spacer(Modifier.height(16.dp))
        }
        PrimaryButton("Unlock") {
            confirmReset = false
            val wantsBiometrics =
                saveForBiometrics && biometricsAvailable && !state.biometricEnrolled
            if (wantsBiometrics && passphrase.isNotEmpty()) {
                // Seal the passphrase first; the view model keeps the
                // sealed copy only if this passphrase really opens the
                // store.
                val typed = passphrase
                val cipher = BiometricUnlock.sealingCipher(context)
                if (cipher == null) {
                    // No usable biometric after all: open normally.
                    saveForBiometrics = false
                    viewModel.unlock(storageDir, typed)
                } else {
                    BiometricUnlock.prompt(
                        context = context,
                        title = "Enable biometric unlock",
                        subtitle = "The passphrase is kept encrypted on this device",
                        cipher = cipher,
                        onSuccess = { authorized ->
                            val sealed = BiometricUnlock.seal(authorized, typed)
                            viewModel.unlock(storageDir, typed, sealed)
                            if (sealed == null) {
                                viewModel.note("could not save the passphrase for biometric unlock")
                            }
                        },
                        onFailure = { reason -> viewModel.note(reason) },
                    )
                }
            } else {
                viewModel.unlock(storageDir, passphrase)
            }
        }
        if (state.biometricEnrolled) {
            Spacer(Modifier.height(10.dp))
            SecondaryButton("Unlock with biometrics") {
                confirmReset = false
                val cipher = BiometricUnlock.openingCipher(context)
                if (cipher == null) {
                    // The key is gone (for example a new fingerprint was
                    // enrolled): fall back to the passphrase.
                    viewModel.refreshBiometrics()
                    viewModel.note(
                        if (BiometricUnlock.isEnrolled(context)) {
                            "biometric unlock is unavailable right now — enter the passphrase"
                        } else {
                            "biometric unlock was reset — enter the passphrase"
                        },
                    )
                } else {
                    BiometricUnlock.prompt(
                        context = context,
                        title = "Unlock amytus",
                        subtitle = "Confirm to open the encrypted store",
                        cipher = cipher,
                        onSuccess = { authorized ->
                            val stored = BiometricUnlock.open(context, authorized)
                            if (stored == null) {
                                viewModel.note("could not read the saved passphrase")
                            } else {
                                viewModel.unlock(storageDir, stored)
                            }
                        },
                        onFailure = { reason -> viewModel.note(reason) },
                    )
                }
            }
        }
        Spacer(Modifier.height(8.dp))
        TextButton(onClick = {
            if (confirmReset) {
                confirmReset = false
                viewModel.resetStore(storageDir)
            } else {
                confirmReset = true
            }
        }) {
            Text(
                if (confirmReset) "Tap again to DELETE the store and start over"
                else "Forgot passphrase? Reset store…",
                color = if (confirmReset) Palette.Warn else MaterialTheme.colorScheme.onSurfaceVariant,
                style = MaterialTheme.typography.bodySmall,
            )
        }
        if (state.status.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            Text(
                state.status,
                color = Palette.Warn,
                style = MaterialTheme.typography.bodySmall,
                textAlign = TextAlign.Center,
            )
        }
    }
}

@Composable
private fun ConnectingScreen(state: UiState) {
    Column(
        modifier = Modifier.fillMaxSize().padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        LogoMark(72.dp)
        Spacer(Modifier.height(28.dp))
        CircularProgressIndicator(color = MaterialTheme.colorScheme.primary)
        Spacer(Modifier.height(16.dp))
        Caption(state.status)
    }
}

@Composable
private fun HomeScreen(state: UiState, viewModel: MessengerViewModel) {
    var showCard by remember { mutableStateOf(false) }
    var showAdd by remember { mutableStateOf(false) }
    var alias by remember { mutableStateOf("") }
    var pastedCard by remember { mutableStateOf("") }
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    // Re-read on every resume: the user may be back from the system dialog.
    val batteryExempt = remember(state.resumeCount) { DeviceChecks.batteryExempt(context) }

    Column(Modifier.fillMaxSize()) {
        ScreenHeader(
            title = "",
            leading = { LogoMark(30.dp) },
            actions = {
                HeaderAction(Icons.Filled.Person, "My card") {
                    showCard = !showCard
                    showAdd = false
                }
                HeaderAction(Icons.Filled.Add, "Add contact") {
                    showAdd = !showAdd
                    showCard = false
                }
                HeaderAction(Icons.Filled.Settings, "Settings") { viewModel.openSettings() }
            },
        )
        LazyColumn(
            modifier = Modifier.weight(1f).fillMaxWidth(),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 4.dp),
        ) {
            item {
                Text("Chats", style = MaterialTheme.typography.headlineLarge)
                Spacer(Modifier.height(4.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Box(Modifier.size(8.dp).clip(CircleShape).background(Palette.Good))
                    Spacer(Modifier.width(6.dp))
                    Caption(
                        if (state.persistEnabled) "connected · persistent profile"
                        else "connected · ephemeral session",
                    )
                }
                Spacer(Modifier.height(14.dp))
            }
            if (!batteryExempt && !state.batteryPromptDismissed) {
                item {
                    Panel {
                        Text(
                            "Keep receiving while the phone is idle",
                            style = MaterialTheme.typography.titleMedium,
                        )
                        Caption(
                            "Android pauses this app's network access after a long " +
                                "idle period, so messages wait until the phone wakes " +
                                "up. Exempting the app from battery optimization " +
                                "avoids that, at some cost in battery life.",
                        )
                        PrimaryButton("Allow") { DeviceChecks.requestBatteryExemption(context) }
                        TextButton(
                            onClick = { viewModel.dismissBatteryPrompt() },
                            modifier = Modifier.align(Alignment.CenterHorizontally),
                        ) { Text("Not now") }
                    }
                    Spacer(Modifier.height(12.dp))
                }
            }
            if (showCard) {
                item {
                    Panel {
                        Text("My contact card", style = MaterialTheme.typography.titleMedium)
                        // Text only: the ~2 KB PQ card is too dense for a
                        // usable QR code.
                        Caption(
                            "Send this text over a channel you trust, then compare " +
                                "safety numbers with your contact.",
                        )
                        Caption(state.ownCard, maxLines = 5)
                        PrimaryButton("Copy card") {
                            clipboard.setText(AnnotatedString(state.ownCard))
                            viewModel.note("card copied to the clipboard")
                        }
                    }
                    Spacer(Modifier.height(12.dp))
                }
            }
            if (showAdd) {
                item {
                    Panel {
                        Text("Add a contact", style = MaterialTheme.typography.titleMedium)
                        OutlinedTextField(
                            value = alias,
                            onValueChange = { alias = it },
                            label = { Text("name") },
                            singleLine = true,
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = pastedCard,
                            onValueChange = { pastedCard = it },
                            label = { Text("contact card") },
                            maxLines = 4,
                            shape = RoundedCornerShape(14.dp),
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Caption("Paste the card your contact sent you.")
                        PrimaryButton("Add contact", enabled = pastedCard.isNotBlank()) {
                            viewModel.addContact(pastedCard, alias)
                            alias = ""
                            pastedCard = ""
                            showAdd = false
                        }
                    }
                    Spacer(Modifier.height(12.dp))
                }
            }
            if (state.contacts.isEmpty() && !showCard && !showAdd) {
                item {
                    Column(
                        modifier = Modifier.fillMaxWidth().padding(vertical = 48.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Text("No conversations yet", style = MaterialTheme.typography.titleMedium)
                        Spacer(Modifier.height(6.dp))
                        Caption(
                            "Share your card and add your contact's card to start.",
                        )
                    }
                }
            }
            items(state.contacts, key = { it.id.toLong() }) { contact ->
                ChatRow(
                    contact = contact,
                    last = state.messages[contact.id]?.lastOrNull(),
                    unread = state.unread[contact.id] ?: 0,
                    onClick = { viewModel.select(contact.id) },
                )
            }
            item {
                Spacer(Modifier.height(12.dp))
                Caption(state.status)
            }
        }
    }
}

/** One conversation in the list: avatar, name, last message, age, unread. */
@Composable
private fun ChatRow(contact: Contact, last: Message?, unread: Int, onClick: () -> Unit) {
    val preview = when {
        last == null -> "No messages yet"
        last.mine -> "You: ${last.text}"
        else -> last.text
    }
    val age = if (last == null) "" else relTime(last.timestamp)

    Column(Modifier.fillMaxWidth().clickable(onClick = onClick)) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Avatar(contact.id, contact.alias, 48.dp)
            Spacer(Modifier.width(12.dp))
            Column(Modifier.weight(1f)) {
                Text(
                    contact.alias,
                    style = MaterialTheme.typography.titleMedium,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Caption(preview, maxLines = 1)
            }
            Spacer(Modifier.width(8.dp))
            Column(horizontalAlignment = Alignment.End) {
                if (age.isNotEmpty()) Caption(age)
                if (unread > 0) {
                    Spacer(Modifier.height(4.dp))
                    UnreadBadge(unread)
                }
            }
        }
        Hairline(Modifier.padding(start = 60.dp))
    }
}

private fun ttlLabel(seconds: UInt): String = when (seconds) {
    0u -> "off"
    3600u -> "1 hour"
    86400u -> "24 hours"
    604800u -> "7 days"
    else -> "custom"
}

@Composable
private fun ChatScreen(state: UiState, viewModel: MessengerViewModel) {
    val contactId = state.selected ?: return
    val contact = state.contacts.firstOrNull { it.id == contactId } ?: return
    val messages = state.messages[contactId].orEmpty()
    // The field owns its text: typing must not round-trip through the
    // state flow, which can drop characters under a fast keyboard. The
    // view model only keeps a copy, so the text survives the PIN screen
    // replacing this one.
    var draft by remember(contactId) { mutableStateOf(state.drafts[contactId].orEmpty()) }
    val listState = rememberLazyListState()

    BackHandler { viewModel.select(null) }

    // Keep the newest message in view — also when the keyboard opening
    // shrinks the list (the composer stays anchored right below it).
    LaunchedEffect(messages.size) {
        if (messages.isNotEmpty()) {
            listState.animateScrollToItem(messages.lastIndex)
        }
    }

    var menuOpen by remember { mutableStateOf(false) }
    var showRename by remember { mutableStateOf(false) }
    var confirmDelete by remember { mutableStateOf(false) }

    Column(Modifier.fillMaxSize()) {
        ScreenHeader(
            title = contact.alias,
            onBack = { viewModel.select(null) },
            leading = {
                Avatar(contact.id, contact.alias, 34.dp)
                Spacer(Modifier.width(10.dp))
            },
            actions = {
                HeaderAction(Icons.Filled.Lock, "Safety number") { viewModel.getSafetyNumber() }
                Box {
                    HeaderAction(Icons.Filled.MoreVert, "More") { menuOpen = true }
                    DropdownMenu(expanded = menuOpen, onDismissRequest = { menuOpen = false }) {
                        DropdownMenuItem(
                            text = { Text("Rename") },
                            onClick = {
                                menuOpen = false
                                showRename = true
                            },
                        )
                        DropdownMenuItem(
                            text = {
                                Text(
                                    "Disappearing messages: " +
                                        ttlLabel(state.ttls[contactId] ?: 0u),
                                )
                            },
                            // Stays open so the setting can be cycled.
                            onClick = { viewModel.cycleTtl() },
                        )
                        DropdownMenuItem(
                            text = { Text("Delete conversation", color = Palette.Warn) },
                            onClick = {
                                menuOpen = false
                                confirmDelete = true
                            },
                        )
                    }
                }
            },
        )
        Hairline()

        if (state.showSafety) {
            AlertDialog(
                onDismissRequest = { viewModel.dismissSafety() },
                containerColor = MaterialTheme.colorScheme.surfaceVariant,
                title = { Text("Safety number with ${contact.alias}") },
                text = {
                    Column {
                        Text(
                            state.safetyDigits,
                            color = MaterialTheme.colorScheme.primary,
                            style = MaterialTheme.typography.bodyLarge,
                        )
                        Spacer(Modifier.height(8.dp))
                        Caption(
                            "Compare these 12 groups with your contact over a channel " +
                                "you already trust. If they match, you are talking to " +
                                "the right person.",
                        )
                        Spacer(Modifier.height(8.dp))
                        Text(
                            "Key epoch: ${state.safetyEpoch}",
                            style = MaterialTheme.typography.bodyMedium,
                        )
                        Caption(
                            "Outer-layer keys are renewed periodically; each renewal " +
                                "adds one.",
                        )
                    }
                },
                confirmButton = {
                    TextButton(onClick = { viewModel.setVerified(!state.safetyVerified) }) {
                        Text(if (state.safetyVerified) "✓ Verified — unmark" else "Mark as verified")
                    }
                },
                dismissButton = {
                    TextButton(onClick = { viewModel.dismissSafety() }) { Text("Close") }
                },
            )
        }

        if (confirmDelete) {
            AlertDialog(
                onDismissRequest = { confirmDelete = false },
                containerColor = MaterialTheme.colorScheme.surfaceVariant,
                title = { Text("Delete this conversation?") },
                text = {
                    Text(
                        "Are you sure you want to delete this conversation? The " +
                            "contact is removed and blocked, the local history is " +
                            "erased, and this action is irreversible.",
                    )
                },
                confirmButton = {
                    TextButton(onClick = {
                        confirmDelete = false
                        viewModel.deleteContact()
                    }) { Text("Delete + block", color = Palette.Warn) }
                },
                dismissButton = {
                    TextButton(onClick = { confirmDelete = false }) { Text("Cancel") }
                },
            )
        }

        if (showRename) {
            var newAlias by remember { mutableStateOf(contact.alias) }
            AlertDialog(
                onDismissRequest = { showRename = false },
                containerColor = MaterialTheme.colorScheme.surfaceVariant,
                title = { Text("Rename contact") },
                text = {
                    OutlinedTextField(
                        value = newAlias,
                        onValueChange = { newAlias = it },
                        singleLine = true,
                        shape = RoundedCornerShape(14.dp),
                    )
                },
                confirmButton = {
                    TextButton(onClick = {
                        if (newAlias.isNotBlank()) viewModel.renameContact(newAlias)
                        showRename = false
                    }) { Text("Save") }
                },
                dismissButton = {
                    TextButton(onClick = { showRename = false }) { Text("Cancel") }
                },
            )
        }

        LazyColumn(
            state = listState,
            modifier = Modifier.weight(1f).fillMaxWidth(),
            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            items(messages) { message ->
                val failed = state.failedIds.contains(message.id)
                val age = relTime(message.timestamp)
                // Tri-state mark: a failed send must not look like the
                // single ✓ of "sent, waiting for the acknowledgement".
                val mark = when {
                    !message.mine -> ""
                    failed -> "not delivered"
                    message.delivered -> "✓✓"
                    else -> "✓"
                }
                MessageBubble(
                    text = message.text,
                    mine = message.mine,
                    meta = listOf(age, mark).filter { it.isNotEmpty() }.joinToString("  "),
                    failed = failed,
                )
            }
        }
        Column(Modifier.fillMaxWidth().padding(horizontal = 12.dp).padding(bottom = 8.dp)) {
            Composer(
                value = draft,
                onValueChange = {
                    draft = it
                    viewModel.setDraft(it)
                },
                onSend = {
                    viewModel.sendText(draft)
                    draft = ""
                    viewModel.setDraft("")
                },
            )
            if (state.status.isNotEmpty()) {
                Spacer(Modifier.height(4.dp))
                Caption(state.status, maxLines = 1)
            }
        }
    }
}

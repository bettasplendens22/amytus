package org.amytus.app

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

internal val Violet = Color(0xFF8B5CF6)
internal val Bg = Color(0xFF0E1116)
internal val Panel = Color(0xFF161B22)
internal val Warn = Color(0xFFE0655A)

@Composable
fun App(viewModel: MessengerViewModel, storageDir: String) {
    val state by viewModel.state.collectAsState()

    MaterialTheme(colorScheme = darkColorScheme(primary = Violet, background = Bg, surface = Panel)) {
        Surface(modifier = Modifier.fillMaxSize(), color = Bg) {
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
        modifier = Modifier.fillMaxSize().padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text("amytus", color = Violet, fontSize = 44.sp)
        Text("private messaging over the Nym mixnet", color = Color.Gray)
        Spacer(Modifier.height(24.dp))
        OutlinedTextField(
            value = passphrase,
            onValueChange = { passphrase = it },
            label = { Text("storage passphrase") },
            visualTransformation = PasswordVisualTransformation(),
            singleLine = true,
        )
        if (biometricsAvailable && !state.biometricEnrolled) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(
                    checked = saveForBiometrics,
                    onCheckedChange = { saveForBiometrics = it },
                )
                Text("Unlock with biometrics next time", color = Color.Gray, fontSize = 12.sp)
            }
        } else {
            Spacer(Modifier.height(12.dp))
        }
        Button(onClick = {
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
        }) { Text("Unlock") }
        if (state.biometricEnrolled) {
            Spacer(Modifier.height(8.dp))
            OutlinedButton(onClick = {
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
            }) { Text("Unlock with biometrics") }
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
                color = if (confirmReset) Color(0xFFE0655A) else Color.Gray,
            )
        }
        if (state.status.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            Text(state.status, color = Color(0xFFE0655A))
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
        CircularProgressIndicator(color = Violet)
        Spacer(Modifier.height(16.dp))
        Text(state.status, color = Color.Gray)
    }
}

@Composable
private fun HomeScreen(state: UiState, viewModel: MessengerViewModel) {
    var showCard by remember { mutableStateOf(false) }
    var alias by remember { mutableStateOf("") }
    var pastedCard by remember { mutableStateOf("") }
    var showAdd by remember { mutableStateOf(false) }
    val clipboard = LocalClipboardManager.current
    val context = LocalContext.current
    // Re-read on every resume: the user may be back from the system dialog.
    val batteryExempt = remember(state.resumeCount) { DeviceChecks.batteryExempt(context) }

    Scaffold(containerColor = Bg) { padding ->
        LazyColumn(
            modifier = Modifier.fillMaxSize().padding(padding).padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            item {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("amytus", color = Violet, fontSize = 24.sp)
                        Text("● connected", color = Color(0xFF34D399), fontSize = 12.sp)
                    }
                    TextButton(onClick = { viewModel.openSettings() }) { Text("⚙", fontSize = 20.sp) }
                }
            }
            if (!batteryExempt && !state.batteryPromptDismissed) {
                item {
                    Card {
                        Column(Modifier.padding(12.dp)) {
                            Text("Keep receiving while the phone is idle")
                            Spacer(Modifier.height(4.dp))
                            Text(
                                "Android pauses this app's network access after a long " +
                                    "idle period, so messages wait until the phone wakes " +
                                    "up. Exempting the app from battery optimization " +
                                    "avoids that, at some cost in battery life.",
                                color = Color.Gray,
                                fontSize = 11.sp,
                            )
                            Spacer(Modifier.height(8.dp))
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                Button(onClick = {
                                    DeviceChecks.requestBatteryExemption(context)
                                }) { Text("Allow") }
                                TextButton(onClick = { viewModel.dismissBatteryPrompt() }) {
                                    Text("Not now")
                                }
                            }
                        }
                    }
                }
            }
            item {
                Card {
                    Column(Modifier.padding(12.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text("Profile persistence", modifier = Modifier.width(180.dp))
                            Switch(
                                checked = state.persistEnabled,
                                onCheckedChange = { viewModel.togglePersistence(it) },
                            )
                        }
                        Text(
                            if (state.persistEnabled)
                                "ON: identity, contacts, sessions and messages are stored " +
                                    "encrypted on this device. Your address becomes stable from " +
                                    "the next launch. Switching OFF deletes everything stored."
                            else
                                "OFF (default): ephemeral mode — everything lives in memory and is " +
                                    "erased when the app closes. Every launch is a fresh identity.",
                            color = Color.Gray,
                            fontSize = 11.sp,
                        )
                    }
                }
            }
            item {
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = { showCard = !showCard }) {
                        Text(if (showCard) "Hide my card" else "My card")
                    }
                    OutlinedButton(onClick = { showAdd = !showAdd }) { Text("Add contact") }
                }
            }
            if (showCard) {
                item {
                    Card {
                        Column(Modifier.padding(12.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                            // Text only: the ~2 KB PQ card is too dense for a
                            // usable QR code.
                            Text(
                                "Send this text over a channel you trust, then compare " +
                                    "safety numbers (🛡) with your contact.",
                                color = Color.Gray,
                                fontSize = 11.sp,
                            )
                            Spacer(Modifier.height(8.dp))
                            Text(state.ownCard, color = Color.Gray, fontSize = 9.sp, maxLines = 6)
                            Spacer(Modifier.height(8.dp))
                            Button(onClick = {
                                clipboard.setText(AnnotatedString(state.ownCard))
                                viewModel.note("card copied to the clipboard")
                            }) { Text("Copy card") }
                        }
                    }
                }
            }
            if (showAdd) {
                item {
                    Card {
                        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(
                                value = alias,
                                onValueChange = { alias = it },
                                label = { Text("alias") },
                                singleLine = true,
                            )
                            OutlinedTextField(
                                value = pastedCard,
                                onValueChange = { pastedCard = it },
                                label = { Text("contact card") },
                                maxLines = 4,
                            )
                            Text(
                                "Paste the card your contact sent you.",
                                color = Color.Gray,
                                fontSize = 11.sp,
                            )
                            Button(onClick = {
                                viewModel.addContact(pastedCard, alias)
                                alias = ""
                                pastedCard = ""
                                showAdd = false
                            }) { Text("Add contact") }
                        }
                    }
                }
            }
            items(state.contacts) { contact ->
                Card(
                    modifier = Modifier.fillMaxWidth().clickable { viewModel.select(contact.id) },
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.padding(14.dp).weight(1f)) {
                            Text(contact.alias)
                            val last = state.messages[contact.id]?.lastOrNull()
                            if (last != null) {
                                val age = relTime(last.timestamp)
                                Text(
                                    if (age.isEmpty()) last.text else "${last.text} · $age",
                                    color = Color.Gray,
                                    fontSize = 11.sp,
                                    maxLines = 1,
                                )
                            }
                        }
                        val unread = state.unread[contact.id] ?: 0
                        if (unread > 0) {
                            Text(
                                "$unread",
                                color = Color.White,
                                fontSize = 11.sp,
                                modifier = Modifier
                                    .padding(end = 14.dp)
                                    .background(Violet, RoundedCornerShape(9.dp))
                                    .padding(horizontal = 7.dp, vertical = 2.dp),
                            )
                        }
                    }
                }
            }
            item { Text(state.status, color = Color.Gray, fontSize = 11.sp) }
        }
    }
}

@Composable
private fun ChatScreen(state: UiState, viewModel: MessengerViewModel) {
    val contactId = state.selected ?: return
    val contact = state.contacts.firstOrNull { it.id == contactId } ?: return
    val messages = state.messages[contactId].orEmpty()
    var draft by remember { mutableStateOf("") }
    val listState = rememberLazyListState()

    // Keep the newest message in view — also when the keyboard opening
    // shrinks the list (the composer stays anchored right below it).
    LaunchedEffect(messages.size) {
        if (messages.isNotEmpty()) {
            listState.animateScrollToItem(messages.lastIndex)
        }
    }

    var showRename by remember { mutableStateOf(false) }
    var confirmDelete by remember { mutableStateOf(false) }

    Column(Modifier.fillMaxSize().padding(16.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            TextButton(onClick = { viewModel.select(null) }) { Text("←", fontSize = 20.sp) }
            Text(contact.alias, fontSize = 18.sp, modifier = Modifier.weight(1f))
            TextButton(onClick = { viewModel.getSafetyNumber() }) { Text("🛡") }
            TextButton(onClick = { showRename = true }) { Text("✏") }
            TextButton(onClick = { confirmDelete = true }) { Text("🗑") }
            TextButton(onClick = { viewModel.cycleTtl() }) {
                val ttl = state.ttls[contactId] ?: 0u
                Text(
                    "⏱" + when (ttl) {
                        0u -> ""
                        3600u -> "1h"
                        86400u -> "24h"
                        604800u -> "7d"
                        else -> "•"
                    },
                    fontSize = 12.sp,
                )
            }
        }

        if (state.showSafety) {
            AlertDialog(
                onDismissRequest = { viewModel.dismissSafety() },
                title = { Text("Safety number with ${contact.alias}") },
                text = {
                    Column {
                        Text(state.safetyDigits, color = Violet, fontSize = 16.sp)
                        Spacer(Modifier.height(8.dp))
                        Text(
                            "Compare these 12 groups with your contact over a channel " +
                                "you already trust. If they match, you are talking to " +
                                "the right person.",
                            fontSize = 12.sp,
                            color = Color.Gray,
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
                    }) { Text("Delete + block", color = Color(0xFFE0655A)) }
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
                title = { Text("Rename contact") },
                text = {
                    OutlinedTextField(
                        value = newAlias,
                        onValueChange = { newAlias = it },
                        singleLine = true,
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
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            items(messages) { message ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = if (message.mine) Arrangement.End else Arrangement.Start,
                ) {
                    val bubble = Modifier
                        .background(
                            if (message.mine) Color(0xFF2B2250) else Color(0xFF1A2029),
                            RoundedCornerShape(12.dp),
                        )
                        .padding(horizontal = 12.dp, vertical = 8.dp)
                    // Tri-state tick: a failed send must not render as the
                    // single ✓ of "sent, waiting for ack".
                    val tick = if (state.failedIds.contains(message.id)) " ✗"
                        else if (message.delivered) " ✓✓" else " ✓"
                    val age = relTime(message.timestamp)
                    Text(
                        if (message.mine) {
                            "${message.text}  $age$tick"
                        } else if (age.isEmpty()) {
                            message.text
                        } else {
                            "${message.text}  $age"
                        },
                        modifier = bubble,
                    )
                }
            }
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(
                value = draft,
                onValueChange = { draft = it },
                modifier = Modifier.weight(1f),
                placeholder = { Text("Message") },
                singleLine = true,
            )
            Spacer(Modifier.width(8.dp))
            Button(onClick = {
                if (draft.isNotBlank()) {
                    viewModel.sendText(draft)
                    draft = ""
                }
            }) { Text("Send") }
        }
        Text(state.status, color = Color.Gray, fontSize = 11.sp)
    }
}

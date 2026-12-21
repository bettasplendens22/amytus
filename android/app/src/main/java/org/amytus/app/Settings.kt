package org.amytus.app

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

private val Good = Color(0xFF34D399)

/** Digits-only field shared by the PIN screens. */
@Composable
private fun PinField(value: String, onChange: (String) -> Unit, label: String) {
    OutlinedTextField(
        value = value,
        onValueChange = { typed ->
            if (typed.length <= AppLock.MAX_PIN && typed.all { it in '0'..'9' }) onChange(typed)
        },
        label = { Text(label) },
        singleLine = true,
        visualTransformation = PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
    )
}

/** Covers a running session until the PIN is entered (see [AppLock]). */
@Composable
fun PinLockScreen(state: UiState, viewModel: MessengerViewModel) {
    var pin by remember { mutableStateOf("") }

    Column(
        modifier = Modifier.fillMaxSize().padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text("amytus", color = Violet, fontSize = 44.sp)
        Text("locked — the session is still running", color = Color.Gray)
        Spacer(Modifier.height(24.dp))
        PinField(pin, { pin = it }, "PIN")
        Spacer(Modifier.height(12.dp))
        Button(
            enabled = pin.length >= AppLock.MIN_PIN,
            onClick = {
                viewModel.submitPin(pin)
                pin = ""
            },
        ) { Text("Unlock") }
        if (state.lockNotice.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            Text(state.lockNotice, color = Warn)
        }
        Spacer(Modifier.height(24.dp))
        Text(
            "Forgot the PIN? Close the app from the recents screen. That ends " +
                "this session; the storage passphrase opens a new one, and the " +
                "PIN can then be removed in Settings.",
            color = Color.Gray,
            fontSize = 11.sp,
            textAlign = TextAlign.Center,
        )
    }
}

@Composable
fun SettingsScreen(state: UiState, viewModel: MessengerViewModel) {
    BackHandler { viewModel.closeSettings() }

    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                TextButton(onClick = { viewModel.closeSettings() }) { Text("←", fontSize = 20.sp) }
                Text("Settings", fontSize = 18.sp)
            }
        }
        item { BackgroundDeliveryCard(state) }
        item { AppLockCard(state, viewModel) }
        item { BiometricCard(state, viewModel) }
        item { Text(state.status, color = Color.Gray, fontSize = 11.sp) }
    }
}

/**
 * Checklist of the device settings that decide whether messages arrive,
 * and are announced, while the app is in the background.
 */
@Composable
private fun BackgroundDeliveryCard(state: UiState) {
    val context = LocalContext.current
    var runs by remember { mutableIntStateOf(0) }
    // Recomputed when the user comes back from a system settings screen
    // (resumeCount) or taps "Check again" (runs).
    val checks = remember(state.resumeCount, runs) { DeviceChecks.run(context) }

    Card {
        Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Background delivery")
            Text(
                "Messages arrive in the background through a service on this " +
                    "phone — there is no push server. These device settings " +
                    "decide whether that keeps working.",
                color = Color.Gray,
                fontSize = 11.sp,
            )
            for (check in checks) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        if (check.ok) "✓" else "✗",
                        color = if (check.ok) Good else Warn,
                        fontSize = 16.sp,
                        modifier = Modifier.padding(end = 10.dp),
                    )
                    Column(Modifier.weight(1f)) {
                        Text(check.title, fontSize = 14.sp)
                        Text(check.detail, color = Color.Gray, fontSize = 11.sp)
                    }
                    val fix = check.fix
                    if (fix != null) {
                        TextButton(onClick = { fix(context) }) {
                            Text(check.fixLabel ?: "Fix")
                        }
                    }
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(onClick = { runs += 1 }) { Text("Check again") }
                OutlinedButton(onClick = { Notifications.test(context) }) {
                    Text("Test notification")
                }
            }
            Text(
                "The test alert appears in the notification shade. Like real " +
                    "alerts it shows no sender and no content.",
                color = Color.Gray,
                fontSize = 11.sp,
            )
        }
    }
}

private fun graceLabel(seconds: Int): String = when {
    seconds <= 0 -> "immediately"
    seconds < 60 -> "$seconds s"
    else -> "${seconds / 60} min"
}

@Composable
private fun AppLockCard(state: UiState, viewModel: MessengerViewModel) {
    var pin by remember { mutableStateOf("") }
    var again by remember { mutableStateOf("") }

    Card {
        Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("App lock")
            Text(
                "A PIN that covers a running session after the app has been " +
                    "in the background. It is a screen lock, not encryption: " +
                    "the storage passphrase still protects what is stored, and " +
                    "is still what opens the app after it has been closed.",
                color = Color.Gray,
                fontSize = 11.sp,
            )
            if (state.pinEnabled) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Lock after", modifier = Modifier.weight(1f))
                    OutlinedButton(onClick = { viewModel.cycleGrace() }) {
                        Text(graceLabel(state.graceSeconds))
                    }
                }
                OutlinedButton(onClick = { viewModel.removePin() }) { Text("Remove PIN") }
            } else {
                PinField(pin, { pin = it }, "new PIN (${AppLock.MIN_PIN}–${AppLock.MAX_PIN} digits)")
                PinField(again, { again = it }, "repeat PIN")
                Button(
                    enabled = AppLock.isValidPin(pin) && pin == again,
                    onClick = {
                        viewModel.setPin(pin)
                        pin = ""
                        again = ""
                    },
                ) { Text("Set PIN") }
            }
        }
    }
}

@Composable
private fun BiometricCard(state: UiState, viewModel: MessengerViewModel) {
    val context = LocalContext.current
    val available = remember(state.resumeCount) { BiometricUnlock.isAvailable(context) }

    Card {
        Column(Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Biometric unlock")
            Text(
                "Opens the app with the phone's fingerprint or face check " +
                    "instead of typing the storage passphrase. The passphrase " +
                    "is kept on this device, encrypted with a key that the " +
                    "Android Keystore releases only after a biometric match. " +
                    "A convenience trade-off: anyone who passes the phone's " +
                    "biometric check can open the app.",
                color = Color.Gray,
                fontSize = 11.sp,
            )
            when {
                state.biometricEnrolled -> {
                    Text("Enabled on this device.", color = Good, fontSize = 12.sp)
                    OutlinedButton(onClick = { viewModel.forgetBiometrics() }) {
                        Text("Turn off and forget")
                    }
                }
                available -> Text(
                    "Off. To turn it on, tick \"Unlock with biometrics next " +
                        "time\" on the passphrase screen the next time the app starts.",
                    fontSize = 12.sp,
                )
                else -> Text(
                    "Not available: this phone has no strong biometric set up.",
                    fontSize = 12.sp,
                )
            }
        }
    }
}

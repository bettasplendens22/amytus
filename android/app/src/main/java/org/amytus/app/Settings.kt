package org.amytus.app

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp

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
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier.fillMaxWidth(),
    )
}

/** Covers a running session until the PIN is entered (see [AppLock]). */
@Composable
fun PinLockScreen(state: UiState, viewModel: MessengerViewModel) {
    var pin by remember { mutableStateOf("") }

    // Scrollable so the keyboard never hides the button.
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 24.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Spacer(Modifier.height(32.dp))
        LogoMark(80.dp)
        Spacer(Modifier.height(20.dp))
        Text("amytus", style = MaterialTheme.typography.headlineLarge)
        Spacer(Modifier.height(4.dp))
        Caption("locked — the session is still running")
        Spacer(Modifier.height(28.dp))
        PinField(pin, { pin = it }, "PIN")
        Spacer(Modifier.height(16.dp))
        PrimaryButton("Unlock", enabled = pin.length >= AppLock.MIN_PIN) {
            viewModel.submitPin(pin)
            pin = ""
        }
        if (state.lockNotice.isNotEmpty()) {
            Spacer(Modifier.height(10.dp))
            Text(
                state.lockNotice,
                color = Palette.Warn,
                style = MaterialTheme.typography.bodySmall,
                textAlign = TextAlign.Center,
            )
        }
        Spacer(Modifier.height(28.dp))
        Text(
            "Forgot the PIN? Close the app from the recents screen. That ends " +
                "this session; the storage passphrase opens a new one, and the " +
                "PIN can then be removed in Settings.",
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            style = MaterialTheme.typography.bodySmall,
            textAlign = TextAlign.Center,
        )
    }
}

@Composable
fun SettingsScreen(state: UiState, viewModel: MessengerViewModel) {
    BackHandler { viewModel.closeSettings() }

    Column(Modifier.fillMaxSize()) {
        ScreenHeader(title = "Settings", onBack = { viewModel.closeSettings() })
        LazyColumn(
            modifier = Modifier.weight(1f).fillMaxWidth(),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item { ProfilePanel(state, viewModel) }
            item { BackgroundDeliveryPanel(state) }
            item { AppLockPanel(state, viewModel) }
            item { BiometricPanel(state, viewModel) }
            if (state.status.isNotEmpty()) {
                item { Caption(state.status) }
            }
        }
    }
}

@Composable
private fun PanelTitle(text: String) {
    Text(text, style = MaterialTheme.typography.titleMedium)
}

/** Ephemeral vs persistent profile. */
@Composable
private fun ProfilePanel(state: UiState, viewModel: MessengerViewModel) {
    Panel {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f)) {
                PanelTitle("Profile")
                Caption(if (state.persistEnabled) "Persistent" else "Ephemeral")
            }
            Switch(
                checked = state.persistEnabled,
                onCheckedChange = { viewModel.togglePersistence(it) },
            )
        }
        Caption(
            if (state.persistEnabled) {
                "Identity, contacts, sessions and messages are stored encrypted " +
                    "on this device. Your address becomes stable from the next " +
                    "launch. Switching off deletes everything stored."
            } else {
                "Ephemeral mode (default): everything lives in memory and is " +
                    "erased when the app closes. Every launch is a fresh identity."
            },
        )
    }
}

/**
 * Checklist of the device settings that decide whether messages arrive,
 * and are announced, while the app is in the background.
 */
@Composable
private fun BackgroundDeliveryPanel(state: UiState) {
    val context = LocalContext.current
    var runs by remember { mutableIntStateOf(0) }
    // Recomputed when the user comes back from a system settings screen
    // (resumeCount) or taps "Check again" (runs).
    val checks = remember(state.resumeCount, runs) { DeviceChecks.run(context) }

    Panel {
        PanelTitle("Background delivery")
        Caption(
            "Messages arrive in the background through a service on this " +
                "phone — there is no push server. These device settings " +
                "decide whether that keeps working.",
        )
        for (check in checks) {
            Hairline()
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    if (check.ok) "✓" else "✗",
                    color = if (check.ok) Palette.Good else Palette.Warn,
                    style = MaterialTheme.typography.titleMedium,
                )
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text(check.title, style = MaterialTheme.typography.bodyMedium)
                    Caption(check.detail)
                }
                val fix = check.fix
                if (fix != null) {
                    TextButton(onClick = { fix(context) }) {
                        Text(check.fixLabel ?: "Fix")
                    }
                }
            }
        }
        Spacer(Modifier.height(4.dp))
        SecondaryButton("Check again") { runs += 1 }
        SecondaryButton("Test notification") { Notifications.test(context) }
        Caption(
            "The test alert appears in the notification shade. Like real " +
                "alerts it shows no sender and no content.",
        )
    }
}

private fun graceLabel(seconds: Int): String = when {
    seconds <= 0 -> "immediately"
    seconds < 60 -> "$seconds s"
    else -> "${seconds / 60} min"
}

@Composable
private fun AppLockPanel(state: UiState, viewModel: MessengerViewModel) {
    var pin by remember { mutableStateOf("") }
    var again by remember { mutableStateOf("") }

    Panel {
        PanelTitle("App lock")
        Caption(
            "A PIN that covers a running session after the app has been " +
                "in the background. It is a screen lock, not encryption: " +
                "the storage passphrase still protects what is stored, and " +
                "is still what opens the app after it has been closed.",
        )
        if (state.pinEnabled) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    "Lock after",
                    style = MaterialTheme.typography.bodyMedium,
                    modifier = Modifier.weight(1f),
                )
                OutlinedButton(onClick = { viewModel.cycleGrace() }) {
                    Text(graceLabel(state.graceSeconds))
                }
            }
            SecondaryButton("Remove PIN") { viewModel.removePin() }
        } else {
            PinField(pin, { pin = it }, "new PIN (${AppLock.MIN_PIN}–${AppLock.MAX_PIN} digits)")
            PinField(again, { again = it }, "repeat PIN")
            Spacer(Modifier.height(4.dp))
            PrimaryButton("Set PIN", enabled = AppLock.isValidPin(pin) && pin == again) {
                viewModel.setPin(pin)
                pin = ""
                again = ""
            }
        }
    }
}

@Composable
private fun BiometricPanel(state: UiState, viewModel: MessengerViewModel) {
    val context = LocalContext.current
    val available = remember(state.resumeCount) { BiometricUnlock.isAvailable(context) }

    Panel {
        PanelTitle("Biometric unlock")
        Caption(
            "Opens the app with the phone's fingerprint or face check " +
                "instead of typing the storage passphrase. The passphrase " +
                "is kept on this device, encrypted with a key that the " +
                "Android Keystore releases only after a biometric match. " +
                "A convenience trade-off: anyone who passes the phone's " +
                "biometric check can open the app.",
        )
        when {
            state.biometricEnrolled -> {
                Text(
                    "Enabled on this device.",
                    color = Palette.Good,
                    style = MaterialTheme.typography.bodyMedium,
                )
                SecondaryButton("Turn off and forget") { viewModel.forgetBiometrics() }
            }
            available -> Text(
                "Off. To turn it on, tick \"Unlock with biometrics next " +
                    "time\" on the passphrase screen the next time the app starts.",
                style = MaterialTheme.typography.bodyMedium,
            )
            else -> Text(
                "Not available: this phone has no strong biometric set up.",
                style = MaterialTheme.typography.bodyMedium,
            )
        }
    }
}

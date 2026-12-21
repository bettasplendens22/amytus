package org.amytus.app

import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Uri
import android.os.PowerManager
import android.provider.Settings

/** One line of the background-delivery checklist shown in Settings. */
data class DeviceCheck(
    val title: String,
    val ok: Boolean,
    val detail: String,
    /** Label of the button that opens the matching system screen, if any. */
    val fixLabel: String? = null,
    val fix: ((Context) -> Unit)? = null,
)

/**
 * Reads the device settings that decide whether messages keep arriving —
 * and get announced — while the app is in the background. Everything here
 * is a local query or a jump to a system settings screen; nothing leaves
 * the device.
 */
object DeviceChecks {
    private const val PREFS = "ui"
    private const val KEY_BATTERY_PROMPT_DISMISSED = "battery_prompt_dismissed"

    /**
     * Whether the app is exempt from battery optimization. Without the
     * exemption, a phone that has been idle for a long time suspends the
     * app's network access between maintenance windows, foreground service
     * or not.
     */
    fun batteryExempt(context: Context): Boolean =
        runCatching {
            val power = context.getSystemService(PowerManager::class.java)
            power == null || power.isIgnoringBatteryOptimizations(context.packageName)
        }.getOrDefault(true)

    /**
     * Opens the system dialog that grants the exemption; falls back to the
     * list of all apps on devices that do not offer the direct dialog.
     */
    fun requestBatteryExemption(context: Context) {
        val direct = Intent(
            Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
            Uri.parse("package:${context.packageName}"),
        )
        if (runCatching { context.startActivity(direct) }.isFailure) {
            runCatching {
                context.startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
            }
        }
    }

    fun batteryPromptDismissed(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getBoolean(KEY_BATTERY_PROMPT_DISMISSED, false)

    fun dismissBatteryPrompt(context: Context) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit()
            .putBoolean(KEY_BATTERY_PROMPT_DISMISSED, true)
            .apply()
    }

    private fun openNotificationSettings(context: Context) {
        runCatching {
            context.startActivity(
                Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                    .putExtra(Settings.EXTRA_APP_PACKAGE, context.packageName),
            )
        }
    }

    private fun openBackgroundDataSettings(context: Context) {
        runCatching {
            context.startActivity(
                Intent(
                    Settings.ACTION_IGNORE_BACKGROUND_DATA_RESTRICTIONS_SETTINGS,
                    Uri.parse("package:${context.packageName}"),
                ),
            )
        }
    }

    /** Runs every check. Cheap enough to call from the UI thread. */
    fun run(context: Context): List<DeviceCheck> {
        Notifications.ensureChannels(context)
        val manager = context.getSystemService(NotificationManager::class.java)

        val notificationsAllowed = manager?.areNotificationsEnabled() ?: false
        val channel = manager?.getNotificationChannel(Notifications.CHANNEL_MESSAGES)
        val channelOn = channel == null || channel.importance != NotificationManager.IMPORTANCE_NONE
        val exempt = batteryExempt(context)
        val dataRestricted = runCatching {
            context.getSystemService(ConnectivityManager::class.java)?.restrictBackgroundStatus ==
                ConnectivityManager.RESTRICT_BACKGROUND_STATUS_ENABLED
        }.getOrDefault(false)
        val serviceRunning = MessengerService.running

        return listOf(
            DeviceCheck(
                title = "Notifications allowed",
                ok = notificationsAllowed,
                detail = if (notificationsAllowed) {
                    "The app may post notifications."
                } else {
                    "Notifications are turned off for the app. Messages still " +
                        "arrive, but nothing announces them."
                },
                fixLabel = if (notificationsAllowed) null else "Open settings",
                fix = if (notificationsAllowed) null else ::openNotificationSettings,
            ),
            DeviceCheck(
                title = "Message alerts enabled",
                ok = channelOn,
                detail = if (channelOn) {
                    "The \"Messages\" notification category is on."
                } else {
                    "The \"Messages\" notification category is blocked."
                },
                fixLabel = if (channelOn) null else "Open settings",
                fix = if (channelOn) null else ::openNotificationSettings,
            ),
            DeviceCheck(
                title = "Battery optimization",
                ok = exempt,
                detail = if (exempt) {
                    "The app is exempt, so it keeps its connection while the " +
                        "phone is idle."
                } else {
                    "Not exempt: after a long idle period Android pauses the " +
                        "app's network access and messages wait until the phone wakes up."
                },
                fixLabel = if (exempt) null else "Allow",
                fix = if (exempt) null else ::requestBatteryExemption,
            ),
            DeviceCheck(
                title = "Background data",
                ok = !dataRestricted,
                detail = if (dataRestricted) {
                    "Data Saver blocks this app's background data on metered " +
                        "networks."
                } else {
                    "Background data is not restricted."
                },
                fixLabel = if (dataRestricted) "Open settings" else null,
                fix = if (dataRestricted) ::openBackgroundDataSettings else null,
            ),
            DeviceCheck(
                title = "Background service",
                ok = serviceRunning,
                detail = if (serviceRunning) {
                    "Running: the session stays open while the app is in the " +
                        "background."
                } else {
                    "Not running. It starts with the session; if this stays " +
                        "off, reopen the app."
                },
            ),
        )
    }
}

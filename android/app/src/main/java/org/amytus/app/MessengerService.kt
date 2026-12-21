package org.amytus.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.PowerManager

/**
 * Keeps the process — and with it the Rust messenger and its mixnet
 * connection — alive while the app is in the background, so messages keep
 * arriving and can be announced with a local notification. No push service
 * is involved: nothing outside the device learns that a message arrived.
 *
 * The service owns nothing but the foreground status and a partial wake
 * lock; the messenger itself still lives in [MessengerViewModel]. The wake
 * lock is the declared cost of this mode: without it the CPU sleeps with
 * the screen off, the client's timers stop and the connection goes stale.
 *
 * Limits, stated plainly: in deep Doze (device idle, unplugged, screen off
 * for a long time) Android still suspends network access between
 * maintenance windows unless the user exempts the app from battery
 * optimization; messages wait at the gateway meanwhile. Swiping the app
 * away closes the session, exactly like closing it did before.
 */
class MessengerService : Service() {
    private var wakeLock: PowerManager.WakeLock? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        running = true
        Notifications.ensureChannels(this)
        val notification = Notifications.connection(this)
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(
                Notifications.CONNECTION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
            )
        } else {
            startForeground(Notifications.CONNECTION_ID, notification)
        }
        if (wakeLock == null) {
            val power = getSystemService(Context.POWER_SERVICE) as PowerManager
            wakeLock = power.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "amytus:mixnet").apply {
                setReferenceCounted(false)
                acquire()
            }
        }
        // Not sticky: if the system kills the process the messenger (and in
        // ephemeral mode the whole identity) is gone — restarting an empty
        // service would only show a notification that lies.
        return START_NOT_STICKY
    }

    override fun onTaskRemoved(rootIntent: Intent?) {
        // Swiping the app away means closing it. The activity's ViewModel
        // shuts the messenger down; this only drops the foreground status.
        stopSelf()
    }

    override fun onDestroy() {
        running = false
        wakeLock?.let { if (it.isHeld) it.release() }
        wakeLock = null
        super.onDestroy()
    }

    companion object {
        /** Whether the service is up; read by the Settings checklist. */
        @Volatile
        var running: Boolean = false
            private set

        /** Call only while the activity is on screen (Android 12+ rule). */
        fun start(context: Context) {
            runCatching {
                context.startForegroundService(Intent(context, MessengerService::class.java))
            }
        }

        fun stop(context: Context) {
            runCatching {
                context.stopService(Intent(context, MessengerService::class.java))
            }
        }
    }
}

/** Notification plumbing: one ongoing "connected" entry, one message alert. */
object Notifications {
    const val CONNECTION_ID = 1
    private const val MESSAGE_ID = 2
    private const val CHANNEL_CONNECTION = "connection"
    const val CHANNEL_MESSAGES = "messages"

    /** Whether [MainActivity] is on screen (set from its onStart/onStop). */
    @Volatile
    var appVisible: Boolean = false

    fun ensureChannels(context: Context) {
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        manager.createNotificationChannel(
            NotificationChannel(
                CHANNEL_CONNECTION,
                "Connection",
                NotificationManager.IMPORTANCE_LOW,
            ),
        )
        manager.createNotificationChannel(
            NotificationChannel(
                CHANNEL_MESSAGES,
                "Messages",
                NotificationManager.IMPORTANCE_DEFAULT,
            ).apply {
                lockscreenVisibility = Notification.VISIBILITY_SECRET
            },
        )
    }

    private fun openApp(context: Context): PendingIntent {
        val intent = Intent(context, MainActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        return PendingIntent.getActivity(
            context,
            0,
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
    }

    fun connection(context: Context): Notification =
        Notification.Builder(context, CHANNEL_CONNECTION)
            .setSmallIcon(android.R.drawable.stat_notify_sync_noanim)
            .setContentTitle("amytus is connected")
            .setContentText("Receiving messages in the background")
            .setOngoing(true)
            .setContentIntent(openApp(context))
            .build()

    /**
     * Announces an incoming message while the app is not on screen. The
     * text is deliberately generic — no sender, no content — and hidden on
     * the lock screen: a notification is readable by anyone holding the
     * phone.
     */
    fun newMessage(context: Context) {
        if (appVisible) return
        post(context, "New message")
    }

    /** Posts the same alert on demand, so the user can see what it looks like. */
    fun test(context: Context) = post(context, "Test notification")

    private fun post(context: Context, text: String) {
        runCatching {
            ensureChannels(context)
            val notification = Notification.Builder(context, CHANNEL_MESSAGES)
                .setSmallIcon(android.R.drawable.stat_notify_chat)
                .setContentTitle("amytus")
                .setContentText(text)
                .setAutoCancel(true)
                .setVisibility(Notification.VISIBILITY_SECRET)
                .setContentIntent(openApp(context))
                .build()
            context.getSystemService(NotificationManager::class.java)
                ?.notify(MESSAGE_ID, notification)
        }
    }

    fun clearMessages(context: Context) {
        runCatching {
            context.getSystemService(NotificationManager::class.java)?.cancel(MESSAGE_ID)
        }
    }
}

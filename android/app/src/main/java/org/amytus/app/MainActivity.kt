package org.amytus.app

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import java.io.File

class MainActivity : ComponentActivity() {
    private val viewModel: MessengerViewModel by viewModels()

    // Declined is fine: messages still arrive, there is just no alert.
    private val notificationPermission =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Conversations and the contact card stay out of screenshots and
        // the recents-screen thumbnail.
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE,
        )
        RustInit.init(applicationContext)
        if (
            Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        val storageDir = File(filesDir, "amytus").absolutePath
        setContent { App(viewModel, storageDir) }
    }

    override fun onStart() {
        super.onStart()
        Notifications.appVisible = true
        Notifications.clearMessages(this)
        viewModel.onForeground()
    }

    override fun onResume() {
        super.onResume()
        // The user may be coming back from a system settings screen.
        viewModel.onResume()
    }

    override fun onStop() {
        Notifications.appVisible = false
        // A rotation is not "leaving the app": it must not start the
        // app-lock grace period.
        if (!isChangingConfigurations) viewModel.onBackground()
        super.onStop()
    }
}

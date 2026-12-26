package com.homesnitch.app.vpn

import android.app.NotificationManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.homesnitch.app.HomeSnitchApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

class AlertActionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val pending = goAsync()
        val app = context.applicationContext as? HomeSnitchApp
        val deviceId = intent.getStringExtra(EXTRA_DEVICE_ID).orEmpty()
        val notifId = intent.getIntExtra(EXTRA_NOTIF_ID, 0)
        if (app != null && intent.action == ACTION_QUARANTINE && deviceId.isNotBlank()) {
            CoroutineScope(Dispatchers.IO).launch {
                runCatching { app.api.patchDevicePolicy(deviceId, quarantined = true) }
                if (notifId != 0) {
                    context.getSystemService(NotificationManager::class.java)?.cancel(notifId)
                }
                pending.finish()
            }
        } else {
            pending.finish()
        }
    }

    companion object {
        const val ACTION_QUARANTINE = "com.homesnitch.app.ACTION_QUARANTINE"
        const val EXTRA_DEVICE_ID = "device_id"
        const val EXTRA_NOTIF_ID = "notif_id"
    }
}

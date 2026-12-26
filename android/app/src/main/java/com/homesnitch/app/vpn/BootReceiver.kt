package com.homesnitch.app.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import com.homesnitch.app.HomeSnitchApp

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val app = context.applicationContext as? HomeSnitchApp ?: return
        if (app.prefs.shieldDesiredOn && VpnService.prepare(context) == null) {
            LocalDnsVpnService.start(context)
        }
    }
}

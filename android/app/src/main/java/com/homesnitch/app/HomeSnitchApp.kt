package com.homesnitch.app

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.os.Build
import com.homesnitch.app.data.ApiClient
import com.homesnitch.app.data.SecurePrefs
import com.homesnitch.app.vpn.BlocklistStore

class HomeSnitchApp : Application() {
    lateinit var prefs: SecurePrefs
        private set
    lateinit var blocklist: BlocklistStore
        private set
    lateinit var api: ApiClient
        private set

    override fun onCreate() {
        super.onCreate()
        prefs = SecurePrefs(this)
        blocklist = BlocklistStore(this)
        blocklist.loadInitial()
        api = ApiClient(this, prefs)
        createNotificationChannels()
    }

    private fun createNotificationChannels() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val shield = NotificationChannel(
            CHANNEL_SHIELD,
            "Local DNS Shield",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "Persistent status for the no-root local DNS firewall"
            setShowBadge(false)
        }
        val alerts = NotificationChannel(
            CHANNEL_ALERTS,
            "Network Security Alerts",
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            description = "Critical lateral scans, upload spikes, and DNS bypass warnings"
        }
        nm.createNotificationChannel(shield)
        nm.createNotificationChannel(alerts)
    }

    companion object {
        const val CHANNEL_SHIELD = "homesnitch_shield"
        const val CHANNEL_ALERTS = "homesnitch_alerts"
    }
}

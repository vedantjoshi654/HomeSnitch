package com.homesnitch.app.vpn

import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.annotation.RequiresApi
import com.homesnitch.app.HomeSnitchApp

@RequiresApi(Build.VERSION_CODES.N)
class ShieldTileService : TileService() {

    override fun onStartListening() {
        super.onStartListening()
        syncTile()
    }

    override fun onClick() {
        super.onClick()
        val running = LocalDnsVpnService.statsFlow.value.running
        if (running) {
            (application as HomeSnitchApp).prefs.shieldDesiredOn = false
            LocalDnsVpnService.stop(this)
        } else {
            val prep = VpnService.prepare(this)
            if (prep == null) {
                LocalDnsVpnService.start(this)
            } else {
                prep.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
                startActivityAndCollapse(prep)
            }
        }
        syncTile()
    }

    private fun syncTile() {
        val tile = qsTile ?: return
        val st = LocalDnsVpnService.statsFlow.value
        tile.state = if (st.running) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = if (st.running) "${st.blockedQueries} blocked" else "Paused"
        }
        tile.updateTile()
    }
}

package com.homesnitch.app.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Dns
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.Speed
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.homesnitch.app.data.DeviceSummary
import com.homesnitch.app.data.TrafficTick
import kotlin.math.max

@Composable
fun DashboardScreen(
    state: AppUiState,
    onToggleLocalShield: (Boolean) -> Unit,
    onLocalBypass15m: () -> Unit,
    onClearLocalBypass: () -> Unit,
    onRefresh: () -> Unit,
    onOpenPairing: () -> Unit,
    onOpenDevice: (DeviceSummary) -> Unit,
    onToggleQuarantine: (DeviceSummary) -> Unit,
) {
    val nowSec = System.currentTimeMillis() / 1000L
    val localBypassRemainingMin = ((state.localShield.bypassUntilSec - nowSec) / 60L).coerceAtLeast(0L)
    val localBypassActive = state.localShield.bypassUntilSec > nowSec

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(HsColors.BgDark),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = HsColors.SurfaceDark),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, HsColors.BorderDark, RoundedCornerShape(16.dp)),
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Box(
                                modifier = Modifier
                                    .size(10.dp)
                                    .clip(CircleShape)
                                    .background(
                                        when {
                                            !state.pairing.isConfigured -> HsColors.Amber
                                            state.wsStatus == "connected" -> HsColors.Emerald
                                            else -> HsColors.Cyan
                                        },
                                    ),
                            )
                            Spacer(Modifier.width(8.dp))
                            Column {
                                Text(
                                    text = if (state.pairing.isConfigured) {
                                        "Box Link · ${state.routeLabel.uppercase()}"
                                    } else {
                                        "Standalone Mobile Shield"
                                    },
                                    color = HsColors.TextPrimary,
                                    fontWeight = FontWeight.SemiBold,
                                    fontSize = 15.sp,
                                )
                                Text(
                                    text = state.overview?.let {
                                        val mode = it.datapathMode.ifBlank { if (it.ebpfActive) "eBPF Active" else "Observer" }
                                        "${it.iface} · $mode · WebSocket ${state.wsStatus}"
                                    } ?: "Pair via QR in Settings or use On-Device DNS Shield below",
                                    color = HsColors.TextMuted,
                                    fontSize = 12.sp,
                                )
                            }
                        }
                        Row {
                            IconButton(onClick = onRefresh) {
                                Icon(Icons.Outlined.Refresh, contentDescription = "Refresh", tint = HsColors.TextMuted)
                            }
                            IconButton(onClick = onOpenPairing) {
                                Icon(Icons.Outlined.QrCodeScanner, contentDescription = "Pair", tint = HsColors.Cyan)
                            }
                        }
                    }
                }
            }
        }

        // On-Device No-Root VPN DNS Shield Card
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = HsColors.SurfaceDark),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(
                        1.dp,
                        if (state.localShield.running) HsColors.Emerald.copy(alpha = 0.6f) else HsColors.BorderDark,
                        RoundedCornerShape(16.dp),
                    ),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                Icons.Outlined.Shield,
                                contentDescription = null,
                                tint = if (state.localShield.running) HsColors.Emerald else HsColors.TextMuted,
                                modifier = Modifier.size(26.dp),
                            )
                            Spacer(Modifier.width(10.dp))
                            Column {
                                Text(
                                    "On-Device DNS Shield",
                                    color = HsColors.TextPrimary,
                                    fontWeight = FontWeight.SemiBold,
                                    fontSize = 15.sp,
                                )
                                Text(
                                    "${state.localShield.ruleCount} rules · ${state.localShield.upstreamMode}",
                                    color = HsColors.TextMuted,
                                    fontSize = 12.sp,
                                )
                            }
                        }
                        Switch(
                            checked = state.localShield.running,
                            onCheckedChange = onToggleLocalShield,
                            colors = SwitchDefaults.colors(
                                checkedThumbColor = Color.White,
                                checkedTrackColor = HsColors.Emerald,
                            ),
                        )
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        MiniStat("Blocked", state.localShield.blockedQueries.toString(), HsColors.Rose)
                        MiniStat("Total", state.localShield.totalQueries.toString(), HsColors.TextPrimary)
                        MiniStat("Cached", state.localShield.cachedQueries.toString(), HsColors.Cyan)
                    }

                    if (state.localShield.running) {
                        if (localBypassActive) {
                            OutlinedButton(
                                onClick = onClearLocalBypass,
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(
                                    "Local Bypass Active (${localBypassRemainingMin + 1}m left) · Tap to Resume Blocking",
                                    color = HsColors.Amber,
                                    fontSize = 12.sp,
                                )
                            }
                        } else {
                            Button(
                                onClick = onLocalBypass15m,
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = HsColors.Amber.copy(alpha = 0.16f),
                                    contentColor = HsColors.Amber,
                                ),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text("Something Broke? (15-min Local Bypass)", fontSize = 12.sp)
                            }
                        }
                    }
                }
            }
        }

        // Daemon Overview Cards
        val ov = state.overview
        if (ov != null) {
            item {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        MetricTile(
                            title = "Active Devices",
                            value = "${ov.activeDevices}/${ov.totalDevices}",
                            accent = HsColors.Emerald,
                            modifier = Modifier.weight(1f),
                        )
                        MetricTile(
                            title = "DNS Blocked (24h)",
                            value = "${ov.blockedQueries24h}",
                            subtitle = "of ${ov.totalQueries24h} queries",
                            accent = HsColors.Cyan,
                            modifier = Modifier.weight(1f),
                        )
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        MetricTile(
                            title = "LAN Traffic (24h)",
                            value = formatBytes(ov.bytesOut24h + ov.bytesIn24h),
                            subtitle = "Saved ~${formatBytes(ov.bytesSavedEstimate24h)}",
                            accent = HsColors.TextPrimary,
                            modifier = Modifier.weight(1f),
                        )
                        MetricTile(
                            title = "Unread Alerts",
                            value = "${ov.unreadAlerts}",
                            subtitle = ov.hostIp.ifBlank { ov.dnsAddr },
                            accent = if (ov.unreadAlerts > 0) HsColors.Rose else HsColors.Emerald,
                            modifier = Modifier.weight(1f),
                        )
                    }
                }
            }

            // Live Throughput Sparkline (Real 5s ticks only)
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = HsColors.SurfaceDark),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .border(1.dp, HsColors.BorderDark, RoundedCornerShape(16.dp)),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        val latest = state.ticks.lastOrNull()
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Outlined.Speed, contentDescription = null, tint = HsColors.Cyan, modifier = Modifier.size(18.dp))
                                Spacer(Modifier.width(6.dp))
                                Text("Live LAN Throughput", color = HsColors.TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                            }
                            Text(
                                text = latest?.let { "↓ ${formatRate(it.bytesInPerSec)}  ↑ ${formatRate(it.bytesOutPerSec)}" }
                                    ?: "Listening…",
                                color = HsColors.TextMuted,
                                fontSize = 11.sp,
                            )
                        }
                        if (state.ticks.size < 2) {
                            Box(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(72.dp)
                                    .clip(RoundedCornerShape(10.dp))
                                    .background(HsColors.SurfaceAlt),
                                contentAlignment = Alignment.Center,
                            ) {
                                Text(
                                    "Waiting for real 5-second kernel/WFP traffic ticks…",
                                    color = HsColors.TextMuted,
                                    fontSize = 12.sp,
                                )
                            }
                        } else {
                            LiveThroughputCanvas(
                                ticks = state.ticks,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(84.dp),
                            )
                        }
                    }
                }
            }

            // Recent / High-Activity Devices preview
            if (state.devices.isNotEmpty()) {
                item {
                    Text(
                        "Household Devices (${state.devices.size})",
                        color = HsColors.TextPrimary,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 15.sp,
                    )
                }
                val top = state.devices.sortedByDescending { it.isQuarantined || it.policyClass == "D" }.take(6)
                items(top.size, key = { top[it].id }) { idx ->
                    val dev = top[idx]
                    CompactDeviceRow(
                        dev = dev,
                        onClick = { onOpenDevice(dev) },
                        onToggleQuarantine = { onToggleQuarantine(dev) },
                    )
                }
            }
        } else if (!state.pairing.isConfigured) {
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = HsColors.SurfaceAlt),
                    shape = RoundedCornerShape(16.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .border(1.dp, HsColors.BorderDark, RoundedCornerShape(16.dp)),
                ) {
                    Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Outlined.Dns, contentDescription = null, tint = HsColors.Cyan)
                            Spacer(Modifier.width(8.dp))
                            Text("Pair Your Home Box", color = HsColors.TextPrimary, fontWeight = FontWeight.SemiBold)
                        }
                        Text(
                            "Scan the QR code in HomeSnitch Settings on your Linux or Windows host to control household devices over Wi-Fi or Tailscale.",
                            color = HsColors.TextMuted,
                            fontSize = 13.sp,
                        )
                        Button(onClick = onOpenPairing) {
                            Text("Pair via QR / Manual")
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun MiniStat(label: String, value: String, color: Color) {
    Column {
        Text(value, color = color, fontWeight = FontWeight.Bold, fontSize = 16.sp)
        Text(label, color = HsColors.TextMuted, fontSize = 11.sp)
    }
}

@Composable
private fun MetricTile(
    title: String,
    value: String,
    accent: Color,
    modifier: Modifier = Modifier,
    subtitle: String = "",
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = HsColors.SurfaceDark),
        shape = RoundedCornerShape(14.dp),
        modifier = modifier.border(1.dp, HsColors.BorderDark, RoundedCornerShape(14.dp)),
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(title, color = HsColors.TextMuted, fontSize = 11.sp)
            Text(value, color = accent, fontWeight = FontWeight.Bold, fontSize = 19.sp)
            if (subtitle.isNotBlank()) {
                Text(subtitle, color = HsColors.TextMuted, fontSize = 11.sp)
            }
        }
    }
}

@Composable
private fun LiveThroughputCanvas(ticks: List<TrafficTick>, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier) {
        if (ticks.size < 2) return@Canvas
        val maxVal = max(
            1024L,
            ticks.maxOf { max(it.bytesInPerSec, it.bytesOutPerSec) },
        ).toFloat()
        val w = size.width
        val h = size.height
        val stepX = w / (ticks.size - 1).toFloat()

        // Horizontal grid line
        drawLine(
            color = HsColors.BorderDark,
            start = Offset(0f, h * 0.5f),
            end = Offset(w, h * 0.5f),
            strokeWidth = 1.dp.toPx(),
        )

        fun buildSeriesPath(extractor: (TrafficTick) -> Long): Path {
            val path = Path()
            ticks.forEachIndexed { idx, t ->
                val x = idx * stepX
                val y = h - ((extractor(t).toFloat() / maxVal).coerceIn(0f, 1f) * (h - 6.dp.toPx())) - 3.dp.toPx()
                if (idx == 0) path.moveTo(x, y) else path.lineTo(x, y)
            }
            return path
        }

        drawPath(
            path = buildSeriesPath { it.bytesInPerSec },
            color = HsColors.Cyan,
            style = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round),
        )
        drawPath(
            path = buildSeriesPath { it.bytesOutPerSec },
            color = HsColors.Amber,
            style = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round),
        )
    }
}

@Composable
private fun CompactDeviceRow(
    dev: DeviceSummary,
    onClick: () -> Unit,
    onToggleQuarantine: () -> Unit,
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = HsColors.SurfaceDark),
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, HsColors.BorderDark, RoundedCornerShape(14.dp))
            .clickable(onClick = onClick),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(12.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(6.dp))
                            .background(classBadgeColor(dev.policyClass).copy(alpha = 0.2f))
                            .padding(horizontal = 6.dp, vertical = 2.dp),
                    ) {
                        Text(
                            dev.policyClass,
                            color = classBadgeColor(dev.policyClass),
                            fontWeight = FontWeight.Bold,
                            fontSize = 11.sp,
                        )
                    }
                    Text(
                        dev.displayName,
                        color = HsColors.TextPrimary,
                        fontWeight = FontWeight.Medium,
                        fontSize = 14.sp,
                    )
                }
                Text(
                    "${dev.currentIp} · ${dev.blockedDns24h} blocked · ${formatBytes(dev.bytesOut24h + dev.bytesIn24h)}",
                    color = HsColors.TextMuted,
                    fontSize = 11.sp,
                )
            }
            OutlinedButton(
                onClick = onToggleQuarantine,
                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
            ) {
                Text(
                    if (dev.isQuarantined) "Restore" else "Pause",
                    color = if (dev.isQuarantined) HsColors.Emerald else HsColors.Rose,
                    fontSize = 12.sp,
                )
            }
        }
    }
}

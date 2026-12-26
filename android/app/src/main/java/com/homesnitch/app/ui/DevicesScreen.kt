package com.homesnitch.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.homesnitch.app.data.DeviceSummary

@Composable
fun DevicesScreen(
    devices: List<DeviceSummary>,
    paired: Boolean,
    onSelectDevice: (DeviceSummary) -> Unit,
    onToggleQuarantine: (DeviceSummary) -> Unit,
    onToggleLanOnly: (DeviceSummary) -> Unit,
    onOpenPairing: () -> Unit,
) {
    var query by remember { mutableStateOf("") }
    var classFilter by remember { mutableStateOf("ALL") }

    val filtered = remember(devices, query, classFilter) {
        val q = query.trim().lowercase()
        devices.filter { d ->
            val clsOk = classFilter == "ALL" || d.policyClass == classFilter
            val qOk = q.isEmpty() ||
                d.displayName.lowercase().contains(q) ||
                d.currentIp.contains(q) ||
                d.primaryMac.lowercase().contains(q) ||
                d.vendor.lowercase().contains(q) ||
                d.deviceType.lowercase().contains(q)
            clsOk && qOk
        }.sortedWith(compareBy<DeviceSummary> { it.policyClass }.thenByDescending { it.lastSeen })
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(HsColors.BgDark)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        OutlinedTextField(
            value = query,
            onValueChange = { query = it },
            placeholder = { Text("Search name, IP, MAC, or vendor", fontSize = 13.sp) },
            leadingIcon = { Icon(Icons.Outlined.Search, contentDescription = null) },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            listOf("ALL" to "All (${devices.size})", "A" to "Class A", "B" to "Class B", "C" to "Class C", "D" to "Class D")
                .forEach { (key, label) ->
                    FilterChip(
                        selected = classFilter == key,
                        onClick = { classFilter = key },
                        label = { Text(label, fontSize = 12.sp) },
                    )
                }
        }

        if (!paired) {
            Card(
                colors = CardDefaults.cardColors(containerColor = HsColors.SurfaceDark),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, HsColors.BorderDark, RoundedCornerShape(14.dp)),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("No Home Box Paired", color = HsColors.TextPrimary, fontWeight = FontWeight.SemiBold)
                    Text(
                        "Pair your phone in the Pair tab to view and quarantine devices on your home LAN.",
                        color = HsColors.TextMuted,
                        fontSize = 13.sp,
                    )
                    OutlinedButton(onClick = onOpenPairing) {
                        Text("Open Pairing")
                    }
                }
            }
        } else if (filtered.isEmpty()) {
            Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Text("No matching devices discovered yet.", color = HsColors.TextMuted, fontSize = 14.sp)
            }
        } else {
            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(10.dp),
                contentPadding = PaddingValues(bottom = 24.dp),
            ) {
                items(filtered, key = { it.id }) { dev ->
                    DeviceCard(
                        dev = dev,
                        onOpen = { onSelectDevice(dev) },
                        onToggleQuarantine = { onToggleQuarantine(dev) },
                        onToggleLanOnly = { onToggleLanOnly(dev) },
                    )
                }
            }
        }
    }
}

@Composable
private fun DeviceCard(
    dev: DeviceSummary,
    onOpen: () -> Unit,
    onToggleQuarantine: () -> Unit,
    onToggleLanOnly: () -> Unit,
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = HsColors.SurfaceDark),
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, HsColors.BorderDark, RoundedCornerShape(14.dp))
            .clickable(onClick = onOpen),
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(6.dp))
                                .background(classBadgeColor(dev.policyClass).copy(alpha = 0.2f))
                                .padding(horizontal = 7.dp, vertical = 2.dp),
                        ) {
                            Text(
                                dev.policyClass,
                                color = classBadgeColor(dev.policyClass),
                                fontWeight = FontWeight.Bold,
                                fontSize = 11.sp,
                            )
                        }
                        Spacer(Modifier.width(8.dp))
                        Text(
                            dev.displayName,
                            color = HsColors.TextPrimary,
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 15.sp,
                        )
                    }
                    Text(
                        "${dev.currentIp} · ${dev.primaryMac} · ${dev.vendor}",
                        color = HsColors.TextMuted,
                        fontSize = 11.sp,
                    )
                }
                Text(
                    formatRelativeSec(dev.lastSeen),
                    color = HsColors.TextMuted,
                    fontSize = 11.sp,
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    "↑ ${formatBytes(dev.bytesOut24h)}  ↓ ${formatBytes(dev.bytesIn24h)}  ·  ${dev.blockedDns24h} blocked",
                    color = HsColors.TextMuted,
                    fontSize = 12.sp,
                )
                if (dev.activeBypass) {
                    Text(
                        "Bypass ${dev.bypassRemainingS / 60}m",
                        color = HsColors.Amber,
                        fontWeight = FontWeight.SemiBold,
                        fontSize = 11.sp,
                    )
                }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = onToggleQuarantine,
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                ) {
                    Text(
                        if (dev.isQuarantined) "Quarantined (Restore)" else "Pause",
                        color = if (dev.isQuarantined) HsColors.Rose else HsColors.TextPrimary,
                        fontSize = 12.sp,
                    )
                }
                OutlinedButton(
                    onClick = onToggleLanOnly,
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                ) {
                    Text(
                        if (dev.isLanOnly) "Local-Only ON" else "Local-Only",
                        color = if (dev.isLanOnly) HsColors.Amber else HsColors.TextMuted,
                        fontSize = 12.sp,
                    )
                }
            }
        }
    }
}

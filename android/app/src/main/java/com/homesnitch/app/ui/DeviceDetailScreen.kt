package com.homesnitch.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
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
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import com.homesnitch.app.data.DeviceDetail
import com.homesnitch.app.data.DeviceSummary

@Composable
fun DeviceDetailScreen(
    detail: DeviceDetail,
    onBack: () -> Unit,
    onToggleQuarantine: (DeviceSummary) -> Unit,
    onToggleLanOnly: (DeviceSummary) -> Unit,
    onToggleBlockTelemetry: (DeviceSummary) -> Unit,
    onSetPolicyClass: (String, String) -> Unit,
    onRename: (String, String) -> Unit,
    onStartBypass: (String) -> Unit,
    onClearBypass: (String) -> Unit,
    onAddOverride: (String, String, String) -> Unit,
    onRemoveOverride: (String, String) -> Unit,
) {
    val dev = detail.device
    var showRenameDialog by remember { mutableStateOf(false) }
    var renameDraft by remember(dev.id) { mutableStateOf(dev.customName.ifBlank { dev.displayName }) }
    var overrideDomain by remember { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(HsColors.BgDark),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(HsColors.SurfaceDark)
                .padding(horizontal = 8.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.weight(1f)) {
                IconButton(onClick = onBack) {
                    Icon(Icons.AutoMirrored.Outlined.ArrowBack, contentDescription = "Back", tint = HsColors.TextPrimary)
                }
                Column {
                    Text(dev.displayName, color = HsColors.TextPrimary, fontWeight = FontWeight.Bold, fontSize = 17.sp)
                    Text("${dev.currentIp} · ${dev.primaryMac} · ${dev.vendor}", color = HsColors.TextMuted, fontSize = 11.sp)
                }
            }
            TextButton(onClick = { showRenameDialog = true }) {
                Text("Rename", color = HsColors.Cyan)
            }
        }

        LazyColumn(
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            // Plain-English Summary
            if (detail.plainSummary.isNotBlank()) {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = HsColors.SurfaceAlt),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .border(1.dp, HsColors.BorderDark, RoundedCornerShape(14.dp)),
                    ) {
                        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            Text("Activity Summary", color = HsColors.Cyan, fontWeight = FontWeight.SemiBold, fontSize = 12.sp)
                            Text(detail.plainSummary, color = HsColors.TextPrimary, fontSize = 14.sp)
                            Text(
                                "Blocked today: ${detail.blockedToday} / ${detail.totalToday} queries · Associated MACs: ${detail.macs.size.coerceAtLeast(1)}",
                                color = HsColors.TextMuted,
                                fontSize = 11.sp,
                            )
                        }
                    }
                }
            }

            // Policy Toggles + Something Broke Bypass
            item {
                Card(
                    colors = CardDefaults.cardColors(containerColor = HsColors.SurfaceDark),
                    shape = RoundedCornerShape(14.dp),
                    modifier = Modifier
                        .fillMaxWidth()
                        .border(1.dp, HsColors.BorderDark, RoundedCornerShape(14.dp)),
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Text("Policy Controls", color = HsColors.TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)

                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf("A", "B", "C", "D").forEach { cls ->
                                FilterChip(
                                    selected = dev.policyClass == cls,
                                    onClick = { onSetPolicyClass(dev.id, cls) },
                                    label = { Text("Class $cls", fontSize = 12.sp) },
                                )
                            }
                        }

                        ToggleLine("Pause Internet (Quarantine)", dev.isQuarantined) { onToggleQuarantine(dev) }
                        ToggleLine("Local-Only (Camera Lockdown)", dev.isLanOnly) { onToggleLanOnly(dev) }
                        ToggleLine("Block Ads & Trackers", dev.blockTelemetry) { onToggleBlockTelemetry(dev) }

                        if (dev.activeBypass) {
                            OutlinedButton(
                                onClick = { onClearBypass(dev.id) },
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text("Bypass Active (${dev.bypassRemainingS / 60}m left) · End Now", color = HsColors.Amber)
                            }
                        } else {
                            Button(
                                onClick = { onStartBypass(dev.id) },
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = HsColors.Amber.copy(alpha = 0.2f),
                                    contentColor = HsColors.Amber,
                                ),
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text("Something Broke? (15-min Bypass)")
                            }
                        }
                    }
                }
            }

            // Bypass Unblocked Domains (One-Tap Allowlist)
            if (detail.bypassDomains.isNotEmpty()) {
                item {
                    Text("Unblocked During Bypass", color = HsColors.Amber, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                }
                items(detail.bypassDomains, key = { it.domain }) { bp ->
                    Card(
                        colors = CardDefaults.cardColors(containerColor = HsColors.SurfaceDark),
                        modifier = Modifier
                            .fillMaxWidth()
                            .border(1.dp, HsColors.Amber.copy(alpha = 0.4f), RoundedCornerShape(12.dp)),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(12.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(bp.domain, color = HsColors.TextPrimary, fontWeight = FontWeight.Medium, fontSize = 13.sp)
                                Text("${bp.category} · ${bp.count}x bypassed", color = HsColors.TextMuted, fontSize = 11.sp)
                            }
                            if (bp.alwaysAllow) {
                                Text("Allowed", color = HsColors.Emerald, fontSize = 12.sp)
                            } else {
                                OutlinedButton(onClick = { onAddOverride(dev.id, bp.domain, "allow") }) {
                                    Text("Always Allow", color = HsColors.Emerald, fontSize = 12.sp)
                                }
                            }
                        }
                    }
                }
            }

            // Top Destinations with GeoIP/ASN/Domain Hint
            item {
                Text("Top External Destinations", color = HsColors.TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
            }
            if (detail.topDestinations.isEmpty()) {
                item {
                    Text("No outbound flow statistics recorded yet for this device.", color = HsColors.TextMuted, fontSize = 12.sp)
                }
            } else {
                items(detail.topDestinations.take(15), key = { "${it.dstIp}:${it.dstPort}:${it.proto}" }) { dest ->
                    Card(
                        colors = CardDefaults.cardColors(containerColor = HsColors.SurfaceDark),
                        modifier = Modifier
                            .fillMaxWidth()
                            .border(1.dp, HsColors.BorderDark, RoundedCornerShape(12.dp)),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(12.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = if (dest.domain.isNotBlank()) "${dest.domain} (${dest.dstIp}:${dest.dstPort})"
                                    else "${dest.dstIp}:${dest.dstPort}",
                                    color = HsColors.TextPrimary,
                                    fontWeight = FontWeight.Medium,
                                    fontSize = 13.sp,
                                )
                                Text(
                                    "${dest.proto} · ${dest.asnOrg.ifBlank { "ASN Unknown" }} (${dest.countryCode.ifBlank { "--" }})",
                                    color = HsColors.TextMuted,
                                    fontSize = 11.sp,
                                )
                            }
                            Column(horizontalAlignment = Alignment.End) {
                                Text("↑ ${formatBytes(dest.bytesOut)}", color = HsColors.Amber, fontSize = 11.sp)
                                Text("↓ ${formatBytes(dest.bytesIn)}", color = HsColors.Cyan, fontSize = 11.sp)
                            }
                        }
                    }
                }
            }

            // Per-device Domain Overrides
            item {
                Text("Device Domain Overrides", color = HsColors.TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                Spacer(Modifier.width(4.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = overrideDomain,
                        onValueChange = { overrideDomain = it },
                        placeholder = { Text("example.com", fontSize = 12.sp) },
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    OutlinedButton(onClick = {
                        onAddOverride(dev.id, overrideDomain, "allow")
                        overrideDomain = ""
                    }) { Text("Allow", color = HsColors.Emerald, fontSize = 12.sp) }
                    OutlinedButton(onClick = {
                        onAddOverride(dev.id, overrideDomain, "block")
                        overrideDomain = ""
                    }) { Text("Block", color = HsColors.Rose, fontSize = 12.sp) }
                }
            }

            items(detail.overrides, key = { it.domain }) { ov ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(HsColors.SurfaceDark)
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("${ov.domain} (${ov.action})", color = HsColors.TextPrimary, fontSize = 13.sp)
                    IconButton(onClick = { onRemoveOverride(dev.id, ov.domain) }) {
                        Icon(Icons.Outlined.Delete, contentDescription = "Delete", tint = HsColors.TextMuted)
                    }
                }
            }

            // Recent DNS Queries
            item {
                Text("Recent DNS Queries", color = HsColors.TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
            }
            items(detail.recentDns.take(25)) { log ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(HsColors.SurfaceDark)
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(log.domain, color = HsColors.TextPrimary, fontSize = 12.sp)
                        Text("${log.qtype} · ${log.category} · ${formatRelativeSec(log.ts)}", color = HsColors.TextMuted, fontSize = 10.sp)
                    }
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(6.dp))
                            .background(
                                when (log.action) {
                                    "blocked" -> HsColors.Rose.copy(alpha = 0.2f)
                                    "bypassed" -> HsColors.Amber.copy(alpha = 0.2f)
                                    else -> HsColors.Emerald.copy(alpha = 0.16f)
                                },
                            )
                            .padding(horizontal = 8.dp, vertical = 3.dp),
                    ) {
                        Text(
                            log.action,
                            color = when (log.action) {
                                "blocked" -> HsColors.Rose
                                "bypassed" -> HsColors.Amber
                                else -> HsColors.Emerald
                            },
                            fontSize = 11.sp,
                        )
                    }
                }
            }
        }
    }

    if (showRenameDialog) {
        AlertDialog(
            onDismissRequest = { showRenameDialog = false },
            title = { Text("Rename Device") },
            text = {
                OutlinedTextField(
                    value = renameDraft,
                    onValueChange = { renameDraft = it },
                    label = { Text("Custom Name") },
                    singleLine = true,
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    onRename(dev.id, renameDraft)
                    showRenameDialog = false
                }) { Text("Save") }
            },
            dismissButton = {
                TextButton(onClick = { showRenameDialog = false }) { Text("Cancel") }
            },
        )
    }
}

@Composable
private fun ToggleLine(label: String, checked: Boolean, onToggle: () -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(label, color = HsColors.TextPrimary, fontSize = 14.sp)
        Switch(checked = checked, onCheckedChange = { onToggle() })
    }
}

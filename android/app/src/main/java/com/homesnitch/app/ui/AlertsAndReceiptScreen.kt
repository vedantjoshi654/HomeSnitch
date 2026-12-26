package com.homesnitch.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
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
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.homesnitch.app.data.AlertItem

@Composable
fun AlertsAndReceiptScreen(
    state: AppUiState,
    onMarkRead: (Long) -> Unit,
    onMarkAllRead: () -> Unit,
    onQuarantine: (AlertItem) -> Unit,
    onTrust: (AlertItem) -> Unit,
    onMerge: (AlertItem) -> Unit,
    onTogglePlaybook: (String, Boolean) -> Unit,
    onCreateSchedule: (String, String, String, String, String, String) -> Unit,
    onDeleteSchedule: (String) -> Unit,
) {
    var section by remember { mutableIntStateOf(0) } // 0 = Alerts, 1 = Receipt, 2 = Schedules
    var unreadOnly by remember { mutableStateOf(false) }
    var showNewSchedule by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(HsColors.BgDark)
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(selected = section == 0, onClick = { section = 0 }, label = { Text("Alerts (${state.alerts.size})") })
            FilterChip(selected = section == 1, onClick = { section = 1 }, label = { Text("Receipt") })
            FilterChip(selected = section == 2, onClick = { section = 2 }, label = { Text("Schedules") })
        }

        when (section) {
            0 -> {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    FilterChip(selected = unreadOnly, onClick = { unreadOnly = !unreadOnly }, label = { Text("Unread Only", fontSize = 12.sp) })
                    TextButton(onClick = onMarkAllRead) { Text("Mark All Read", color = HsColors.Cyan, fontSize = 12.sp) }
                }
                val visible = state.alerts.filter { !unreadOnly || !it.isRead }
                if (visible.isEmpty()) {
                    Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                        Text("No alerts to review.", color = HsColors.TextMuted, fontSize = 14.sp)
                    }
                } else {
                    LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        items(visible, key = { it.id }) { al ->
                            val sevColor = when (al.severity) {
                                "critical" -> HsColors.Rose
                                "warning" -> HsColors.Amber
                                else -> HsColors.Cyan
                            }
                            Card(
                                colors = CardDefaults.cardColors(containerColor = HsColors.SurfaceDark),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .border(1.dp, if (al.isRead) HsColors.BorderDark else sevColor.copy(alpha = 0.55f), RoundedCornerShape(14.dp)),
                            ) {
                                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        Text(
                                            "${al.severity.uppercase()} · ${al.title}",
                                            color = sevColor,
                                            fontWeight = FontWeight.SemiBold,
                                            fontSize = 13.sp,
                                            modifier = Modifier.weight(1f),
                                        )
                                        Text(formatRelativeSec(al.ts), color = HsColors.TextMuted, fontSize = 11.sp)
                                    }
                                    Text(al.plainMessage, color = HsColors.TextPrimary, fontSize = 13.sp)
                                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                        if (al.deviceId.isNotBlank()) {
                                            OutlinedButton(
                                                onClick = { onQuarantine(al) },
                                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                            ) { Text("Quarantine", color = HsColors.Rose, fontSize = 11.sp) }
                                            OutlinedButton(
                                                onClick = { onTrust(al) },
                                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                            ) { Text("Trust (A)", color = HsColors.Emerald, fontSize = 11.sp) }
                                        }
                                        if (al.primaryDeviceId.isNotBlank() && al.deviceId.isNotBlank()) {
                                            OutlinedButton(
                                                onClick = { onMerge(al) },
                                                contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp),
                                            ) { Text("Merge MAC", color = HsColors.Cyan, fontSize = 11.sp) }
                                        }
                                        if (!al.isRead) {
                                            TextButton(onClick = { onMarkRead(al.id) }) { Text("Dismiss", fontSize = 11.sp) }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            1 -> {
                val rc = state.receipt
                if (rc == null) {
                    Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                        Text("Pair your HomeSnitch box to view the 7-day Household Privacy Receipt.", color = HsColors.TextMuted, fontSize = 13.sp)
                    }
                } else {
                    LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        item {
                            Card(
                                colors = CardDefaults.cardColors(containerColor = HsColors.SurfaceDark),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .border(1.dp, HsColors.BorderDark, RoundedCornerShape(14.dp)),
                            ) {
                                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    Text("7-Day Privacy Receipt", color = HsColors.Cyan, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                                    Text(
                                        "Blocked ${rc.blockedTotal} tracker/ad queries · Allowed ${rc.allowedTotal} · Bypassed ${rc.bypassedTotal}",
                                        color = HsColors.TextPrimary,
                                        fontSize = 13.sp,
                                    )
                                    Text(
                                        "Estimated bandwidth saved: ${formatBytes(rc.bytesSavedEstimate)}",
                                        color = HsColors.Emerald,
                                        fontWeight = FontWeight.SemiBold,
                                        fontSize = 13.sp,
                                    )
                                }
                            }
                        }
                        if (rc.topNightTalkers.isNotEmpty()) {
                            item {
                                Text("Top Midnight Talkers", color = HsColors.TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                            }
                            items(rc.topNightTalkers) { (_, name, cnt) ->
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .clip(RoundedCornerShape(10.dp))
                                        .background(HsColors.SurfaceDark)
                                        .padding(12.dp),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Text(name, color = HsColors.TextPrimary, fontSize = 13.sp)
                                    Text("$cnt attempts", color = HsColors.Amber, fontSize = 12.sp)
                                }
                            }
                        }
                        if (rc.perDevice.isNotEmpty()) {
                            item {
                                Text("Device Hygiene Scores", color = HsColors.TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                            }
                            items(rc.perDevice, key = { it.deviceId }) { dh ->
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
                                            Text("${dh.deviceName} (Class ${dh.policyClass})", color = HsColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                                            Text("${dh.blockedTotal} blocked · ${dh.hygieneNote}", color = HsColors.TextMuted, fontSize = 11.sp)
                                        }
                                        Text(
                                            "${dh.hygieneScore}/100",
                                            color = if (dh.hygieneScore >= 80) HsColors.Emerald else if (dh.hygieneScore >= 50) HsColors.Amber else HsColors.Rose,
                                            fontWeight = FontWeight.Bold,
                                            fontSize = 14.sp,
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }

            else -> {
                LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    item {
                        Card(
                            colors = CardDefaults.cardColors(containerColor = HsColors.SurfaceDark),
                            modifier = Modifier
                                .fillMaxWidth()
                                .border(1.dp, HsColors.BorderDark, RoundedCornerShape(14.dp)),
                        ) {
                            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text("Auto-Quarantine Playbooks", color = HsColors.TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                                Text(
                                    "Automatically lock down Class C/D devices on critical LAN-to-LAN lateral port scans.",
                                    color = HsColors.TextMuted,
                                    fontSize = 12.sp,
                                )
                                listOf("C" to "Class C (IoT)", "D" to "Class D (Unknown)").forEach { (cls, label) ->
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                        verticalAlignment = Alignment.CenterVertically,
                                    ) {
                                        Text(label, color = HsColors.TextPrimary, fontSize = 13.sp)
                                        Switch(
                                            checked = state.playbooks[cls] == true,
                                            onCheckedChange = { onTogglePlaybook(cls, it) },
                                        )
                                    }
                                }
                            }
                        }
                    }

                    item {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text("Sleep Mode Schedules (${state.schedules.size})", color = HsColors.TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                            OutlinedButton(onClick = { showNewSchedule = true }) {
                                Text("Add Schedule", fontSize = 12.sp)
                            }
                        }
                    }
                    items(state.schedules, key = { it.id }) { sc ->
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
                                Column {
                                    Text(sc.name, color = HsColors.TextPrimary, fontWeight = FontWeight.Medium, fontSize = 13.sp)
                                    Text(
                                        "${sc.targetType}:${sc.targetId} · ${sc.action} · ${sc.startHhmm}–${sc.endHhmm}",
                                        color = HsColors.TextMuted,
                                        fontSize = 11.sp,
                                    )
                                }
                                IconButton(onClick = { onDeleteSchedule(sc.id) }) {
                                    Icon(Icons.Outlined.Delete, contentDescription = "Delete", tint = HsColors.TextMuted)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (showNewSchedule) {
        NewScheduleDialog(
            onCreate = { name, cls, action, start, end ->
                onCreateSchedule(name, "class", cls, action, start, end)
                showNewSchedule = false
            },
            onDismiss = { showNewSchedule = false },
        )
    }
}

@Composable
private fun NewScheduleDialog(
    onCreate: (String, String, String, String, String) -> Unit,
    onDismiss: () -> Unit,
) {
    var name by remember { mutableStateOf("Bedtime IoT Lockdown") }
    var targetClass by remember { mutableStateOf("C") }
    var action by remember { mutableStateOf("lan_only") }
    var start by remember { mutableStateOf("00:00") }
    var end by remember { mutableStateOf("06:00") }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("New Sleep Schedule") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(value = name, onValueChange = { name = it }, label = { Text("Name") }, singleLine = true)
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf("A", "B", "C", "D").forEach { c ->
                        FilterChip(selected = targetClass == c, onClick = { targetClass = c }, label = { Text("Class $c") })
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    FilterChip(selected = action == "lan_only", onClick = { action = "lan_only" }, label = { Text("Local-Only") })
                    FilterChip(selected = action == "quarantine", onClick = { action = "quarantine" }, label = { Text("Quarantine") })
                }
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = start, onValueChange = { start = it }, label = { Text("Start") }, modifier = Modifier.weight(1f))
                    OutlinedTextField(value = end, onValueChange = { end = it }, label = { Text("End") }, modifier = Modifier.weight(1f))
                }
            }
        },
        confirmButton = {
            Button(onClick = { onCreate(name, targetClass, action, start, end) }) { Text("Save") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("Cancel") }
        },
    )
}

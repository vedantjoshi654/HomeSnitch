package com.homesnitch.app.ui

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Delete
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.Wifi
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private data class AppEntry(
    val pkg: String,
    val label: String,
    val isSystem: Boolean,
)

@Composable
fun ShieldScreen(
    state: AppUiState,
    onToggleShield: (Boolean) -> Unit,
    onSetBypassMinutes: (Int) -> Unit,
    onRefreshLists: () -> Unit,
    onSaveUpstream: (Boolean, String, String) -> Unit,
    onAddLocalOverride: (String, String) -> Unit,
    onRemoveLocalOverride: (String) -> Unit,
    onToggleExcludedApp: (String) -> Unit,
    onScanLan: () -> Unit,
) {
    var useDoH by remember(state.useDoHUpstream) { mutableStateOf(state.useDoHUpstream) }
    var dohUrl by remember(state.dohEndpoint) { mutableStateOf(state.dohEndpoint) }
    var udpIp by remember(state.udpUpstream) { mutableStateOf(state.udpUpstream) }
    var newDomain by remember { mutableStateOf("") }
    var showAppPicker by remember { mutableStateOf(false) }

    val nowSec = System.currentTimeMillis() / 1000L
    val bypassActive = state.localShield.bypassUntilSec > nowSec

    LazyColumn(
        modifier = Modifier
            .fillMaxSize()
            .background(HsColors.BgDark),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // VPN Shield Control Card
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = HsColors.SurfaceDark),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, HsColors.BorderDark, RoundedCornerShape(16.dp)),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("No-Root DNS Firewall", color = HsColors.TextPrimary, fontWeight = FontWeight.Bold, fontSize = 16.sp)
                            Text(
                                "Routes DNS-only (10.255.255.1/32) via Android VpnService. App TCP/UDP traffic stays at native speed.",
                                color = HsColors.TextMuted,
                                fontSize = 12.sp,
                            )
                        }
                        Switch(checked = state.localShield.running, onCheckedChange = onToggleShield)
                    }

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        OutlinedButton(
                            onClick = onRefreshLists,
                            enabled = !state.refreshingRules,
                            modifier = Modifier.weight(1f),
                        ) {
                            Icon(Icons.Outlined.Refresh, contentDescription = null, modifier = Modifier.padding(end = 6.dp))
                            Text(
                                if (state.refreshingRules) "Updating…" else "Sync Rules (${state.localShield.ruleCount})",
                                fontSize = 12.sp,
                            )
                        }
                        OutlinedButton(
                            onClick = { showAppPicker = true },
                            modifier = Modifier.weight(1f),
                        ) {
                            Text("Split-Tunnel (${state.excludedApps.size})", fontSize = 12.sp)
                        }
                    }

                    if (state.localShield.running) {
                        if (bypassActive) {
                            OutlinedButton(onClick = { onSetBypassMinutes(0) }, modifier = Modifier.fillMaxWidth()) {
                                Text("Local Bypass ON · Resume Blocking", color = HsColors.Amber, fontSize = 12.sp)
                            }
                        } else {
                            OutlinedButton(onClick = { onSetBypassMinutes(15) }, modifier = Modifier.fillMaxWidth()) {
                                Text("Pause Filtering for 15 Minutes", color = HsColors.Amber, fontSize = 12.sp)
                            }
                        }
                    }
                }
            }
        }

        // Encrypted Upstream (DoH / UDP) Card
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = HsColors.SurfaceDark),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, HsColors.BorderDark, RoundedCornerShape(16.dp)),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column {
                            Text("Encrypted DoH Upstream", color = HsColors.TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                            Text("RFC 8484 POST over TLS with socket bypass protection", color = HsColors.TextMuted, fontSize = 11.sp)
                        }
                        Switch(checked = useDoH, onCheckedChange = { useDoH = it })
                    }

                    if (useDoH) {
                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf(
                                "CF 1.1.1.1" to "https://1.1.1.1/dns-query",
                                "Quad9" to "https://dns.quad9.net/dns-query",
                                "Google" to "https://dns.google/dns-query",
                            ).forEach { (label, url) ->
                                FilterChip(
                                    selected = dohUrl == url,
                                    onClick = { dohUrl = url },
                                    label = { Text(label, fontSize = 11.sp) },
                                )
                            }
                        }
                        OutlinedTextField(
                            value = dohUrl,
                            onValueChange = { dohUrl = it },
                            label = { Text("DoH URL") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    } else {
                        OutlinedTextField(
                            value = udpIp,
                            onValueChange = { udpIp = it },
                            label = { Text("UDP DNS IP (or HomeSnitch LAN IP)") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    Button(
                        onClick = { onSaveUpstream(useDoH, dohUrl, udpIp) },
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text("Apply Upstream Setting")
                    }
                }
            }
        }

        // On-Device Local Overrides
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = HsColors.SurfaceDark),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, HsColors.BorderDark, RoundedCornerShape(16.dp)),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("On-Device Domain Overrides", color = HsColors.TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                        OutlinedTextField(
                            value = newDomain,
                            onValueChange = { newDomain = it },
                            placeholder = { Text("tracker.example.com", fontSize = 12.sp) },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                        OutlinedButton(onClick = {
                            onAddLocalOverride(newDomain, "allow")
                            newDomain = ""
                        }) { Text("Allow", color = HsColors.Emerald, fontSize = 12.sp) }
                        OutlinedButton(onClick = {
                            onAddLocalOverride(newDomain, "block")
                            newDomain = ""
                        }) { Text("Block", color = HsColors.Rose, fontSize = 12.sp) }
                    }
                    state.localOverrides.entries.forEach { (dom, act) ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(8.dp))
                                .background(HsColors.SurfaceAlt)
                                .padding(horizontal = 10.dp, vertical = 6.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text("$dom → $act", color = HsColors.TextPrimary, fontSize = 12.sp)
                            IconButton(onClick = { onRemoveLocalOverride(dom) }) {
                                Icon(Icons.Outlined.Delete, contentDescription = "Remove", tint = HsColors.TextMuted)
                            }
                        }
                    }
                }
            }
        }

        // On-The-Go Wi-Fi LAN Scanner
        item {
            Card(
                colors = CardDefaults.cardColors(containerColor = HsColors.SurfaceDark),
                shape = RoundedCornerShape(16.dp),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, HsColors.BorderDark, RoundedCornerShape(16.dp)),
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Outlined.Wifi, contentDescription = null, tint = HsColors.Cyan)
                            Spacer(Modifier.width(8.dp))
                            Column {
                                Text("Wi-Fi LAN Discovery", color = HsColors.TextPrimary, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                                Text("mDNS + SSDP check on current Wi-Fi network", color = HsColors.TextMuted, fontSize = 11.sp)
                            }
                        }
                        OutlinedButton(onClick = onScanLan, enabled = !state.scanningLan) {
                            Text(if (state.scanningLan) "Scanning…" else "Scan Wi-Fi", fontSize = 12.sp)
                        }
                    }
                    if (state.lanPeers.isNotEmpty()) {
                        state.lanPeers.forEach { peer ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(HsColors.SurfaceAlt)
                                    .padding(10.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(peer.name.ifBlank { peer.ip }, color = HsColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                                    Text("${peer.ip} · ${peer.serviceType}", color = HsColors.TextMuted, fontSize = 11.sp)
                                }
                                Text(peer.source, color = HsColors.Cyan, fontSize = 11.sp)
                            }
                        }
                    }
                }
            }
        }

        // Live On-Device DNS Log
        item {
            Text(
                "Live On-Device DNS Queries (${state.localShield.recentEvents.size})",
                color = HsColors.TextPrimary,
                fontWeight = FontWeight.SemiBold,
                fontSize = 14.sp,
            )
        }
        if (state.localShield.recentEvents.isEmpty()) {
            item {
                Text(
                    "Enable the On-Device DNS Shield above to inspect real-time DNS queries on this phone.",
                    color = HsColors.TextMuted,
                    fontSize = 12.sp,
                )
            }
        } else {
            items(state.localShield.recentEvents.take(40)) { ev ->
                val isBlocked = ev.action == "blocked" || ev.action == "cname-cloak"
                Card(
                    colors = CardDefaults.cardColors(containerColor = HsColors.SurfaceDark),
                    modifier = Modifier
                        .fillMaxWidth()
                        .border(1.dp, HsColors.BorderDark, RoundedCornerShape(10.dp)),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 8.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(ev.domain, color = HsColors.TextPrimary, fontSize = 12.sp, fontWeight = FontWeight.Medium)
                            Text(
                                "${ev.qtype} · ${ev.action} (${ev.category}) · ${ev.latencyMs}ms",
                                color = if (isBlocked) HsColors.Rose else HsColors.TextMuted,
                                fontSize = 10.sp,
                            )
                        }
                        TextButton(
                            onClick = { onAddLocalOverride(ev.domain, if (isBlocked) "allow" else "block") },
                        ) {
                            Text(
                                if (isBlocked) "Allow" else "Block",
                                color = if (isBlocked) HsColors.Emerald else HsColors.Rose,
                                fontSize = 11.sp,
                            )
                        }
                    }
                }
            }
        }
    }

    if (showAppPicker) {
        SplitTunnelAppsDialog(
            excluded = state.excludedApps,
            onToggle = onToggleExcludedApp,
            onDismiss = { showAppPicker = false },
        )
    }
}

@Composable
private fun SplitTunnelAppsDialog(
    excluded: Set<String>,
    onToggle: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    val context = LocalContext.current
    var apps by remember { mutableStateOf<List<AppEntry>>(emptyList()) }
    var loading by remember { mutableStateOf(true) }
    var filter by remember { mutableStateOf("") }

    LaunchedEffect(Unit) {
        apps = withContext(Dispatchers.IO) {
            runCatching {
                val pm = context.packageManager
                val selfPkg = context.packageName
                pm.getInstalledApplications(PackageManager.GET_META_DATA)
                    .filter { it.packageName != selfPkg }
                    .map { info ->
                        val isSys = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                        val lbl = runCatching { pm.getApplicationLabel(info).toString() }.getOrDefault(info.packageName)
                        AppEntry(info.packageName, lbl, isSys)
                    }
                    .sortedWith(compareBy<AppEntry> { it.isSystem }.thenBy { it.label.lowercase() })
            }.getOrDefault(emptyList())
        }
        loading = false
    }

    val visible = remember(apps, filter) {
        val q = filter.trim().lowercase()
        if (q.isEmpty()) apps else apps.filter { it.label.lowercase().contains(q) || it.pkg.lowercase().contains(q) }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Bypass Apps (Split-Tunnel)") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    "Checked apps bypass the local DNS VPN (useful for banking or work VPN apps).",
                    color = HsColors.TextMuted,
                    fontSize = 12.sp,
                )
                OutlinedTextField(
                    value = filter,
                    onValueChange = { filter = it },
                    placeholder = { Text("Filter apps…", fontSize = 12.sp) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                if (loading) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(20.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        CircularProgressIndicator()
                    }
                } else {
                    LazyColumn(modifier = Modifier.heightIn(max = 320.dp)) {
                        items(visible, key = { it.pkg }) { app ->
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { onToggle(app.pkg) }
                                    .padding(vertical = 4.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Checkbox(
                                    checked = excluded.contains(app.pkg),
                                    onCheckedChange = { onToggle(app.pkg) },
                                )
                                Column {
                                    Text(app.label, fontSize = 13.sp, color = HsColors.TextPrimary)
                                    Text(app.pkg, fontSize = 10.sp, color = HsColors.TextMuted)
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(onClick = onDismiss) { Text("Done") }
        },
    )
}

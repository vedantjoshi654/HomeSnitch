package com.homesnitch.app

import android.Manifest
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Devices
import androidx.compose.material.icons.outlined.Notifications
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material.icons.outlined.Security
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import com.homesnitch.app.ui.AlertsAndReceiptScreen
import com.homesnitch.app.ui.DashboardScreen
import com.homesnitch.app.ui.DeviceDetailScreen
import com.homesnitch.app.ui.DevicesScreen
import com.homesnitch.app.ui.HomeSnitchTheme
import com.homesnitch.app.ui.HomeSnitchViewModel
import com.homesnitch.app.ui.HsColors
import com.homesnitch.app.ui.PairingScreen
import com.homesnitch.app.ui.ShieldScreen
import com.homesnitch.app.vpn.LocalDnsVpnService
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions

class MainActivity : ComponentActivity() {
    private val vm: HomeSnitchViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            HomeSnitchTheme {
                HomeSnitchRoot(vm = vm)
            }
        }
    }

    @OptIn(ExperimentalMaterial3Api::class)
    @Composable
    private fun HomeSnitchRoot(vm: HomeSnitchViewModel) {
        val state by vm.uiState.collectAsState()
        var currentTab by remember { mutableIntStateOf(0) }

        val vpnPermissionLauncher = rememberLauncherForActivityResult(
            ActivityResultContracts.StartActivityForResult(),
        ) { res ->
            if (res.resultCode == RESULT_OK) {
                LocalDnsVpnService.start(this@MainActivity)
            }
        }

        val notifLauncher = rememberLauncherForActivityResult(
            ActivityResultContracts.RequestPermission(),
        ) { _ -> }

        val qrLauncher = rememberLauncherForActivityResult(ScanContract()) { result ->
            val contents = result.contents ?: return@rememberLauncherForActivityResult
            vm.applyQrPayload(contents)
        }

        LaunchedEffect(Unit) {
            if (Build.VERSION.SDK_INT >= 33 &&
                ContextCompat.checkSelfPermission(this@MainActivity, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
            ) {
                notifLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }

        fun setLocalShield(enable: Boolean) {
            if (enable) {
                val prep = VpnService.prepare(this@MainActivity)
                if (prep != null) {
                    vpnPermissionLauncher.launch(prep)
                } else {
                    LocalDnsVpnService.start(this@MainActivity)
                }
            } else {
                LocalDnsVpnService.stop(this@MainActivity)
            }
        }

        val detail = state.selectedDeviceDetail
        if (detail != null) {
            BackHandler { vm.clearSelectedDevice() }
            DeviceDetailScreen(
                detail = detail,
                onBack = { vm.clearSelectedDevice() },
                onToggleQuarantine = { vm.toggleQuarantine(it) },
                onToggleLanOnly = { vm.toggleLanOnly(it) },
                onToggleBlockTelemetry = { vm.toggleBlockTelemetry(it) },
                onSetPolicyClass = { id, cls -> vm.setPolicyClass(id, cls) },
                onRename = { id, name -> vm.renameDevice(id, name) },
                onStartBypass = { vm.startDeviceBypass(it) },
                onClearBypass = { vm.clearDeviceBypass(it) },
                onAddOverride = { id, dom, act -> vm.addDeviceOverride(id, dom, act) },
                onRemoveOverride = { id, dom -> vm.removeDeviceOverride(id, dom) },
            )
            return
        }

        val unreadCount = state.alerts.count { !it.isRead }

        Scaffold(
            containerColor = HsColors.BgDark,
            topBar = {
                TopAppBar(
                    colors = TopAppBarDefaults.topAppBarColors(
                        containerColor = HsColors.SurfaceDark,
                        titleContentColor = HsColors.TextPrimary,
                    ),
                    title = {
                        Text(
                            when (currentTab) {
                                0 -> "HomeSnitch"
                                1 -> "Devices"
                                2 -> "DNS Shield"
                                3 -> "Alerts & Receipt"
                                else -> "Box Pairing"
                            },
                            fontSize = 18.sp,
                        )
                    },
                )
            },
            bottomBar = {
                NavigationBar(containerColor = HsColors.SurfaceDark) {
                    NavigationBarItem(
                        selected = currentTab == 0,
                        onClick = { currentTab = 0 },
                        icon = { Icon(Icons.Outlined.Shield, contentDescription = "Home") },
                        label = { Text("Home", fontSize = 11.sp) },
                    )
                    NavigationBarItem(
                        selected = currentTab == 1,
                        onClick = { currentTab = 1 },
                        icon = { Icon(Icons.Outlined.Devices, contentDescription = "Devices") },
                        label = { Text("Devices", fontSize = 11.sp) },
                    )
                    NavigationBarItem(
                        selected = currentTab == 2,
                        onClick = { currentTab = 2 },
                        icon = { Icon(Icons.Outlined.Security, contentDescription = "Shield") },
                        label = { Text("Shield", fontSize = 11.sp) },
                    )
                    NavigationBarItem(
                        selected = currentTab == 3,
                        onClick = { currentTab = 3 },
                        icon = {
                            BadgedBox(
                                badge = {
                                    if (unreadCount > 0) {
                                        Badge { Text(unreadCount.coerceAtMost(99).toString()) }
                                    }
                                },
                            ) {
                                Icon(Icons.Outlined.Notifications, contentDescription = "Alerts")
                            }
                        },
                        label = { Text("Alerts", fontSize = 11.sp) },
                    )
                    NavigationBarItem(
                        selected = currentTab == 4,
                        onClick = { currentTab = 4 },
                        icon = { Icon(Icons.Outlined.QrCodeScanner, contentDescription = "Pair") },
                        label = { Text("Pair", fontSize = 11.sp) },
                    )
                }
            },
        ) { innerPadding ->
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
            ) {
                val bannerMsg = state.errorBanner ?: state.infoBanner
                if (bannerMsg != null) {
                    val isErr = state.errorBanner != null
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(if (isErr) HsColors.Rose.copy(alpha = 0.2f) else HsColors.Emerald.copy(alpha = 0.18f))
                            .padding(horizontal = 12.dp, vertical = 6.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            bannerMsg,
                            color = if (isErr) HsColors.Rose else HsColors.Emerald,
                            fontSize = 12.sp,
                            modifier = Modifier.weight(1f),
                        )
                        TextButton(onClick = { vm.dismissBanners() }) {
                            Text("OK", fontSize = 11.sp)
                        }
                    }
                }

                Box(modifier = Modifier.weight(1f)) {
                    when (currentTab) {
                        0 -> DashboardScreen(
                            state = state,
                            onToggleLocalShield = { setLocalShield(it) },
                            onLocalBypass15m = { vm.setLocalBypass(15) },
                            onClearLocalBypass = { vm.setLocalBypass(0) },
                            onRefresh = { vm.refreshAll() },
                            onOpenPairing = { currentTab = 4 },
                            onOpenDevice = { vm.loadDeviceDetail(it.id) },
                            onToggleQuarantine = { vm.toggleQuarantine(it) },
                        )

                        1 -> DevicesScreen(
                            devices = state.devices,
                            paired = state.pairing.isConfigured,
                            onSelectDevice = { vm.loadDeviceDetail(it.id) },
                            onToggleQuarantine = { vm.toggleQuarantine(it) },
                            onToggleLanOnly = { vm.toggleLanOnly(it) },
                            onOpenPairing = { currentTab = 4 },
                        )

                        2 -> ShieldScreen(
                            state = state,
                            onToggleShield = { setLocalShield(it) },
                            onSetBypassMinutes = { vm.setLocalBypass(it) },
                            onRefreshLists = { vm.refreshBlocklistRules() },
                            onSaveUpstream = { useDoH, url, udp -> vm.updateUpstreamSettings(useDoH, url, udp) },
                            onAddLocalOverride = { dom, act -> vm.addLocalOverride(dom, act) },
                            onRemoveLocalOverride = { dom -> vm.removeLocalOverride(dom) },
                            onToggleExcludedApp = { pkg ->
                                vm.toggleExcludedApp(pkg) {
                                    LocalDnsVpnService.stop(this@MainActivity)
                                    setLocalShield(true)
                                }
                            },
                            onScanLan = { vm.scanLocalLan() },
                        )

                        3 -> AlertsAndReceiptScreen(
                            state = state,
                            onMarkRead = { vm.markAlertRead(it) },
                            onMarkAllRead = { vm.markAllAlertsRead() },
                            onQuarantine = { vm.quarantineFromAlert(it) },
                            onTrust = { vm.trustFromAlert(it) },
                            onMerge = { vm.mergeFromAlert(it) },
                            onTogglePlaybook = { cls, en -> vm.togglePlaybook(cls, en) },
                            onCreateSchedule = { n, tt, tid, act, s, e -> vm.createSchedule(n, tt, tid, act, s, e) },
                            onDeleteSchedule = { vm.deleteSchedule(it) },
                        )

                        else -> PairingScreen(
                            state = state,
                            onScanQrClick = {
                                val opts = ScanOptions().apply {
                                    setPrompt("Scan HomeSnitch QR code from Settings")
                                    setBeepEnabled(false)
                                    setOrientationLocked(false)
                                }
                                qrLauncher.launch(opts)
                            },
                            onApplyQrJson = { vm.applyQrPayload(it) },
                            onSaveManual = { vm.savePairingConfig(it) },
                            onSaveDeviceLabel = { vm.updateDeviceLabel(it) },
                            onReprobeRoute = { vm.refreshRouteAndSync() },
                            onUnpair = { vm.clearPairing() },
                        )
                    }
                }
            }
        }
    }
}

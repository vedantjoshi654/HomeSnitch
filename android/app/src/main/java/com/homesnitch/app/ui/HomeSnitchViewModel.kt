package com.homesnitch.app.ui

import android.Manifest
import android.app.Application
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.homesnitch.app.HomeSnitchApp
import com.homesnitch.app.MainActivity
import com.homesnitch.app.R
import com.homesnitch.app.data.AlertItem
import com.homesnitch.app.data.DeviceDetail
import com.homesnitch.app.data.DeviceSummary
import com.homesnitch.app.data.LanPeer
import com.homesnitch.app.data.LocalShieldStats
import com.homesnitch.app.data.Overview
import com.homesnitch.app.data.PairingConfig
import com.homesnitch.app.data.ReceiptData
import com.homesnitch.app.data.ScheduleItem
import com.homesnitch.app.data.TrafficTick
import com.homesnitch.app.discovery.AndroidLanScanner
import com.homesnitch.app.vpn.AlertActionReceiver
import com.homesnitch.app.vpn.LocalDnsVpnService
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import okhttp3.WebSocket

data class AppUiState(
    val pairing: PairingConfig = PairingConfig(),
    val routeLabel: String = "unpaired",
    val wsStatus: String = "offline",
    val overview: Overview? = null,
    val ticks: List<TrafficTick> = emptyList(),
    val devices: List<DeviceSummary> = emptyList(),
    val selectedDeviceDetail: DeviceDetail? = null,
    val alerts: List<AlertItem> = emptyList(),
    val receipt: ReceiptData? = null,
    val schedules: List<ScheduleItem> = emptyList(),
    val playbooks: Map<String, Boolean> = emptyMap(),
    val localShield: LocalShieldStats = LocalShieldStats(),
    val localOverrides: Map<String, String> = emptyMap(),
    val useDoHUpstream: Boolean = true,
    val dohEndpoint: String = "https://1.1.1.1/dns-query",
    val udpUpstream: String = "1.1.1.1",
    val excludedApps: Set<String> = emptySet(),
    val deviceLabel: String = "Android Device",
    val lanPeers: List<LanPeer> = emptyList(),
    val scanningLan: Boolean = false,
    val refreshingRules: Boolean = false,
    val busy: Boolean = false,
    val errorBanner: String? = null,
    val infoBanner: String? = null,
)

class HomeSnitchViewModel(application: Application) : AndroidViewModel(application) {
    private val app = application as HomeSnitchApp
    private val prefs = app.prefs
    private val api = app.api
    private val blocklist = app.blocklist
    private val lanScanner = AndroidLanScanner(application)

    private val _uiState = MutableStateFlow(
        AppUiState(
            pairing = prefs.getPairing(),
            routeLabel = if (prefs.getPairing().isConfigured) "connecting" else "unpaired",
            localOverrides = blocklist.listOverrides(),
            useDoHUpstream = prefs.useDoHUpstream,
            dohEndpoint = prefs.dohEndpoint,
            udpUpstream = prefs.udpUpstream,
            excludedApps = prefs.excludedApps,
            deviceLabel = prefs.deviceLabel,
            localShield = LocalShieldStats(
                running = LocalDnsVpnService.statsFlow.value.running,
                ruleCount = blocklist.ruleCount,
                bypassUntilSec = prefs.localBypassUntilSec,
                upstreamMode = if (prefs.useDoHUpstream) "DoH" else "UDP ${prefs.udpUpstream}",
            ),
        ),
    )
    val uiState: StateFlow<AppUiState> = _uiState.asStateFlow()

    private var ws: WebSocket? = null
    private var wsSupervisorJob: Job? = null

    init {
        viewModelScope.launch {
            LocalDnsVpnService.statsFlow.collect { stats ->
                _uiState.update {
                    it.copy(
                        localShield = stats.copy(
                            ruleCount = blocklist.ruleCount,
                            bypassUntilSec = prefs.localBypassUntilSec,
                        ),
                    )
                }
            }
        }
        if (prefs.getPairing().isConfigured) {
            refreshAll()
            startWsSupervisor()
        }
    }

    private fun startWsSupervisor() {
        wsSupervisorJob?.cancel()
        wsSupervisorJob = viewModelScope.launch {
            while (isActive && prefs.getPairing().isConfigured) {
                if (ws == null) {
                    api.resolveActiveBaseUrl(forceRefresh = false)
                    ws = api.openLiveWebSocket(
                        onOverview = { ov -> _uiState.update { it.copy(overview = ov) } },
                        onTick = { tick ->
                            _uiState.update { st ->
                                val next = (st.ticks + tick).takeLast(36)
                                st.copy(ticks = next)
                            }
                        },
                        onAlert = { alert ->
                            _uiState.update { st ->
                                val merged = (listOf(alert) + st.alerts.filterNot { it.id == alert.id }).take(60)
                                st.copy(alerts = merged)
                            }
                            maybeNotifyAlert(alert)
                        },
                        onStatus = { status ->
                            _uiState.update { it.copy(wsStatus = status, routeLabel = api.activeRouteLabel) }
                            if (status == "offline") {
                                ws = null
                            }
                        },
                    )
                }
                delay(10_000L)
            }
        }
    }

    fun refreshAll() {
        val cfg = prefs.getPairing()
        if (!cfg.isConfigured) {
            _uiState.update { it.copy(routeLabel = "unpaired", pairing = cfg) }
            return
        }
        viewModelScope.launch {
            _uiState.update { it.copy(busy = true, errorBanner = null) }
            runCatching {
                api.resolveActiveBaseUrl(forceRefresh = false)
                coroutineScope {
                    val ovDef = async { api.fetchOverview() }
                    val devDef = async { api.fetchDevices() }
                    val alDef = async { api.fetchAlerts() }
                    val rcDef = async { runCatching { api.fetchReceipt() }.getOrNull() }
                    val scDef = async { runCatching { api.fetchSchedules() }.getOrDefault(emptyList()) }
                    val pbDef = async { runCatching { api.fetchPlaybooks() }.getOrDefault(emptyMap()) }
                    val ov = ovDef.await()
                    val devs = devDef.await()
                    val als = alDef.await()
                    val rc = rcDef.await()
                    val sc = scDef.await()
                    val pb = pbDef.await()
                    _uiState.update {
                        it.copy(
                            overview = ov,
                            devices = devs,
                            alerts = als,
                            receipt = rc,
                            schedules = sc,
                            playbooks = pb,
                            routeLabel = api.activeRouteLabel,
                            busy = false,
                        )
                    }
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        busy = false,
                        routeLabel = api.activeRouteLabel,
                        errorBanner = err.message ?: "Unable to reach HomeSnitch box.",
                    )
                }
            }
        }
    }

    fun refreshRouteAndSync() {
        api.invalidateEndpointCache()
        ws?.cancel()
        ws = null
        refreshAll()
        if (prefs.getPairing().isConfigured) {
            startWsSupervisor()
        }
    }

    fun loadDeviceDetail(id: String) {
        viewModelScope.launch {
            _uiState.update { it.copy(busy = true, errorBanner = null) }
            runCatching { api.fetchDeviceDetail(id) }
                .onSuccess { detail ->
                    _uiState.update { it.copy(selectedDeviceDetail = detail, busy = false) }
                }
                .onFailure { err ->
                    _uiState.update { it.copy(busy = false, errorBanner = err.message) }
                }
        }
    }

    fun clearSelectedDevice() {
        _uiState.update { it.copy(selectedDeviceDetail = null) }
    }

    fun toggleQuarantine(dev: DeviceSummary) {
        patchPolicy(dev.id, quarantined = !dev.isQuarantined)
    }

    fun toggleLanOnly(dev: DeviceSummary) {
        patchPolicy(dev.id, lanOnly = !dev.isLanOnly)
    }

    fun toggleBlockTelemetry(dev: DeviceSummary) {
        patchPolicy(dev.id, blockTelemetry = !dev.blockTelemetry)
    }

    fun setPolicyClass(id: String, cls: String) {
        patchPolicy(id, policyClass = cls)
    }

    fun renameDevice(id: String, customName: String) {
        patchPolicy(id, customName = customName.trim())
    }

    private fun patchPolicy(
        id: String,
        quarantined: Boolean? = null,
        lanOnly: Boolean? = null,
        blockTelemetry: Boolean? = null,
        policyClass: String? = null,
        customName: String? = null,
    ) {
        viewModelScope.launch {
            runCatching {
                api.patchDevicePolicy(id, quarantined, lanOnly, blockTelemetry, policyClass, customName)
                val devs = api.fetchDevices()
                val curDetail = if (_uiState.value.selectedDeviceDetail?.device?.id == id) {
                    api.fetchDeviceDetail(id)
                } else {
                    _uiState.value.selectedDeviceDetail
                }
                _uiState.update { it.copy(devices = devs, selectedDeviceDetail = curDetail, errorBanner = null) }
            }.onFailure { err ->
                _uiState.update { it.copy(errorBanner = err.message) }
            }
        }
    }

    fun startDeviceBypass(id: String, minutes: Int = 15) {
        viewModelScope.launch {
            runCatching {
                api.startBypass(id, minutes)
                val detail = api.fetchDeviceDetail(id)
                val devs = api.fetchDevices()
                _uiState.update {
                    it.copy(
                        selectedDeviceDetail = detail,
                        devices = devs,
                        infoBanner = "15-minute Something Broke bypass active.",
                    )
                }
            }.onFailure { err -> _uiState.update { it.copy(errorBanner = err.message) } }
        }
    }

    fun clearDeviceBypass(id: String) {
        viewModelScope.launch {
            runCatching {
                api.clearBypass(id)
                val detail = api.fetchDeviceDetail(id)
                val devs = api.fetchDevices()
                _uiState.update { it.copy(selectedDeviceDetail = detail, devices = devs) }
            }.onFailure { err -> _uiState.update { it.copy(errorBanner = err.message) } }
        }
    }

    fun addDeviceOverride(deviceId: String, domain: String, action: String) {
        val clean = domain.trim().lowercase()
        if (clean.isBlank()) return
        viewModelScope.launch {
            runCatching {
                api.addOverride(deviceId, clean, action)
                val detail = api.fetchDeviceDetail(deviceId)
                _uiState.update {
                    it.copy(
                        selectedDeviceDetail = detail,
                        infoBanner = "Saved '$action' override for $clean.",
                    )
                }
            }.onFailure { err -> _uiState.update { it.copy(errorBanner = err.message) } }
        }
    }

    fun removeDeviceOverride(deviceId: String, domain: String) {
        viewModelScope.launch {
            runCatching {
                api.deleteOverride(deviceId, domain)
                val detail = api.fetchDeviceDetail(deviceId)
                _uiState.update { it.copy(selectedDeviceDetail = detail) }
            }.onFailure { err -> _uiState.update { it.copy(errorBanner = err.message) } }
        }
    }

    fun markAlertRead(id: Long) {
        viewModelScope.launch {
            runCatching {
                api.markAlertRead(id)
                val als = api.fetchAlerts()
                val ov = runCatching { api.fetchOverview() }.getOrNull() ?: _uiState.value.overview
                _uiState.update { it.copy(alerts = als, overview = ov) }
            }.onFailure { err -> _uiState.update { it.copy(errorBanner = err.message) } }
        }
    }

    fun markAllAlertsRead() {
        viewModelScope.launch {
            runCatching {
                api.markAllAlertsRead()
                val als = api.fetchAlerts()
                val ov = runCatching { api.fetchOverview() }.getOrNull() ?: _uiState.value.overview
                _uiState.update { it.copy(alerts = als, overview = ov) }
            }.onFailure { err -> _uiState.update { it.copy(errorBanner = err.message) } }
        }
    }

    fun quarantineFromAlert(alert: AlertItem) {
        if (alert.deviceId.isBlank()) return
        viewModelScope.launch {
            runCatching {
                api.patchDevicePolicy(alert.deviceId, quarantined = true)
                api.markAlertRead(alert.id)
                refreshAll()
                _uiState.update { it.copy(infoBanner = "Device quarantined.") }
            }.onFailure { err -> _uiState.update { it.copy(errorBanner = err.message) } }
        }
    }

    fun trustFromAlert(alert: AlertItem) {
        if (alert.deviceId.isBlank()) return
        viewModelScope.launch {
            runCatching {
                api.patchDevicePolicy(alert.deviceId, policyClass = "A", quarantined = false)
                api.markAlertRead(alert.id)
                refreshAll()
                _uiState.update { it.copy(infoBanner = "Device trusted as Class A.") }
            }.onFailure { err -> _uiState.update { it.copy(errorBanner = err.message) } }
        }
    }

    fun mergeFromAlert(alert: AlertItem) {
        if (alert.primaryDeviceId.isBlank() || alert.deviceId.isBlank()) return
        viewModelScope.launch {
            runCatching {
                api.mergeDevices(alert.primaryDeviceId, alert.deviceId)
                api.markAlertRead(alert.id)
                refreshAll()
                _uiState.update { it.copy(infoBanner = "Merged randomized MAC profile.") }
            }.onFailure { err -> _uiState.update { it.copy(errorBanner = err.message) } }
        }
    }

    fun createSchedule(name: String, targetType: String, targetId: String, action: String, start: String, end: String) {
        if (name.isBlank() || targetId.isBlank()) return
        viewModelScope.launch {
            runCatching {
                api.createSchedule(name.trim(), targetType, targetId.trim(), action, start.trim(), end.trim())
                val sc = api.fetchSchedules()
                _uiState.update { it.copy(schedules = sc, infoBanner = "Created schedule '$name'.") }
            }.onFailure { err -> _uiState.update { it.copy(errorBanner = err.message) } }
        }
    }

    fun deleteSchedule(id: String) {
        viewModelScope.launch {
            runCatching {
                api.deleteSchedule(id)
                val sc = api.fetchSchedules()
                _uiState.update { it.copy(schedules = sc) }
            }.onFailure { err -> _uiState.update { it.copy(errorBanner = err.message) } }
        }
    }

    fun togglePlaybook(policyClass: String, enabled: Boolean) {
        viewModelScope.launch {
            runCatching {
                api.setPlaybook(policyClass, enabled)
                val pb = api.fetchPlaybooks()
                _uiState.update { it.copy(playbooks = pb) }
            }.onFailure { err -> _uiState.update { it.copy(errorBanner = err.message) } }
        }
    }

    fun savePairingConfig(cfg: PairingConfig) {
        prefs.savePairing(cfg)
        api.invalidateEndpointCache()
        ws?.cancel()
        ws = null
        _uiState.update {
            it.copy(
                pairing = cfg,
                routeLabel = if (cfg.isConfigured) "connecting" else "unpaired",
                ticks = emptyList(),
                infoBanner = if (cfg.isConfigured) "Pairing saved. Connecting to HomeSnitch box..." else null,
            )
        }
        if (cfg.isConfigured) {
            refreshAll()
            startWsSupervisor()
        }
    }

    fun applyQrPayload(raw: String): Boolean {
        val parsed = PairingConfig.parseQrPayload(raw) ?: run {
            _uiState.update { it.copy(errorBanner = "Invalid HomeSnitch pairing QR payload.") }
            return false
        }
        savePairingConfig(parsed)
        return true
    }

    fun clearPairing() {
        ws?.cancel()
        ws = null
        wsSupervisorJob?.cancel()
        prefs.clearPairing()
        api.invalidateEndpointCache()
        _uiState.update {
            it.copy(
                pairing = PairingConfig(),
                routeLabel = "unpaired",
                wsStatus = "offline",
                overview = null,
                ticks = emptyList(),
                devices = emptyList(),
                selectedDeviceDetail = null,
                alerts = emptyList(),
                receipt = null,
                schedules = emptyList(),
                playbooks = emptyMap(),
                infoBanner = "Unpaired from daemon.",
            )
        }
    }

    fun updateDeviceLabel(label: String) {
        prefs.deviceLabel = label
        _uiState.update { it.copy(deviceLabel = prefs.deviceLabel) }
    }

    fun updateUpstreamSettings(useDoH: Boolean, dohUrl: String, udpIp: String) {
        prefs.useDoHUpstream = useDoH
        if (dohUrl.isNotBlank()) prefs.dohEndpoint = dohUrl
        if (udpIp.isNotBlank()) prefs.udpUpstream = udpIp
        _uiState.update {
            it.copy(
                useDoHUpstream = prefs.useDoHUpstream,
                dohEndpoint = prefs.dohEndpoint,
                udpUpstream = prefs.udpUpstream,
                infoBanner = "Updated local DNS shield upstream.",
            )
        }
    }

    fun setLocalBypass(minutes: Int) {
        val until = if (minutes <= 0) 0L else (System.currentTimeMillis() / 1000L) + minutes * 60L
        prefs.localBypassUntilSec = until
        _uiState.update {
            it.copy(
                localShield = it.localShield.copy(bypassUntilSec = until),
                infoBanner = if (until > 0L) "Local DNS Shield paused filtering for $minutes min." else "Local DNS Shield filtering resumed.",
            )
        }
    }

    fun addLocalOverride(domain: String, action: String) {
        blocklist.setOverride(domain, action)
        _uiState.update {
            it.copy(
                localOverrides = blocklist.listOverrides(),
                infoBanner = "Local shield '$action' rule saved for ${domain.trim().lowercase()}.",
            )
        }
    }

    fun removeLocalOverride(domain: String) {
        blocklist.setOverride(domain, null)
        _uiState.update { it.copy(localOverrides = blocklist.listOverrides()) }
    }

    fun toggleExcludedApp(pkg: String, restartShieldIfRunning: () -> Unit) {
        val next = prefs.excludedApps.toMutableSet()
        if (!next.add(pkg)) next.remove(pkg)
        prefs.excludedApps = next
        _uiState.update { it.copy(excludedApps = next) }
        if (_uiState.value.localShield.running) {
            restartShieldIfRunning()
        }
    }

    fun refreshBlocklistRules() {
        viewModelScope.launch {
            _uiState.update { it.copy(refreshingRules = true, errorBanner = null) }
            val count = blocklist.refreshFromNetwork()
            _uiState.update {
                it.copy(
                    refreshingRules = false,
                    localShield = it.localShield.copy(ruleCount = count),
                    infoBanner = "Loaded $count local DNS filter rules.",
                )
            }
        }
    }

    fun scanLocalLan() {
        viewModelScope.launch {
            _uiState.update { it.copy(scanningLan = true, errorBanner = null) }
            runCatching { lanScanner.scan(3500L) }
                .onSuccess { peers ->
                    _uiState.update {
                        it.copy(
                            lanPeers = peers,
                            scanningLan = false,
                            infoBanner = "Found ${peers.size} LAN responder(s) on Wi-Fi.",
                        )
                    }
                }
                .onFailure { err ->
                    _uiState.update { it.copy(scanningLan = false, errorBanner = err.message) }
                }
        }
    }

    fun dismissBanners() {
        _uiState.update { it.copy(errorBanner = null, infoBanner = null) }
    }

    private fun maybeNotifyAlert(alert: AlertItem) {
        if (alert.severity == "info" && alert.alertType != "new_device") return
        val ctx = getApplication<Application>()
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(ctx, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        val nm = ctx.getSystemService(NotificationManager::class.java) ?: return
        val notifId = (alert.id % 10000L).toInt() + 2000
        val openIntent = PendingIntent.getActivity(
            ctx,
            notifId,
            Intent(ctx, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val builder = NotificationCompat.Builder(ctx, HomeSnitchApp.CHANNEL_ALERTS)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle(alert.title)
            .setContentText(alert.plainMessage)
            .setStyle(NotificationCompat.BigTextStyle().bigText(alert.plainMessage))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setAutoCancel(true)
            .setContentIntent(openIntent)

        if (alert.deviceId.isNotBlank()) {
            val qIntent = PendingIntent.getBroadcast(
                ctx,
                notifId,
                Intent(ctx, AlertActionReceiver::class.java).apply {
                    action = AlertActionReceiver.ACTION_QUARANTINE
                    putExtra(AlertActionReceiver.EXTRA_DEVICE_ID, alert.deviceId)
                    putExtra(AlertActionReceiver.EXTRA_NOTIF_ID, notifId)
                },
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            builder.addAction(0, "Quarantine Device", qIntent)
        }
        nm.notify(notifId, builder.build())
    }

    override fun onCleared() {
        ws?.cancel()
        ws = null
        wsSupervisorJob?.cancel()
        super.onCleared()
    }
}

package com.homesnitch.app.data

import org.json.JSONObject

data class PairingConfig(
    val baseUrl: String = "",
    val lanUrl: String = "",
    val tailscaleUrl: String = "",
    val token: String = "",
) {
    val isConfigured: Boolean
        get() = token.isNotBlank() && (lanUrl.isNotBlank() || baseUrl.isNotBlank() || tailscaleUrl.isNotBlank())

    companion object {
        fun parseQrPayload(raw: String): PairingConfig? {
            val trimmed = raw.trim()
            if (!trimmed.startsWith("{")) return null
            return runCatching {
                val obj = JSONObject(trimmed)
                val url = obj.optString("url", "")
                val base = obj.optString("base_url", url).ifBlank { url }
                val lan = obj.optString("lan_url", base).ifBlank { base }
                val ts = obj.optString("tailscale_url", "")
                val token = obj.optString("token", "")
                if (token.isBlank() || (lan.isBlank() && ts.isBlank() && base.isBlank())) {
                    null
                } else {
                    PairingConfig(
                        baseUrl = base.trimEnd('/'),
                        lanUrl = lan.trimEnd('/'),
                        tailscaleUrl = ts.trimEnd('/'),
                        token = token.trim(),
                    )
                }
            }.getOrNull()
        }
    }
}

data class Overview(
    val activeDevices: Int = 0,
    val totalDevices: Int = 0,
    val blockedQueries24h: Long = 0,
    val totalQueries24h: Long = 0,
    val bypassedQueries24h: Long = 0,
    val bytesSavedEstimate24h: Long = 0,
    val bytesOut24h: Long = 0,
    val bytesIn24h: Long = 0,
    val unreadAlerts: Long = 0,
    val ebpfActive: Boolean = false,
    val datapathMode: String = "",
    val iface: String = "",
    val hostIp: String = "",
    val dnsAddr: String = "",
    val uptimeSeconds: Long = 0,
    val byClass: Map<String, Int> = emptyMap(),
)

data class TrafficTick(
    val ts: Long,
    val bytesOutPerSec: Long,
    val bytesInPerSec: Long,
    val packetsPerSec: Long,
    val activeFlows: Int,
)

data class DeviceSummary(
    val id: String,
    val primaryMac: String,
    val currentIp: String,
    val hostname: String,
    val vendor: String,
    val deviceType: String,
    val policyClass: String,
    val customName: String,
    val isQuarantined: Boolean,
    val isLanOnly: Boolean,
    val blockTelemetry: Boolean,
    val arpIntercept: Boolean,
    val bypassUntil: Long,
    val firstSeen: Long,
    val lastSeen: Long,
    val effectiveFlags: Int,
    val bytesOut24h: Long,
    val bytesIn24h: Long,
    val blockedDns24h: Long,
    val totalDns24h: Long,
    val bypassedDns24h: Long,
    val activeBypass: Boolean,
    val bypassRemainingS: Long,
) {
    val displayName: String
        get() = when {
            customName.isNotBlank() -> customName
            hostname.isNotBlank() -> hostname
            vendor.isNotBlank() && vendor != "Unknown" -> "$vendor device"
            else -> primaryMac
        }
}

data class Destination(
    val dstIp: String,
    val dstPort: Int,
    val proto: String,
    val countryCode: String,
    val asnOrg: String,
    val domain: String,
    val bytesOut: Long,
    val bytesIn: Long,
    val bytes: Long,
    val packets: Long,
)

data class DnsLogItem(
    val ts: Long,
    val domain: String,
    val qtype: String,
    val category: String,
    val action: String,
)

data class DomainOverride(
    val domain: String,
    val action: String,
    val createdAt: Long,
)

data class BypassDomain(
    val domain: String,
    val category: String,
    val count: Long,
    val alwaysAllow: Boolean,
)

data class DeviceDetail(
    val device: DeviceSummary,
    val plainSummary: String,
    val blockedToday: Long,
    val totalToday: Long,
    val topDestinations: List<Destination>,
    val recentDns: List<DnsLogItem>,
    val overrides: List<DomainOverride>,
    val bypassDomains: List<BypassDomain>,
    val macs: List<String>,
)

data class AlertItem(
    val id: Long,
    val ts: Long,
    val deviceId: String,
    val alertType: String,
    val severity: String,
    val title: String,
    val plainMessage: String,
    val isRead: Boolean,
    val primaryDeviceId: String = "",
)

data class ScheduleItem(
    val id: String,
    val name: String,
    val targetType: String,
    val targetId: String,
    val action: String,
    val startHhmm: String,
    val endHhmm: String,
    val daysMask: Int,
    val enabled: Boolean,
)

data class ReceiptData(
    val windowStart: Long,
    val windowEnd: Long,
    val blockedTotal: Long,
    val allowedTotal: Long,
    val bypassedTotal: Long,
    val bytesSavedEstimate: Long,
    val blockedByCategory: Map<String, Long>,
    val topBlockedDomains: List<Pair<String, Long>>,
    val topNightTalkers: List<Triple<String, String, Long>>,
    val perDevice: List<DeviceHygiene>,
)

data class DeviceHygiene(
    val deviceId: String,
    val deviceName: String,
    val policyClass: String,
    val blockedTotal: Long,
    val bytesOut: Long,
    val bytesIn: Long,
    val hygieneScore: Int,
    val hygieneNote: String,
)

data class LocalDnsEvent(
    val tsMillis: Long,
    val domain: String,
    val qtype: String,
    val action: String, // blocked | allowed | cached | cname-cloak | bypassed
    val category: String,
    val latencyMs: Long,
)

data class LocalShieldStats(
    val running: Boolean = false,
    val totalQueries: Long = 0,
    val blockedQueries: Long = 0,
    val cachedQueries: Long = 0,
    val ruleCount: Int = 0,
    val upstreamMode: String = "UDP 1.1.1.1",
    val bypassUntilSec: Long = 0,
    val recentEvents: List<LocalDnsEvent> = emptyList(),
)

data class LanPeer(
    val ip: String,
    val name: String,
    val serviceType: String,
    val source: String, // mDNS | SSDP | Probe
    val macHint: String = "",
)

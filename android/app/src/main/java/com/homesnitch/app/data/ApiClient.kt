package com.homesnitch.app.data

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

class ApiException(val status: Int, val code: String, message: String) : IOException(message)

class ApiClient(
    private val context: Context,
    private val prefs: SecurePrefs,
) {
    private val http = OkHttpClient.Builder()
        .connectTimeout(3, TimeUnit.SECONDS)
        .readTimeout(12, TimeUnit.SECONDS)
        .writeTimeout(10, TimeUnit.SECONDS)
        .build()

    private val probeHttp = OkHttpClient.Builder()
        .connectTimeout(900, TimeUnit.MILLISECONDS)
        .readTimeout(900, TimeUnit.MILLISECONDS)
        .build()

    private val activeRouteRef = AtomicReference("unpaired")
    private var cachedBaseUrl: String = ""
    private var cachedAtMs: Long = 0L

    val activeRouteLabel: String
        get() = activeRouteRef.get()

    fun isOnWifiOrEthernet(): Boolean {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return false
        val net = cm.activeNetwork ?: return false
        val caps = cm.getNetworkCapabilities(net) ?: return false
        return caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
    }

    /**
     * Automatically selects the fastest reachable daemon URL:
     * - On home Wi-Fi: probes LAN URL first, falls back to Base URL / Tailscale URL.
     * - On cellular / roaming: prefers Tailscale URL first, falls back to Base / LAN.
     */
    suspend fun resolveActiveBaseUrl(forceRefresh: Boolean = false): String = withContext(Dispatchers.IO) {
        val cfg = prefs.getPairing()
        if (!cfg.isConfigured) {
            activeRouteRef.set("unpaired")
            return@withContext ""
        }
        val now = System.currentTimeMillis()
        if (!forceRefresh && cachedBaseUrl.isNotBlank() && now - cachedAtMs < 20_000L) {
            return@withContext cachedBaseUrl
        }
        val candidates = selectOrderedCandidates(cfg, isOnWifiOrEthernet())
        for ((label, url) in candidates) {
            if (probeHealth(url)) {
                cachedBaseUrl = url
                cachedAtMs = now
                activeRouteRef.set(label)
                return@withContext url
            }
        }
        val fallback = candidates.firstOrNull()?.second ?: ""
        activeRouteRef.set("offline")
        fallback
    }

    private fun probeHealth(baseUrl: String): Boolean {
        val req = Request.Builder().url("$baseUrl/api/v1/health").get().build()
        return runCatching {
            probeHttp.newCall(req).execute().use { it.isSuccessful }
        }.getOrDefault(false)
    }

    fun invalidateEndpointCache() {
        cachedBaseUrl = ""
        cachedAtMs = 0L
    }

    private suspend fun requestJson(
        method: String,
        path: String,
        body: JSONObject? = null,
    ): String = withContext(Dispatchers.IO) {
        val cfg = prefs.getPairing()
        if (!cfg.isConfigured) throw ApiException(401, "unpaired", "Pair with your HomeSnitch box first.")
        val base = resolveActiveBaseUrl()
        if (base.isBlank()) throw ApiException(0, "unpaired", "No daemon URL configured.")

        val reqBody = body?.toString()?.toRequestBody("application/json; charset=utf-8".toMediaType())
        val builder = Request.Builder()
            .url("$base$path")
            .header("Authorization", "Bearer ${cfg.token}")
            .header("Accept", "application/json")
        when (method.uppercase()) {
            "GET" -> builder.get()
            "POST" -> builder.post(reqBody ?: "{}".toRequestBody("application/json".toMediaType()))
            "PUT" -> builder.put(reqBody ?: "{}".toRequestBody("application/json".toMediaType()))
            "PATCH" -> builder.patch(reqBody ?: "{}".toRequestBody("application/json".toMediaType()))
            "DELETE" -> if (reqBody != null) builder.delete(reqBody) else builder.delete()
        }

        val resp = try {
            http.newCall(builder.build()).execute()
        } catch (e: IOException) {
            invalidateEndpointCache()
            throw e
        }
        resp.use { r ->
            val raw = r.body?.string().orEmpty()
            if (!r.isSuccessful) {
                val errObj = runCatching { JSONObject(raw) }.getOrNull()
                val code = errObj?.optString("error", "http_${r.code}") ?: "http_${r.code}"
                val msg = errObj?.optString("message", "").takeUnless { it.isNullOrBlank() }
                    ?: "Request failed (HTTP ${r.code})"
                throw ApiException(r.code, code, msg)
            }
            raw
        }
    }

    suspend fun fetchOverview(): Overview {
        val o = JSONObject(requestJson("GET", "/api/v1/overview"))
        val byCls = mutableMapOf<String, Int>()
        o.optJSONObject("by_class")?.let { m ->
            m.keys().forEach { k -> byCls[k] = m.optInt(k, 0) }
        }
        return Overview(
            activeDevices = o.optInt("active_devices"),
            totalDevices = o.optInt("total_devices"),
            blockedQueries24h = o.optLong("blocked_queries_24h"),
            totalQueries24h = o.optLong("total_queries_24h"),
            bypassedQueries24h = o.optLong("bypassed_queries_24h"),
            bytesSavedEstimate24h = o.optLong("bytes_saved_estimate_24h"),
            bytesOut24h = o.optLong("bytes_out_24h"),
            bytesIn24h = o.optLong("bytes_in_24h"),
            unreadAlerts = o.optLong("unread_alerts"),
            ebpfActive = o.optBoolean("ebpf_active"),
            datapathMode = o.optString("datapath_mode", ""),
            iface = o.optString("interface"),
            hostIp = o.optString("host_ip"),
            dnsAddr = o.optString("dns_addr"),
            uptimeSeconds = o.optLong("uptime_seconds"),
            byClass = byCls,
        )
    }

    suspend fun fetchDevices(policyClass: String? = null, query: String? = null): List<DeviceSummary> {
        val params = mutableListOf<String>()
        if (!policyClass.isNullOrBlank()) params += "class=${policyClass}"
        if (!query.isNullOrBlank()) params += "q=${java.net.URLEncoder.encode(query, "UTF-8")}"
        val suffix = if (params.isEmpty()) "" else "?" + params.joinToString("&")
        val root = JSONObject(requestJson("GET", "/api/v1/devices$suffix"))
        val arr = root.optJSONArray("devices") ?: JSONArray()
        return List(arr.length()) { i -> parseDevice(arr.getJSONObject(i)) }
    }

    suspend fun fetchDeviceDetail(id: String): DeviceDetail {
        val root = JSONObject(requestJson("GET", "/api/v1/devices/$id"))
        val summary = root.optJSONObject("summary")?.let { parseDevice(it) } ?: parseDevice(root)

        val destArr = root.optJSONArray("top_destinations") ?: JSONArray()
        val dests = List(destArr.length()) { i ->
            val d = destArr.getJSONObject(i)
            Destination(
                dstIp = d.optString("dst_ip"),
                dstPort = d.optInt("dst_port"),
                proto = d.optString("proto"),
                countryCode = d.optString("country_code"),
                asnOrg = d.optString("asn_org"),
                domain = d.optString("domain"),
                bytesOut = d.optLong("bytes_out"),
                bytesIn = d.optLong("bytes_in"),
                bytes = d.optLong("bytes"),
                packets = d.optLong("packets"),
            )
        }
        val dnsArr = root.optJSONArray("recent_dns") ?: JSONArray()
        val logs = List(dnsArr.length()) { i ->
            val l = dnsArr.getJSONObject(i)
            DnsLogItem(
                ts = l.optLong("ts"),
                domain = l.optString("domain"),
                qtype = l.optString("qtype"),
                category = l.optString("category"),
                action = l.optString("action"),
            )
        }
        val ovArr = root.optJSONArray("overrides") ?: JSONArray()
        val ovs = List(ovArr.length()) { i ->
            val o = ovArr.getJSONObject(i)
            DomainOverride(
                domain = o.optString("domain"),
                action = o.optString("action"),
                createdAt = o.optLong("created_at"),
            )
        }
        val bpArr = root.optJSONArray("bypass_domains") ?: JSONArray()
        val bps = List(bpArr.length()) { i ->
            val b = bpArr.getJSONObject(i)
            BypassDomain(
                domain = b.optString("domain"),
                category = b.optString("category"),
                count = b.optLong("count"),
                alwaysAllow = b.optBoolean("always_allow"),
            )
        }
        val macArr = root.optJSONArray("macs") ?: JSONArray()
        val macs = List(macArr.length()) { i -> macArr.optString(i) }

        return DeviceDetail(
            device = summary,
            plainSummary = root.optString("plain_summary"),
            blockedToday = root.optLong("blocked_today"),
            totalToday = root.optLong("total_today"),
            topDestinations = dests,
            recentDns = logs,
            overrides = ovs,
            bypassDomains = bps,
            macs = macs,
        )
    }

    suspend fun patchDevicePolicy(
        id: String,
        quarantined: Boolean? = null,
        lanOnly: Boolean? = null,
        blockTelemetry: Boolean? = null,
        policyClass: String? = null,
        customName: String? = null,
    ) {
        val body = JSONObject()
        quarantined?.let { body.put("is_quarantined", it) }
        lanOnly?.let { body.put("is_lan_only", it) }
        blockTelemetry?.let { body.put("block_telemetry", it) }
        policyClass?.let { body.put("policy_class", it) }
        customName?.let { body.put("custom_name", it) }
        requestJson("PATCH", "/api/v1/devices/$id/policy", body)
    }

    suspend fun startBypass(id: String, minutes: Int = 15) {
        requestJson("POST", "/api/v1/devices/$id/bypass", JSONObject().put("minutes", minutes))
    }

    suspend fun clearBypass(id: String) {
        requestJson("DELETE", "/api/v1/devices/$id/bypass")
    }

    suspend fun addOverride(id: String, domain: String, action: String) {
        requestJson("POST", "/api/v1/devices/$id/overrides", JSONObject().put("domain", domain).put("action", action))
    }

    suspend fun deleteOverride(id: String, domain: String) {
        requestJson("DELETE", "/api/v1/devices/$id/overrides/${java.net.URLEncoder.encode(domain, "UTF-8")}")
    }

    suspend fun mergeDevices(primaryId: String, secondaryId: String) {
        requestJson("POST", "/api/v1/devices/$primaryId/merge", JSONObject().put("secondary_id", secondaryId))
    }

    suspend fun fetchAlerts(unreadOnly: Boolean = false, severity: String = ""): List<AlertItem> {
        val params = mutableListOf("limit=60")
        if (unreadOnly) params += "unread=1"
        if (severity.isNotBlank()) params += "severity=$severity"
        val root = JSONObject(requestJson("GET", "/api/v1/alerts?" + params.joinToString("&")))
        val arr = root.optJSONArray("alerts") ?: JSONArray()
        return List(arr.length()) { i -> parseAlert(arr.getJSONObject(i)) }
    }

    suspend fun markAlertRead(id: Long) {
        requestJson("POST", "/api/v1/alerts/$id/read")
    }

    suspend fun markAllAlertsRead() {
        requestJson("POST", "/api/v1/alerts/read-all")
    }

    suspend fun fetchReceipt(): ReceiptData {
        val o = JSONObject(requestJson("GET", "/api/v1/receipt/weekly"))
        val byCat = mutableMapOf<String, Long>()
        o.optJSONObject("blocked_by_category")?.let { m -> m.keys().forEach { k -> byCat[k] = m.optLong(k) } }
        val topDomArr = o.optJSONArray("top_blocked_domains") ?: JSONArray()
        val topDoms = List(topDomArr.length()) { i ->
            val d = topDomArr.getJSONObject(i)
            d.optString("domain") to d.optLong("count")
        }
        val ntArr = o.optJSONArray("top_night_talkers") ?: JSONArray()
        val nts = List(ntArr.length()) { i ->
            val n = ntArr.getJSONObject(i)
            Triple(n.optString("device_id"), n.optString("device_name"), n.optLong("count"))
        }
        val devArr = o.optJSONArray("per_device") ?: JSONArray()
        val devs = List(devArr.length()) { i ->
            val d = devArr.getJSONObject(i)
            DeviceHygiene(
                deviceId = d.optString("device_id"),
                deviceName = d.optString("device_name"),
                policyClass = d.optString("policy_class"),
                blockedTotal = d.optLong("blocked_total"),
                bytesOut = d.optLong("bytes_out"),
                bytesIn = d.optLong("bytes_in"),
                hygieneScore = d.optInt("hygiene_score"),
                hygieneNote = d.optString("hygiene_note"),
            )
        }
        return ReceiptData(
            windowStart = o.optLong("window_start"),
            windowEnd = o.optLong("window_end"),
            blockedTotal = o.optLong("blocked_total"),
            allowedTotal = o.optLong("allowed_total"),
            bypassedTotal = o.optLong("bypassed_total"),
            bytesSavedEstimate = o.optLong("bytes_saved_estimate"),
            blockedByCategory = byCat,
            topBlockedDomains = topDoms,
            topNightTalkers = nts,
            perDevice = devs,
        )
    }

    suspend fun fetchSchedules(): List<ScheduleItem> {
        val root = JSONObject(requestJson("GET", "/api/v1/schedules"))
        val arr = root.optJSONArray("schedules") ?: JSONArray()
        return List(arr.length()) { i ->
            val s = arr.getJSONObject(i)
            ScheduleItem(
                id = s.optString("id"),
                name = s.optString("name"),
                targetType = s.optString("target_type"),
                targetId = s.optString("target_id"),
                action = s.optString("action"),
                startHhmm = s.optString("start_hhmm"),
                endHhmm = s.optString("end_hhmm"),
                daysMask = s.optInt("days_mask"),
                enabled = s.optBoolean("enabled"),
            )
        }
    }

    suspend fun createSchedule(name: String, targetType: String, targetId: String, action: String, start: String, end: String) {
        val body = JSONObject()
            .put("name", name)
            .put("target_type", targetType)
            .put("target_id", targetId)
            .put("action", action)
            .put("start_hhmm", start)
            .put("end_hhmm", end)
            .put("days_mask", 127)
            .put("enabled", true)
        requestJson("POST", "/api/v1/schedules", body)
    }

    suspend fun deleteSchedule(id: String) {
        requestJson("DELETE", "/api/v1/schedules/$id")
    }

    suspend fun fetchPlaybooks(): Map<String, Boolean> {
        val root = JSONObject(requestJson("GET", "/api/v1/playbooks"))
        val pb = root.optJSONObject("playbooks") ?: return emptyMap()
        return buildMap { pb.keys().forEach { k -> put(k, pb.optBoolean(k)) } }
    }

    suspend fun setPlaybook(policyClass: String, enabled: Boolean) {
        requestJson("PUT", "/api/v1/playbooks/$policyClass", JSONObject().put("enabled", enabled))
    }

    suspend fun syncAndroidShield(stats: LocalShieldStats, topBlocked: List<Pair<String, Long>>) {
        val cfg = prefs.getPairing()
        if (!cfg.isConfigured) return
        val topArr = JSONArray()
        topBlocked.take(15).forEach { (d, c) ->
            topArr.put(JSONObject().put("domain", d).put("count", c))
        }
        val body = JSONObject()
            .put("device_name", prefs.deviceLabel)
            .put("platform", "android")
            .put("shield_active", stats.running)
            .put("total_queries", stats.totalQueries)
            .put("blocked_count", stats.blockedQueries)
            .put("rules_count", stats.ruleCount)
            .put("top_blocked", topArr)
        requestJson("POST", "/api/v1/android/sync", body)
    }

    fun openLiveWebSocket(
        onOverview: (Overview) -> Unit,
        onTick: (TrafficTick) -> Unit,
        onAlert: (AlertItem) -> Unit,
        onStatus: (String) -> Unit,
    ): WebSocket? {
        val cfg = prefs.getPairing()
        if (!cfg.isConfigured) {
            onStatus("unpaired")
            return null
        }
        val base = cachedBaseUrl.ifBlank { selectOrderedCandidates(cfg, isOnWifiOrEthernet()).firstOrNull()?.second ?: "" }
        if (base.isBlank()) return null
        val wsBase = base.replaceFirst("https://", "wss://").replaceFirst("http://", "ws://")
        val req = Request.Builder()
            .url("$wsBase/api/v1/ws")
            .header("Authorization", "Bearer ${cfg.token}")
            .build()
        return http.newWebSocket(req, object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                onStatus("connected")
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                runCatching {
                    val env = JSONObject(text)
                    val type = env.optString("type")
                    val payload = env.optJSONObject("payload") ?: return@runCatching
                    when (type) {
                        "traffic_tick" -> onTick(
                            TrafficTick(
                                ts = payload.optLong("ts"),
                                bytesOutPerSec = payload.optLong("bytes_out_per_sec"),
                                bytesInPerSec = payload.optLong("bytes_in_per_sec"),
                                packetsPerSec = payload.optLong("packets_per_sec"),
                                activeFlows = payload.optInt("active_flows"),
                            ),
                        )
                        "alert" -> onAlert(parseAlert(payload))
                        "overview" -> {
                            val byCls = mutableMapOf<String, Int>()
                            payload.optJSONObject("by_class")?.let { m ->
                                m.keys().forEach { k -> byCls[k] = m.optInt(k, 0) }
                            }
                            onOverview(
                                Overview(
                                    activeDevices = payload.optInt("active_devices"),
                                    totalDevices = payload.optInt("total_devices"),
                                    blockedQueries24h = payload.optLong("blocked_queries_24h"),
                                    totalQueries24h = payload.optLong("total_queries_24h"),
                                    bypassedQueries24h = payload.optLong("bypassed_queries_24h"),
                                    bytesSavedEstimate24h = payload.optLong("bytes_saved_estimate_24h"),
                                    bytesOut24h = payload.optLong("bytes_out_24h"),
                                    bytesIn24h = payload.optLong("bytes_in_24h"),
                                    unreadAlerts = payload.optLong("unread_alerts"),
                                    ebpfActive = payload.optBoolean("ebpf_active"),
                                    datapathMode = payload.optString("datapath_mode"),
                                    iface = payload.optString("interface"),
                                    hostIp = payload.optString("host_ip"),
                                    dnsAddr = payload.optString("dns_addr"),
                                    uptimeSeconds = payload.optLong("uptime_seconds"),
                                    byClass = byCls,
                                ),
                            )
                        }
                    }
                }
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                onStatus("offline")
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                onStatus("offline")
            }
        })
    }

    companion object {
        fun selectOrderedCandidates(cfg: PairingConfig, preferLan: Boolean): List<Pair<String, String>> {
            val baseLabel = if (cfg.baseUrl == cfg.lanUrl) "lan" else "remote"
            val raw = if (preferLan) {
                listOf("lan" to cfg.lanUrl, baseLabel to cfg.baseUrl, "tailscale" to cfg.tailscaleUrl)
            } else {
                listOf("tailscale" to cfg.tailscaleUrl, baseLabel to cfg.baseUrl, "lan" to cfg.lanUrl)
            }
            val seen = HashSet<String>()
            return raw.filter { (_, url) -> url.isNotBlank() && seen.add(url) }
        }

        private fun parseDevice(d: JSONObject): DeviceSummary = DeviceSummary(
            id = d.optString("id"),
            primaryMac = d.optString("primary_mac"),
            currentIp = d.optString("current_ip"),
            hostname = d.optString("hostname"),
            vendor = d.optString("vendor", "Unknown"),
            deviceType = d.optString("device_type", "Unknown"),
            policyClass = d.optString("policy_class", "D"),
            customName = d.optString("custom_name"),
            isQuarantined = d.optBoolean("is_quarantined"),
            isLanOnly = d.optBoolean("is_lan_only"),
            blockTelemetry = d.optBoolean("block_telemetry", true),
            arpIntercept = d.optBoolean("arp_intercept"),
            bypassUntil = d.optLong("bypass_until"),
            firstSeen = d.optLong("first_seen"),
            lastSeen = d.optLong("last_seen"),
            effectiveFlags = d.optInt("effective_flags"),
            bytesOut24h = d.optLong("bytes_out_24h"),
            bytesIn24h = d.optLong("bytes_in_24h"),
            blockedDns24h = d.optLong("blocked_dns_24h"),
            totalDns24h = d.optLong("total_dns_24h"),
            bypassedDns24h = d.optLong("bypassed_dns_24h"),
            activeBypass = d.optBoolean("active_bypass"),
            bypassRemainingS = d.optLong("bypass_remaining_s"),
        )

        private fun parseAlert(a: JSONObject): AlertItem {
            val meta = a.optJSONObject("metadata")
            return AlertItem(
                id = a.optLong("id"),
                ts = a.optLong("ts"),
                deviceId = a.optString("device_id"),
                alertType = a.optString("alert_type"),
                severity = a.optString("severity", "info"),
                title = a.optString("title"),
                plainMessage = a.optString("plain_message"),
                isRead = a.optBoolean("is_read"),
                primaryDeviceId = meta?.optString("primary_device_id", "") ?: "",
            )
        }
    }
}

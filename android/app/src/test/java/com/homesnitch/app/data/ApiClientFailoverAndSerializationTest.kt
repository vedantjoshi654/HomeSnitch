package com.homesnitch.app.data

import android.content.Context
import android.content.ContextWrapper
import android.content.SharedPreferences
import com.homesnitch.app.vpn.BlocklistStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

private class InMemorySharedPreferences : SharedPreferences {
    private val map = ConcurrentHashMap<String, Any?>()

    override fun getAll(): MutableMap<String, *> = map.toMutableMap()
    override fun getString(key: String?, defValue: String?): String? = (map[key] as? String) ?: defValue
    @Suppress("UNCHECKED_CAST")
    override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? =
        (map[key] as? Set<String>)?.toMutableSet() ?: defValues
    override fun getInt(key: String?, defValue: Int): Int = (map[key] as? Int) ?: defValue
    override fun getLong(key: String?, defValue: Long): Long = (map[key] as? Long) ?: defValue
    override fun getFloat(key: String?, defValue: Float): Float = (map[key] as? Float) ?: defValue
    override fun getBoolean(key: String?, defValue: Boolean): Boolean = (map[key] as? Boolean) ?: defValue
    override fun contains(key: String?): Boolean = key != null && map.containsKey(key)
    override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
    override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}

    override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor {
        private val pending = HashMap<String, Any?>()
        private val removals = HashSet<String>()
        private var clearAll = false

        override fun putString(key: String?, value: String?): SharedPreferences.Editor = apply { if (key != null) pending[key] = value }
        override fun putStringSet(key: String?, values: MutableSet<String>?): SharedPreferences.Editor = apply {
            if (key != null) pending[key] = values?.toSet()
        }
        override fun putInt(key: String?, value: Int): SharedPreferences.Editor = apply { if (key != null) pending[key] = value }
        override fun putLong(key: String?, value: Long): SharedPreferences.Editor = apply { if (key != null) pending[key] = value }
        override fun putFloat(key: String?, value: Float): SharedPreferences.Editor = apply { if (key != null) pending[key] = value }
        override fun putBoolean(key: String?, value: Boolean): SharedPreferences.Editor = apply { if (key != null) pending[key] = value }
        override fun remove(key: String?): SharedPreferences.Editor = apply { if (key != null) removals.add(key) }
        override fun clear(): SharedPreferences.Editor = apply { clearAll = true }
        override fun commit(): Boolean { apply(); return true }
        override fun apply() {
            if (clearAll) map.clear()
            removals.forEach { map.remove(it) }
            pending.forEach { (k, v) -> if (v == null) map.remove(k) else map[k] = v }
        }
    }
}

private class TestAppContext(
    private val prefs: SharedPreferences = InMemorySharedPreferences(),
) : ContextWrapper(null) {
    override fun getSharedPreferences(name: String?, mode: Int): SharedPreferences = prefs
    override fun getApplicationContext(): Context = this
    override fun getSystemService(name: String): Any? = null
}

private class MiniHttpServer(
    private val handler: (method: String, path: String, headers: Map<String, String>, body: String) -> Pair<Int, String>,
) {
    private val server = ServerSocket(0, 32, InetAddress.getByName("127.0.0.1"))
    private val stopped = AtomicBoolean(false)
    val port: Int get() = server.localPort

    private val acceptThread = thread(isDaemon = true) {
        while (!stopped.get()) {
            val sock = runCatching { server.accept() }.getOrNull() ?: break
            thread(isDaemon = true) { handleConn(sock) }
        }
    }

    private fun handleConn(sock: Socket) {
        sock.use { s ->
            s.soTimeout = 3000
            val inp = BufferedInputStream(s.getInputStream())
            val hdrBuf = ByteArrayOutputStream()
            var prev3 = 0; var prev2 = 0; var prev1 = 0
            while (true) {
                val b = inp.read()
                if (b < 0) return
                hdrBuf.write(b)
                if (prev3 == '\r'.code && prev2 == '\n'.code && prev1 == '\r'.code && b == '\n'.code) break
                prev3 = prev2; prev2 = prev1; prev1 = b
            }
            val lines = hdrBuf.toString(Charsets.UTF_8.name()).split("\r\n")
            val reqParts = lines.firstOrNull().orEmpty().split(' ')
            if (reqParts.size < 2) return
            val method = reqParts[0].uppercase()
            val fullPath = reqParts[1].substringBefore('?')
            val headers = HashMap<String, String>()
            var contentLen = 0
            for (i in 1 until lines.size) {
                val line = lines[i]
                val colon = line.indexOf(':')
                if (colon > 0) {
                    val k = line.substring(0, colon).trim().lowercase()
                    val v = line.substring(colon + 1).trim()
                    headers[k] = v
                    if (k == "content-length") contentLen = v.toIntOrNull() ?: 0
                }
            }
            val bodyBytes = ByteArray(contentLen)
            var readOff = 0
            while (readOff < contentLen) {
                val n = inp.read(bodyBytes, readOff, contentLen - readOff)
                if (n < 0) break
                readOff += n
            }
            val bodyStr = String(bodyBytes, 0, readOff, Charsets.UTF_8)
            val (status, respBody) = handler(method, fullPath, headers, bodyStr)
            val payload = respBody.toByteArray(Charsets.UTF_8)
            val head = ("HTTP/1.1 $status OK\r\n" +
                "Content-Type: application/json\r\n" +
                "Content-Length: ${payload.size}\r\n" +
                "Connection: close\r\n\r\n").toByteArray(Charsets.UTF_8)
            s.getOutputStream().apply {
                write(head)
                write(payload)
                flush()
            }
        }
    }

    fun stop() {
        stopped.set(true)
        runCatching { server.close() }
        runCatching { acceptThread.join(300) }
    }
}

class ApiClientFailoverAndSerializationTest {

    private lateinit var failingLanServer: MiniHttpServer
    private lateinit var healthyTsServer: MiniHttpServer
    private val recordedRequests = CopyOnWriteArrayList<Triple<String, String, String>>()

    @Before
    fun setUp() {
        failingLanServer = MiniHttpServer { _, _, _, _ -> 503 to """{"error":"unavailable"}""" }
        healthyTsServer = MiniHttpServer { method, path, headers, body ->
            handleHealthyRequest(method, path, headers, body)
        }
    }

    @After
    fun tearDown() {
        failingLanServer.stop()
        healthyTsServer.stop()
    }

    private fun handleHealthyRequest(
        method: String,
        path: String,
        headers: Map<String, String>,
        body: String,
    ): Pair<Int, String> {
        if (path != "/api/v1/health") {
            val auth = headers["authorization"]
            if (auth != "Bearer tok_real_e2e") {
                return 401 to """{"error":"unauthorized","message":"missing token"}"""
            }
        }
        recordedRequests += Triple(method, path, body)
        return when {
            path == "/api/v1/health" -> 200 to """{"ok":true}"""
            path == "/api/v1/overview" -> 200 to
                """{"active_devices":3,"total_devices":5,"blocked_queries_24h":412,"total_queries_24h":1200,"bypassed_queries_24h":2,"bytes_saved_estimate24h":640000,"bytes_out_24h":1048576,"bytes_in_24h":8388608,"unread_alerts":1,"ebpf_active":false,"datapath_mode":"wfp+npcap","interface":"Wi-Fi","host_ip":"192.168.1.10","dns_addr":":53","uptime_seconds":360,"by_class":{"A":2,"C":3}}"""
            path == "/api/v1/devices" -> 200 to
                """{"devices":[{"id":"dev-1","primary_mac":"aa:bb:cc:dd:ee:01","current_ip":"192.168.1.50","hostname":"porch-cam","vendor":"Hikvision","device_type":"Camera","policy_class":"C","custom_name":"Front Porch","is_quarantined":false,"is_lan_only":true,"block_telemetry":true,"arp_intercept":false,"bypass_until":0,"first_seen":1700000000,"last_seen":1700001000,"effective_flags":6,"bytes_out_24h":50000,"bytes_in_24h":120000,"blocked_dns_24h":88,"total_dns_24h":150,"bypassed_dns_24h":0,"active_bypass":false,"bypass_remaining_s":0}]}"""
            path == "/api/v1/devices/dev-1" -> 200 to
                """{"summary":{"id":"dev-1","primary_mac":"aa:bb:cc:dd:ee:01","current_ip":"192.168.1.50","hostname":"porch-cam","vendor":"Hikvision","device_type":"Camera","policy_class":"C","custom_name":"Front Porch","is_quarantined":false,"is_lan_only":true,"block_telemetry":true,"arp_intercept":false,"bypass_until":0,"first_seen":1700000000,"last_seen":1700001000,"effective_flags":6,"bytes_out_24h":50000,"bytes_in_24h":120000,"blocked_dns_24h":88,"total_dns_24h":150,"bypassed_dns_24h":0,"active_bypass":false,"bypass_remaining_s":0},"plain_summary":"Front Porch uploaded 48.8 KB today.","blocked_today":88,"total_today":150,"top_destinations":[{"dst_ip":"54.1.2.3","dst_port":443,"proto":"TCP","country_code":"US","asn_org":"Amazon AWS","domain":"telemetry.cam.example","bytes_out":40000,"bytes_in":10000,"bytes":50000,"packets":42}],"recent_dns":[{"ts":1700000900,"domain":"telemetry.cam.example","qtype":"A","category":"telemetry","action":"blocked"}],"overrides":[{"domain":"ntp.org","action":"allow","created_at":1700000500}],"bypass_domains":[{"domain":"auth.cam.example","category":"tracking","count":2,"always_allow":false}],"macs":["aa:bb:cc:dd:ee:01"]}"""
            path == "/api/v1/alerts" -> 200 to
                """{"alerts":[{"id":7,"ts":1700000950,"device_id":"dev-1","alert_type":"lateral_scan","severity":"critical","title":"Lateral scan detected","plain_message":"Front Porch probed 8 local ports.","is_read":false,"metadata":{"primary_device_id":"dev-0"}}]}"""
            path == "/api/v1/receipt/weekly" -> 200 to
                """{"window_start":1699400000,"window_end":1700000000,"blocked_total":512,"allowed_total":2048,"bypassed_total":4,"bytes_saved_estimate":1280000,"blocked_by_category":{"telemetry":300,"ads":212},"top_blocked_domains":[{"domain":"doubleclick.net","count":90}],"top_night_talkers":[{"device_id":"dev-1","device_name":"Front Porch","count":75}],"per_device":[{"device_id":"dev-1","device_name":"Front Porch","policy_class":"C","blocked_total":88,"bytes_out":50000,"bytes_in":120000,"hygiene_score":91,"hygiene_note":"Local-only protection active"}]}"""
            path == "/api/v1/devices/dev-1/policy" && method == "PATCH" -> 200 to """{"ok":true}"""
            path == "/api/v1/devices/dev-1/bypass" && method == "POST" -> 200 to """{"bypass_until":1700001900}"""
            path == "/api/v1/android/sync" && method == "POST" -> 200 to """{"ok":true}"""
            else -> 404 to """{"error":"not_found"}"""
        }
    }

    @Test
    fun automaticFailoverAndFullApiRoundTrips(): Unit = runBlocking {
        val prefsStore = InMemorySharedPreferences()
        val ctx = TestAppContext(prefsStore)
        val prefs = SecurePrefs(ctx, prefsStore)
        val cfg = PairingConfig(
            baseUrl = "http://127.0.0.1:${failingLanServer.port}",
            lanUrl = "http://127.0.0.1:${failingLanServer.port}",
            tailscaleUrl = "http://127.0.0.1:${healthyTsServer.port}",
            token = "tok_real_e2e",
        )
        prefs.savePairing(cfg)
        prefs.deviceLabel = "Pixel Test"

        val client = ApiClient(ctx, prefs)
        val activeUrl = client.resolveActiveBaseUrl(forceRefresh = true)
        assertEquals("http://127.0.0.1:${healthyTsServer.port}", activeUrl)
        assertEquals("tailscale", client.activeRouteLabel)

        val ov = client.fetchOverview()
        assertEquals(3, ov.activeDevices)
        assertEquals("wfp+npcap", ov.datapathMode)
        assertEquals(412L, ov.blockedQueries24h)

        val devs = client.fetchDevices()
        assertEquals(1, devs.size)
        assertEquals("Front Porch", devs[0].displayName)
        assertEquals(true, devs[0].isLanOnly)

        val detail = client.fetchDeviceDetail("dev-1")
        assertEquals("telemetry.cam.example", detail.topDestinations[0].domain)
        assertEquals("Amazon AWS", detail.topDestinations[0].asnOrg)
        assertEquals("auth.cam.example", detail.bypassDomains[0].domain)

        val alerts = client.fetchAlerts()
        assertEquals("critical", alerts[0].severity)
        assertEquals("dev-0", alerts[0].primaryDeviceId)

        val receipt = client.fetchReceipt()
        assertEquals(512L, receipt.blockedTotal)
        assertEquals(91, receipt.perDevice[0].hygieneScore)

        client.patchDevicePolicy("dev-1", quarantined = true)
        client.startBypass("dev-1", 15)
        client.syncAndroidShield(
            LocalShieldStats(running = true, totalQueries = 50, blockedQueries = 12, ruleCount = 195000),
            listOf("doubleclick.net" to 12L),
        )

        val patch = recordedRequests.first { it.second == "/api/v1/devices/dev-1/policy" }
        assertTrue(JSONObject(patch.third).getBoolean("is_quarantined"))
        val bypass = recordedRequests.first { it.second == "/api/v1/devices/dev-1/bypass" }
        assertEquals(15, JSONObject(bypass.third).getInt("minutes"))
        val sync = recordedRequests.first { it.second == "/api/v1/android/sync" }
        assertEquals("Pixel Test", JSONObject(sync.third).getString("device_name"))
    }

    @Test
    fun concurrentBlocklistReadsDuringAtomicSwapAreSafe(): Unit = runBlocking {
        val store = BlocklistStore(context = null)
        store.loadRulesForTest(listOf("ads.concurrent.example" to "ads"))

        val jobs = (1..12).map { worker ->
            async(Dispatchers.Default) {
                repeat(200) { i ->
                    if (worker == 0 && i % 25 == 0) {
                        store.loadRulesForTest(listOf("ads.concurrent.example" to "ads", "extra$i.example" to "tracking"))
                    } else {
                        val res = store.decide("sub.ads.concurrent.example", bypassActive = false)
                        assertEquals("blocked", res.action)
                    }
                }
            }
        }
        jobs.awaitAll()
    }
}

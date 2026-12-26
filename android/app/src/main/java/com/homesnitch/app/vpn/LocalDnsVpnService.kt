package com.homesnitch.app.vpn

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.LruCache
import androidx.core.app.NotificationCompat
import com.homesnitch.app.HomeSnitchApp
import com.homesnitch.app.MainActivity
import com.homesnitch.app.R
import com.homesnitch.app.data.LocalDnsEvent
import com.homesnitch.app.data.LocalShieldStats
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import javax.net.SocketFactory

class LocalDnsVpnService : VpnService() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tunFd: ParcelFileDescriptor? = null
    private var loopJob: Job? = null
    private var syncJob: Job? = null

    private val writeLock = Any()
    private val sem = Semaphore(32)
    private val totalCounter = AtomicLong(0)
    private val blockedCounter = AtomicLong(0)
    private val cachedCounter = AtomicLong(0)
    private val topBlockedCounts = ConcurrentHashMap<String, Long>()
    private val recentEvents = ArrayDeque<LocalDnsEvent>(80)

    private data class CachedReply(val wire: ByteArray, val expiresAtMs: Long)
    private val dnsCache = LruCache<String, CachedReply>(4096)

    private lateinit var dohClient: OkHttpClient

    override fun onCreate() {
        super.onCreate()
        // Custom SocketFactory calls VpnService.protect() so DoH requests never loop into TUN.
        val protectedFactory = object : SocketFactory() {
            private val delegate = getDefault()
            override fun createSocket(): Socket = delegate.createSocket().also { protect(it) }
            override fun createSocket(host: String, port: Int): Socket = delegate.createSocket(host, port).also { protect(it) }
            override fun createSocket(host: String, port: Int, localHost: InetAddress, localPort: Int): Socket =
                delegate.createSocket(host, port, localHost, localPort).also { protect(it) }
            override fun createSocket(host: InetAddress, port: Int): Socket =
                delegate.createSocket(host, port).also { protect(it) }
            override fun createSocket(address: InetAddress, port: Int, localAddress: InetAddress, localPort: Int): Socket =
                delegate.createSocket(address, port, localAddress, localPort).also { protect(it) }
        }
        dohClient = OkHttpClient.Builder()
            .socketFactory(protectedFactory)
            .connectTimeout(3, TimeUnit.SECONDS)
            .readTimeout(4, TimeUnit.SECONDS)
            .build()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                (application as HomeSnitchApp).prefs.shieldDesiredOn = false
                stopShield()
                return START_NOT_STICKY
            }
            ACTION_REFRESH_RULES -> {
                updateStats()
                return START_STICKY
            }
        }
        (application as HomeSnitchApp).prefs.shieldDesiredOn = true
        startShield()
        return START_STICKY
    }

    private fun startShield() {
        startForegroundCompat(buildNotification())
        if (tunFd != null && loopJob?.isActive == true) {
            updateStats()
            return
        }
        val app = application as HomeSnitchApp
        val builder = Builder()
            .setSession("HomeSnitch DNS Shield")
            .setMtu(1500)
            .addAddress("10.255.255.2", 32)
            .addDnsServer("10.255.255.1")
            .addRoute("10.255.255.1", 32)

        // Also intercept IPv6 DNS traffic on dual-stack mobile/Wi-Fi networks.
        runCatching {
            builder.addAddress("fd00:255:255::2", 128)
                .addDnsServer("fd00:255:255::1")
                .addRoute("fd00:255:255::1", 128)
        }
        runCatching { builder.addDisallowedApplication(packageName) }
        for (pkg in app.prefs.excludedApps) {
            if (pkg.isNotBlank() && pkg != packageName) {
                runCatching { builder.addDisallowedApplication(pkg) }
            }
        }

        val pfd = runCatching { builder.establish() }.getOrNull()
        if (pfd == null) {
            stopSelf()
            return
        }
        tunFd = pfd
        _statsFlow.value = _statsFlow.value.copy(running = true)
        updateStats()

        loopJob?.cancel()
        loopJob = scope.launch {
            runPacketLoop(pfd)
        }
        syncJob?.cancel()
        syncJob = scope.launch {
            while (isActive) {
                kotlinx.coroutines.delay(45_000L)
                runCatching {
                    val top = topBlockedCounts.entries
                        .sortedByDescending { it.value }
                        .take(15)
                        .map { it.key to it.value }
                    app.api.syncAndroidShield(_statsFlow.value, top)
                }
            }
        }
    }

    private suspend fun runPacketLoop(pfd: ParcelFileDescriptor) {
        val input = FileInputStream(pfd.fileDescriptor)
        val output = FileOutputStream(pfd.fileDescriptor)
        val buf = ByteArray(4096)

        while (scope.isActive) {
            val len = runCatching { input.read(buf) }.getOrDefault(-1)
            if (len < 0) break
            if (len < 28) continue
            val copy = buf.copyOfRange(0, len)
            val parsed = DnsPacketParser.parsePacket(copy, len) ?: continue
            if (parsed.dstPort != 53) continue

            scope.launch {
                sem.withPermit {
                    handleDnsPacket(parsed, output)
                }
            }
        }
    }

    private suspend fun handleDnsPacket(pkt: DnsPacketParser.ParsedUdpDnsPacket, output: FileOutputStream) {
        val t0 = System.nanoTime()
        val app = application as HomeSnitchApp
        val q = pkt.query
        val nowSec = System.currentTimeMillis() / 1000L
        val bypassActive = app.prefs.localBypassUntilSec > nowSec
        totalCounter.incrementAndGet()

        val dec = app.blocklist.decide(q.qname, bypassActive)
        if (dec.action == "blocked") {
            blockedCounter.incrementAndGet()
            topBlockedCounts.merge(q.qname, 1L) { a, b -> a + b }
            val dnsReply = DnsPacketParser.buildBlockedDnsResponse(pkt.dnsPayload, q, nxdomain = dec.nxdomain)
            val wire = DnsPacketParser.wrapUdpResponse(pkt, dnsReply)
            writePacket(output, wire)
            recordEvent(q.qname, qtypeLabel(q.qtype), "blocked", dec.category, t0)
            return
        }

        // Check in-memory TTL cache before hitting the network.
        val cacheKey = "${q.qname}|${q.qtype}"
        val nowMs = System.currentTimeMillis()
        val cached = synchronized(dnsCache) { dnsCache.get(cacheKey) }
        if (cached != null && nowMs < cached.expiresAtMs) {
            cachedCounter.incrementAndGet()
            val reply = cached.wire.copyOf()
            reply[0] = ((q.txId ushr 8) and 0xFF).toByte()
            reply[1] = (q.txId and 0xFF).toByte()
            writePacket(output, DnsPacketParser.wrapUdpResponse(pkt, reply))
            recordEvent(q.qname, qtypeLabel(q.qtype), "cached", dec.category, t0)
            return
        }

        // Forward upstream via DoH or protected UDP socket.
        val upstreamWire = forwardUpstream(pkt.dnsPayload, app)
        if (upstreamWire == null) {
            val servFail = DnsPacketParser.buildBlockedDnsResponse(pkt.dnsPayload, q, nxdomain = false)
            servFail[3] = (servFail[3].toInt() or 0x02).toByte() // SERVFAIL
            writePacket(output, DnsPacketParser.wrapUdpResponse(pkt, servFail))
            return
        }

        // CNAME cloaking check: inspect returned CNAME targets against the blocklist.
        if (dec.action == "allowed" && !bypassActive) {
            val cnames = DnsPacketParser.extractCnameTargets(upstreamWire)
            val cloaked = cnames.firstOrNull { app.blocklist.decide(it, false).action == "blocked" }
            if (cloaked != null) {
                blockedCounter.incrementAndGet()
                topBlockedCounts.merge(q.qname, 1L) { a, b -> a + b }
                val sink = DnsPacketParser.buildBlockedDnsResponse(pkt.dnsPayload, q)
                writePacket(output, DnsPacketParser.wrapUdpResponse(pkt, sink))
                recordEvent(q.qname, qtypeLabel(q.qtype), "cname-cloak", "cname-cloak", t0)
                return
            }
        }

        val cachedCopy = upstreamWire.copyOf()
        synchronized(dnsCache) { dnsCache.put(cacheKey, CachedReply(cachedCopy, nowMs + 45_000L)) }

        upstreamWire[0] = ((q.txId ushr 8) and 0xFF).toByte()
        upstreamWire[1] = (q.txId and 0xFF).toByte()
        writePacket(output, DnsPacketParser.wrapUdpResponse(pkt, upstreamWire))
        recordEvent(q.qname, qtypeLabel(q.qtype), dec.action, dec.category, t0)
    }

    private fun forwardUpstream(dnsWire: ByteArray, app: HomeSnitchApp): ByteArray? {
        if (app.prefs.useDoHUpstream) {
            val dohRes = runCatching { forwardDoH(dnsWire, app.prefs.dohEndpoint) }.getOrNull()
            if (dohRes != null) return dohRes
        }
        val targetIp = resolveUdpUpstreamIp(app)
        return runCatching { forwardUdp(dnsWire, targetIp) }.getOrNull()
    }

    private fun resolveUdpUpstreamIp(app: HomeSnitchApp): String {
        val cfg = app.prefs.getPairing()
        // If on LAN Wi-Fi and daemon is paired, try routing DNS through home daemon!
        if (cfg.isConfigured && app.api.isOnWifiOrEthernet() && cfg.lanUrl.isNotBlank()) {
            val host = cfg.lanUrl.removePrefix("http://").removePrefix("https://").substringBefore(':')
            if (host.matches(Regex("\\d+\\.\\d+\\.\\d+\\.\\d+"))) {
                return host
            }
        }
        return app.prefs.udpUpstream.ifBlank { "1.1.1.1" }
    }

    private fun forwardDoH(dnsWire: ByteArray, endpoint: String): ByteArray? {
        val req = Request.Builder()
            .url(endpoint)
            .header("Content-Type", "application/dns-message")
            .header("Accept", "application/dns-message")
            .post(dnsWire.toRequestBody("application/dns-message".toMediaType()))
            .build()
        dohClient.newCall(req).execute().use { resp ->
            if (!resp.isSuccessful) return null
            val bytes = resp.body?.bytes() ?: return null
            return if (bytes.size >= 12) bytes else null
        }
    }

    private fun forwardUdp(dnsWire: ByteArray, upstreamIp: String): ByteArray? {
        DatagramSocket().use { sock ->
            if (!protect(sock)) return null
            sock.soTimeout = 2500
            val addr = InetAddress.getByName(upstreamIp)
            sock.send(DatagramPacket(dnsWire, dnsWire.size, addr, 53))
            val rx = ByteArray(4096)
            val pkt = DatagramPacket(rx, rx.size)
            sock.receive(pkt)
            return if (pkt.length >= 12) rx.copyOf(pkt.length) else null
        }
    }

    private fun writePacket(output: FileOutputStream, pkt: ByteArray) {
        synchronized(writeLock) {
            runCatching { output.write(pkt) }
        }
    }

    private fun recordEvent(domain: String, qtype: String, action: String, category: String, t0Ns: Long) {
        val latencyMs = ((System.nanoTime() - t0Ns) / 1_000_000L).coerceAtLeast(0L)
        synchronized(recentEvents) {
            if (recentEvents.size >= 75) recentEvents.removeLast()
            recentEvents.addFirst(
                LocalDnsEvent(
                    tsMillis = System.currentTimeMillis(),
                    domain = domain,
                    qtype = qtype,
                    action = action,
                    category = category,
                    latencyMs = latencyMs,
                ),
            )
        }
        updateStats()
    }

    private fun updateStats() {
        val app = application as HomeSnitchApp
        val mode = if (app.prefs.useDoHUpstream) "DoH (${app.prefs.dohEndpoint.removePrefix("https://").substringBefore('/')})" else "UDP ${app.prefs.udpUpstream}"
        val eventsSnap = synchronized(recentEvents) { recentEvents.toList() }
        val st = LocalShieldStats(
            running = tunFd != null,
            totalQueries = totalCounter.get(),
            blockedQueries = blockedCounter.get(),
            cachedQueries = cachedCounter.get(),
            ruleCount = app.blocklist.ruleCount,
            upstreamMode = mode,
            bypassUntilSec = app.prefs.localBypassUntilSec,
            recentEvents = eventsSnap,
        )
        _statsFlow.value = st
        if (st.running) {
            getSystemService(NotificationManager::class.java)?.notify(NOTIF_ID, buildNotification())
        }
    }

    private fun buildNotification(): Notification {
        val openIntent = PendingIntent.getActivity(
            this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val pauseIntent = PendingIntent.getService(
            this, 1, Intent(this, LocalDnsVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val blocked = blockedCounter.get()
        val total = totalCounter.get()
        return NotificationCompat.Builder(this, HomeSnitchApp.CHANNEL_SHIELD)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle("HomeSnitch DNS Shield Active")
            .setContentText("Blocked $blocked of $total queries · ${(application as HomeSnitchApp).blocklist.ruleCount} rules")
            .setContentIntent(openIntent)
            .addAction(0, "Pause", pauseIntent)
            .setOngoing(true)
            .setSilent(true)
            .build()
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIF_ID, notification, android.content.pm.ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notification)
        }
    }

    private fun stopShield() {
        loopJob?.cancel()
        syncJob?.cancel()
        runCatching { tunFd?.close() }
        tunFd = null
        _statsFlow.value = _statsFlow.value.copy(running = false)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        loopJob?.cancel()
        syncJob?.cancel()
        runCatching { tunFd?.close() }
        tunFd = null
        _statsFlow.value = _statsFlow.value.copy(running = false)
        scope.cancel()
        super.onDestroy()
    }

    override fun onRevoke() {
        (application as HomeSnitchApp).prefs.shieldDesiredOn = false
        stopShield()
    }

    private fun qtypeLabel(qt: Int): String = when (qt) {
        DnsPacketParser.TYPE_A -> "A"
        DnsPacketParser.TYPE_AAAA -> "AAAA"
        DnsPacketParser.TYPE_CNAME -> "CNAME"
        DnsPacketParser.TYPE_HTTPS -> "HTTPS"
        DnsPacketParser.TYPE_SVCB -> "SVCB"
        else -> "T$qt"
    }

    companion object {
        const val ACTION_START = "com.homesnitch.app.VPN_START"
        const val ACTION_STOP = "com.homesnitch.app.VPN_STOP"
        const val ACTION_REFRESH_RULES = "com.homesnitch.app.VPN_REFRESH"
        private const val NOTIF_ID = 1001

        private val _statsFlow = MutableStateFlow(LocalShieldStats())
        val statsFlow: StateFlow<LocalShieldStats> = _statsFlow.asStateFlow()

        fun start(context: Context) {
            val intent = Intent(context, LocalDnsVpnService::class.java).setAction(ACTION_START)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, LocalDnsVpnService::class.java).setAction(ACTION_STOP)
            context.startService(intent)
        }
    }
}

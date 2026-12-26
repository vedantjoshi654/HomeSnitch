package com.homesnitch.app.discovery

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import com.homesnitch.app.data.LanPeer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.util.concurrent.ConcurrentHashMap

/**
 * Discovers devices on the phone's current Wi-Fi LAN using Android's native
 * NsdManager (mDNS) and SSDP M-SEARCH multicast so users get instant local
 * visibility even when travelling without a home Linux/Windows box.
 */
class AndroidLanScanner(private val context: Context) {

    suspend fun scan(timeoutMs: Long = 3500L): List<LanPeer> = withContext(Dispatchers.IO) {
        val found = ConcurrentHashMap<String, LanPeer>()
        val wifi = context.applicationContext.getSystemService(WifiManager::class.java)
        val lock = wifi?.createMulticastLock("homesnitch_lan_scan")?.apply {
            setReferenceCounted(false)
            runCatching { acquire() }
        }

        val nsd = context.getSystemService(NsdManager::class.java)
        val serviceTypes = listOf(
            "_googlecast._tcp.",
            "_airplay._tcp.",
            "_ipp._tcp.",
            "_http._tcp.",
            "_ssh._tcp.",
            "_smb._tcp.",
        )
        val listeners = mutableListOf<NsdManager.DiscoveryListener>()

        if (nsd != null) {
            for (svc in serviceTypes) {
                val listener = object : NsdManager.DiscoveryListener {
                    override fun onDiscoveryStarted(regType: String?) {}
                    override fun onDiscoveryStopped(serviceType: String?) {}
                    override fun onStartDiscoveryFailed(serviceType: String?, errorCode: Int) {}
                    override fun onStopDiscoveryFailed(serviceType: String?, errorCode: Int) {}
                    override fun onServiceLost(serviceInfo: NsdServiceInfo?) {}
                    override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                        runCatching {
                            nsd.resolveService(serviceInfo, object : NsdManager.ResolveListener {
                                override fun onResolveFailed(si: NsdServiceInfo?, err: Int) {}
                                override fun onServiceResolved(resolved: NsdServiceInfo) {
                                    val ip = resolved.host?.hostAddress ?: return
                                    found["$ip|${resolved.serviceName}"] = LanPeer(
                                        ip = ip,
                                        name = resolved.serviceName,
                                        serviceType = svc.trimEnd('.'),
                                        source = "mDNS",
                                    )
                                }
                            })
                        }
                    }
                }
                if (runCatching { nsd.discoverServices(svc, NsdManager.PROTOCOL_DNS_SD, listener) }.isSuccess) {
                    listeners += listener
                }
            }
        }

        try {
            coroutineScope {
                launch { probeSSDP(found, timeoutMs) }
                launch { probeLocalSubnetHosts(found) }
                delay(timeoutMs)
            }
        } finally {
            listeners.forEach { l -> runCatching { nsd?.stopServiceDiscovery(l) } }
            runCatching { lock?.release() }
        }

        found.values.sortedBy { it.ip }
    }

    private fun probeSSDP(found: ConcurrentHashMap<String, LanPeer>, durationMs: Long) {
        runCatching {
            DatagramSocket().use { sock ->
                sock.soTimeout = 700
                val payload = ("M-SEARCH * HTTP/1.1\r\n" +
                    "HOST: 239.255.255.250:1900\r\n" +
                    "MAN: \"ssdp:discover\"\r\n" +
                    "MX: 2\r\n" +
                    "ST: ssdp:all\r\n\r\n").toByteArray()
                val dst = InetAddress.getByName("239.255.255.250")
                sock.send(DatagramPacket(payload, payload.size, dst, 1900))
                val rx = ByteArray(2048)
                val end = System.currentTimeMillis() + durationMs
                while (System.currentTimeMillis() < end) {
                    val pkt = DatagramPacket(rx, rx.size)
                    try {
                        sock.receive(pkt)
                        val ip = pkt.address?.hostAddress ?: continue
                        val text = String(rx, 0, pkt.length)
                        val server = Regex("(?im)^SERVER:\\s*(.+)$").find(text)?.groupValues?.getOrNull(1)?.trim() ?: "UPnP Device"
                        val st = Regex("(?im)^ST:\\s*(.+)$").find(text)?.groupValues?.getOrNull(1)?.trim() ?: "ssdp"
                        found.putIfAbsent("$ip|ssdp", LanPeer(ip = ip, name = server, serviceType = st, source = "SSDP"))
                    } catch (_: Exception) {
                        break
                    }
                }
            }
        }
    }

    private fun probeLocalSubnetHosts(found: ConcurrentHashMap<String, LanPeer>) {
        val cm = context.getSystemService(ConnectivityManager::class.java) ?: return
        val net = cm.activeNetwork ?: return
        val lp: LinkProperties = cm.getLinkProperties(net) ?: return
        val localV4 = lp.linkAddresses.firstOrNull { it.address is Inet4Address && !it.address.isLoopbackAddress } ?: return
        val bytes = (localV4.address as Inet4Address).address
        val prefix = "${bytes[0].toInt() and 0xFF}.${bytes[1].toInt() and 0xFF}.${bytes[2].toInt() and 0xFF}"
        // Gently probe common gateway + first few active DHCP lease offsets (1..32)
        for (host in listOf(1, 2, 254) + (3..30).toList()) {
            val ip = "$prefix.$host"
            runCatching {
                val addr = InetAddress.getByName(ip)
                if (addr.isReachable(120)) {
                    val hostName = addr.canonicalHostName.takeIf { it != ip } ?: "LAN Host"
                    found.putIfAbsent("$ip|probe", LanPeer(ip = ip, name = hostName, serviceType = "ICMP/TCP", source = "Probe"))
                }
            }
        }
    }
}

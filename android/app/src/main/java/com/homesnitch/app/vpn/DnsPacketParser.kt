package com.homesnitch.app.vpn

import java.io.ByteArrayOutputStream

/**
 * Zero-external-dependency IPv4 / IPv6 + UDP + DNS packet parser and response
 * synthesizer for Android's no-root DNS-only VpnService TUN interface.
 */
object DnsPacketParser {

    const val TYPE_A = 1
    const val TYPE_CNAME = 5
    const val TYPE_AAAA = 28
    const val TYPE_SVCB = 64
    const val TYPE_HTTPS = 65

    data class ParsedUdpDnsPacket(
        val ipVersion: Int,
        val srcIp: ByteArray,
        val dstIp: ByteArray,
        val srcPort: Int,
        val dstPort: Int,
        val dnsPayload: ByteArray,
        val query: DnsQuery,
    )

    data class DnsQuery(
        val txId: Int,
        val flags: Int,
        val qname: String,
        val qtype: Int,
        val qclass: Int,
        val questionEndOffset: Int,
    )

    fun parsePacket(packet: ByteArray, length: Int = packet.size): ParsedUdpDnsPacket? {
        if (length < 28 || length > packet.size) return null
        val version = (packet[0].toInt() ushr 4) and 0x0F
        return when (version) {
            4 -> parseIPv4(packet, length)
            6 -> parseIPv6(packet, length)
            else -> null
        }
    }

    private fun parseIPv4(packet: ByteArray, length: Int): ParsedUdpDnsPacket? {
        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl + 8) return null
        val proto = packet[9].toInt() and 0xFF
        if (proto != 17) return null // UDP only
        val totalLen = u16(packet, 2).coerceAtMost(length)
        if (totalLen < ihl + 8) return null

        val srcIp = packet.copyOfRange(12, 16)
        val dstIp = packet.copyOfRange(16, 20)
        val sport = u16(packet, ihl)
        val dport = u16(packet, ihl + 2)
        val udpLen = u16(packet, ihl + 4)
        if (udpLen < 8 || ihl + udpLen > totalLen) return null
        val dnsBytes = packet.copyOfRange(ihl + 8, ihl + udpLen)
        val query = parseDnsQuery(dnsBytes) ?: return null
        return ParsedUdpDnsPacket(4, srcIp, dstIp, sport, dport, dnsBytes, query)
    }

    private fun parseIPv6(packet: ByteArray, length: Int): ParsedUdpDnsPacket? {
        if (length < 48) return null
        val nextHeader = packet[6].toInt() and 0xFF
        if (nextHeader != 17) return null // UDP only (no ext headers)
        val payloadLen = u16(packet, 4)
        if (payloadLen < 8 || 40 + payloadLen > length) return null

        val srcIp = packet.copyOfRange(8, 24)
        val dstIp = packet.copyOfRange(24, 40)
        val sport = u16(packet, 40)
        val dport = u16(packet, 42)
        val udpLen = u16(packet, 44)
        if (udpLen < 8 || 40 + udpLen > 40 + payloadLen) return null
        val dnsBytes = packet.copyOfRange(48, 40 + udpLen)
        val query = parseDnsQuery(dnsBytes) ?: return null
        return ParsedUdpDnsPacket(6, srcIp, dstIp, sport, dport, dnsBytes, query)
    }

    fun parseDnsQuery(dns: ByteArray): DnsQuery? {
        if (dns.size < 12) return null
        val txId = u16(dns, 0)
        val flags = u16(dns, 2)
        if ((flags and 0x8000) != 0) return null // must be a query (QR=0)
        val qdCount = u16(dns, 4)
        if (qdCount < 1) return null
        val (name, nextOff) = readDnsName(dns, 12) ?: return null
        if (nextOff + 4 > dns.size) return null
        val qtype = u16(dns, nextOff)
        val qclass = u16(dns, nextOff + 2)
        return DnsQuery(txId, flags, name.lowercase(), qtype, qclass, nextOff + 4)
    }

    /**
     * Extracts CNAME targets from a DNS wire response so the VPN service can
     * detect and block CNAME-cloaked trackers too.
     */
    fun extractCnameTargets(dns: ByteArray): List<String> {
        if (dns.size < 12) return emptyList()
        val qdCount = u16(dns, 4)
        val anCount = u16(dns, 6)
        var off = 12
        for (i in 0 until qdCount) {
            val (_, next) = readDnsName(dns, off) ?: return emptyList()
            off = next + 4
            if (off > dns.size) return emptyList()
        }
        val out = mutableListOf<String>()
        for (i in 0 until anCount) {
            val (_, next) = readDnsName(dns, off) ?: break
            if (next + 10 > dns.size) break
            val rtype = u16(dns, next)
            val rdlen = u16(dns, next + 8)
            val rdataOff = next + 10
            if (rdataOff + rdlen > dns.size) break
            if (rtype == TYPE_CNAME) {
                readDnsName(dns, rdataOff)?.let { (cname, _) ->
                    if (cname.isNotBlank()) out += cname.lowercase()
                }
            }
            off = rdataOff + rdlen
        }
        return out
    }

    /**
     * Synthesizes a DNS sinkhole reply (0.0.0.0 for A, :: for AAAA, NXDOMAIN
     * when nxdomain=true, or empty NODATA for other record types such as HTTPS).
     */
    fun buildBlockedDnsResponse(queryBytes: ByteArray, query: DnsQuery, nxdomain: Boolean = false): ByteArray {
        val out = ByteArrayOutputStream(query.questionEndOffset + 32)
        // Header: keep TxID, set QR=1, preserve RD, set RA=1
        out.write((query.txId ushr 8) and 0xFF)
        out.write(query.txId and 0xFF)
        val rdBit = query.flags and 0x0100
        val respFlagsHi = 0x80 or (rdBit ushr 8)
        val rcode = if (nxdomain) 3 else 0
        val respFlagsLo = 0x80 or rcode // RA=1
        out.write(respFlagsHi)
        out.write(respFlagsLo)
        // QDCOUNT = 1
        out.write(0); out.write(1)
        val hasAnswer = !nxdomain && (query.qtype == TYPE_A || query.qtype == TYPE_AAAA)
        // ANCOUNT
        out.write(0); out.write(if (hasAnswer) 1 else 0)
        // NSCOUNT, ARCOUNT = 0
        out.write(0); out.write(0)
        out.write(0); out.write(0)
        // Copy Question verbatim
        out.write(queryBytes, 12, query.questionEndOffset - 12)

        if (hasAnswer) {
            // Pointer to QNAME at offset 12 (0xC00C)
            out.write(0xC0); out.write(0x0C)
            // TYPE
            out.write((query.qtype ushr 8) and 0xFF); out.write(query.qtype and 0xFF)
            // CLASS IN (1)
            out.write(0); out.write(1)
            // TTL = 60s
            out.write(0); out.write(0); out.write(0); out.write(60)
            if (query.qtype == TYPE_A) {
                out.write(0); out.write(4)
                out.write(0); out.write(0); out.write(0); out.write(0)
            } else {
                out.write(0); out.write(16)
                repeat(16) { out.write(0) }
            }
        }
        return out.toByteArray()
    }

    /**
     * Wraps a DNS wire reply inside a valid IPv4/UDP or IPv6/UDP packet
     * swapping the original request's source and destination endpoints and
     * computing exact IPv4 header + UDP pseudo-header checksums.
     */
    fun wrapUdpResponse(req: ParsedUdpDnsPacket, dnsReply: ByteArray): ByteArray {
        return when (req.ipVersion) {
            4 -> buildIPv4UdpPacket(req.dstIp, req.srcIp, req.dstPort, req.srcPort, dnsReply)
            6 -> buildIPv6UdpPacket(req.dstIp, req.srcIp, req.dstPort, req.srcPort, dnsReply)
            else -> error("Unsupported IP version ${req.ipVersion}")
        }
    }

    fun buildIPv4UdpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray,
    ): ByteArray {
        require(srcIp.size == 4 && dstIp.size == 4)
        val udpLen = 8 + payload.size
        val totalLen = 20 + udpLen
        val pkt = ByteArray(totalLen)

        // IPv4 Header
        pkt[0] = 0x45.toByte() // Version 4, IHL 5
        pkt[1] = 0
        put16(pkt, 2, totalLen)
        put16(pkt, 4, 0)
        put16(pkt, 6, 0x4000) // Don't Fragment
        pkt[8] = 64 // TTL
        pkt[9] = 17 // UDP
        // checksum at 10..11 filled below
        System.arraycopy(srcIp, 0, pkt, 12, 4)
        System.arraycopy(dstIp, 0, pkt, 16, 4)
        put16(pkt, 10, ipv4HeaderChecksum(pkt, 20))

        // UDP Header
        put16(pkt, 20, srcPort)
        put16(pkt, 22, dstPort)
        put16(pkt, 24, udpLen)
        put16(pkt, 26, 0)
        System.arraycopy(payload, 0, pkt, 28, payload.size)

        val udpCsum = udpIPv4Checksum(srcIp, dstIp, pkt, 20, udpLen)
        put16(pkt, 26, if (udpCsum == 0) 0xFFFF else udpCsum)
        return pkt
    }

    fun buildIPv6UdpPacket(
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray,
    ): ByteArray {
        require(srcIp.size == 16 && dstIp.size == 16)
        val udpLen = 8 + payload.size
        val pkt = ByteArray(40 + udpLen)

        pkt[0] = 0x60.toByte()
        put16(pkt, 4, udpLen)
        pkt[6] = 17 // UDP
        pkt[7] = 64 // Hop Limit
        System.arraycopy(srcIp, 0, pkt, 8, 16)
        System.arraycopy(dstIp, 0, pkt, 24, 16)

        put16(pkt, 40, srcPort)
        put16(pkt, 42, dstPort)
        put16(pkt, 44, udpLen)
        put16(pkt, 46, 0)
        System.arraycopy(payload, 0, pkt, 48, payload.size)

        val udpCsum = udpIPv6Checksum(srcIp, dstIp, pkt, 40, udpLen)
        put16(pkt, 46, if (udpCsum == 0) 0xFFFF else udpCsum)
        return pkt
    }

    fun ipv4HeaderChecksum(hdr: ByteArray, len: Int = 20): Int {
        var sum = 0L
        var i = 0
        while (i < len) {
            if (i == 10) {
                i += 2
                continue
            }
            val word = ((hdr[i].toInt() and 0xFF) shl 8) or (hdr[i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    fun udpIPv4Checksum(srcIp: ByteArray, dstIp: ByteArray, udpAndPayload: ByteArray, offset: Int, udpLen: Int): Int {
        var sum = 0L
        sum += u16(srcIp, 0)
        sum += u16(srcIp, 2)
        sum += u16(dstIp, 0)
        sum += u16(dstIp, 2)
        sum += 17L
        sum += udpLen.toLong()
        return finalizeUdpSum(sum, udpAndPayload, offset, udpLen)
    }

    fun udpIPv6Checksum(srcIp: ByteArray, dstIp: ByteArray, udpAndPayload: ByteArray, offset: Int, udpLen: Int): Int {
        var sum = 0L
        for (i in 0 until 16 step 2) sum += u16(srcIp, i)
        for (i in 0 until 16 step 2) sum += u16(dstIp, i)
        sum += udpLen.toLong()
        sum += 17L
        return finalizeUdpSum(sum, udpAndPayload, offset, udpLen)
    }

    private fun finalizeUdpSum(initial: Long, buf: ByteArray, offset: Int, udpLen: Int): Int {
        var sum = initial
        var i = 0
        while (i + 1 < udpLen) {
            if (i == 6) { // skip checksum field itself
                i += 2
                continue
            }
            val word = ((buf[offset + i].toInt() and 0xFF) shl 8) or (buf[offset + i + 1].toInt() and 0xFF)
            sum += word
            i += 2
        }
        if (i < udpLen) {
            sum += ((buf[offset + i].toInt() and 0xFF) shl 8).toLong()
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFF).toInt()
    }

    internal fun readDnsName(buf: ByteArray, start: Int): Pair<String, Int>? {
        val sb = StringBuilder()
        var off = start
        var endOffset = -1
        var jumps = 0
        while (off < buf.size) {
            val len = buf[off].toInt() and 0xFF
            if (len == 0) {
                if (endOffset == -1) endOffset = off + 1
                return sb.toString() to endOffset
            }
            if ((len and 0xC0) == 0xC0) {
                if (off + 1 >= buf.size) return null
                val ptr = ((len and 0x3F) shl 8) or (buf[off + 1].toInt() and 0xFF)
                if (endOffset == -1) endOffset = off + 2
                off = ptr
                if (++jumps > 16) return null
                continue
            }
            if ((len and 0xC0) != 0) return null
            off++
            if (off + len > buf.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            for (i in 0 until len) {
                sb.append((buf[off + i].toInt() and 0xFF).toChar())
            }
            off += len
        }
        return null
    }

    private fun u16(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

    private fun put16(b: ByteArray, off: Int, v: Int) {
        b[off] = ((v ushr 8) and 0xFF).toByte()
        b[off + 1] = (v and 0xFF).toByte()
    }
}

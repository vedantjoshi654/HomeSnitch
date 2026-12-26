package com.homesnitch.app.vpn

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class DnsPacketParserTest {

    private fun buildDnsQueryBytes(txId: Int, domain: String, qtype: Int): ByteArray {
        val out = ByteArrayOutputStream()
        out.write((txId ushr 8) and 0xFF); out.write(txId and 0xFF)
        out.write(0x01); out.write(0x00) // Standard query, RD=1
        out.write(0x00); out.write(0x01) // QDCOUNT = 1
        out.write(0x00); out.write(0x00) // ANCOUNT = 0
        out.write(0x00); out.write(0x00) // NSCOUNT = 0
        out.write(0x00); out.write(0x00) // ARCOUNT = 0
        for (lbl in domain.split('.')) {
            val bytes = lbl.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        out.write(0x00)
        out.write((qtype ushr 8) and 0xFF); out.write(qtype and 0xFF)
        out.write(0x00); out.write(0x01) // CLASS IN
        return out.toByteArray()
    }

    @Test
    fun parseAndSynthesizeBlockedIPv4ResponseWithValidChecksums() {
        val clientIp = byteArrayOf(10, 255.toByte(), 255.toByte(), 2)
        val dnsIp = byteArrayOf(10, 255.toByte(), 255.toByte(), 1)
        val dnsQuery = buildDnsQueryBytes(0xBEEF, "ads.doubleclick.net", DnsPacketParser.TYPE_A)
        val reqPkt = DnsPacketParser.buildIPv4UdpPacket(clientIp, dnsIp, 54321, 53, dnsQuery)

        val parsed = DnsPacketParser.parsePacket(reqPkt, reqPkt.size)
        assertNotNull(parsed)
        parsed!!
        assertEquals(4, parsed.ipVersion)
        assertArrayEquals(clientIp, parsed.srcIp)
        assertArrayEquals(dnsIp, parsed.dstIp)
        assertEquals(54321, parsed.srcPort)
        assertEquals(53, parsed.dstPort)
        assertEquals(0xBEEF, parsed.query.txId)
        assertEquals("ads.doubleclick.net", parsed.query.qname)
        assertEquals(DnsPacketParser.TYPE_A, parsed.query.qtype)

        val dnsReply = DnsPacketParser.buildBlockedDnsResponse(parsed.dnsPayload, parsed.query, nxdomain = false)
        // QR=1, ANCOUNT=1, RCODE=0
        assertEquals(0x81, dnsReply[2].toInt() and 0xFF)
        assertEquals(0x80, dnsReply[3].toInt() and 0xFF)
        assertEquals(1, ((dnsReply[6].toInt() and 0xFF) shl 8) or (dnsReply[7].toInt() and 0xFF))
        // Last 4 bytes must be 0.0.0.0
        assertArrayEquals(byteArrayOf(0, 0, 0, 0), dnsReply.copyOfRange(dnsReply.size - 4, dnsReply.size))

        val respPkt = DnsPacketParser.wrapUdpResponse(parsed, dnsReply)
        // Endpoints swapped
        assertArrayEquals(dnsIp, respPkt.copyOfRange(12, 16))
        assertArrayEquals(clientIp, respPkt.copyOfRange(16, 20))
        val respSport = ((respPkt[20].toInt() and 0xFF) shl 8) or (respPkt[21].toInt() and 0xFF)
        val respDport = ((respPkt[22].toInt() and 0xFF) shl 8) or (respPkt[23].toInt() and 0xFF)
        assertEquals(53, respSport)
        assertEquals(54321, respDport)

        // Verify IPv4 checksum matches recomputed header checksum
        val ipCsum = ((respPkt[10].toInt() and 0xFF) shl 8) or (respPkt[11].toInt() and 0xFF)
        assertEquals(DnsPacketParser.ipv4HeaderChecksum(respPkt, 20), ipCsum)

        // Verify UDP pseudo-header checksum matches recomputed checksum
        val udpLen = ((respPkt[24].toInt() and 0xFF) shl 8) or (respPkt[25].toInt() and 0xFF)
        val udpCsum = ((respPkt[26].toInt() and 0xFF) shl 8) or (respPkt[27].toInt() and 0xFF)
        val expectedUdp = DnsPacketParser.udpIPv4Checksum(dnsIp, clientIp, respPkt, 20, udpLen)
        assertEquals(if (expectedUdp == 0) 0xFFFF else expectedUdp, udpCsum)
    }

    @Test
    fun parseAndSynthesizeIPv6AndNxdomain() {
        val src6 = ByteArray(16) { if (it == 15) 2 else 0xFD.toByte() }
        val dst6 = ByteArray(16) { if (it == 15) 1 else 0xFD.toByte() }
        val queryBytes = buildDnsQueryBytes(0x1234, "use-application-dns.net", DnsPacketParser.TYPE_AAAA)
        val pkt = DnsPacketParser.buildIPv6UdpPacket(src6, dst6, 40000, 53, queryBytes)

        val parsed = DnsPacketParser.parsePacket(pkt, pkt.size)
        assertNotNull(parsed)
        parsed!!
        assertEquals(6, parsed.ipVersion)
        assertEquals(DnsPacketParser.TYPE_AAAA, parsed.query.qtype)

        val nxReply = DnsPacketParser.buildBlockedDnsResponse(parsed.dnsPayload, parsed.query, nxdomain = true)
        assertEquals(3, nxReply[3].toInt() and 0x0F) // RCODE = NXDOMAIN
        assertEquals(0, nxReply[7].toInt() and 0xFF) // ANCOUNT = 0

        val aaaaSink = DnsPacketParser.buildBlockedDnsResponse(parsed.dnsPayload, parsed.query, nxdomain = false)
        assertEquals(1, aaaaSink[7].toInt() and 0xFF)
        assertArrayEquals(ByteArray(16), aaaaSink.copyOfRange(aaaaSink.size - 16, aaaaSink.size))

        val wrapped6 = DnsPacketParser.wrapUdpResponse(parsed, nxReply)
        val udpLen6 = ((wrapped6[44].toInt() and 0xFF) shl 8) or (wrapped6[45].toInt() and 0xFF)
        val udpCsum6 = ((wrapped6[46].toInt() and 0xFF) shl 8) or (wrapped6[47].toInt() and 0xFF)
        val exp6 = DnsPacketParser.udpIPv6Checksum(dst6, src6, wrapped6, 40, udpLen6)
        assertEquals(if (exp6 == 0) 0xFFFF else exp6, udpCsum6)
    }

    @Test
    fun extractCnameTargetsAndRoundTripForwardedResponse() {
        val out = ByteArrayOutputStream()
        // Header: TxID=0x4455, QR=1, QD=1, AN=1
        out.write(0x44); out.write(0x55)
        out.write(0x81); out.write(0x80)
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x00)
        out.write(0x00); out.write(0x00)
        // Question: metrics.shop.example A IN
        val qStart = 12
        for (lbl in listOf("metrics", "shop", "example")) {
            out.write(lbl.length); out.write(lbl.toByteArray())
        }
        out.write(0x00)
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x01)
        // Answer: ptr to qStart, CNAME (5), IN (1), TTL 60, RDATA = tracker.thirdparty.net
        out.write(0xC0); out.write(qStart)
        out.write(0x00); out.write(0x05)
        out.write(0x00); out.write(0x01)
        out.write(0x00); out.write(0x00); out.write(0x00); out.write(0x3C)
        val rdata = ByteArrayOutputStream()
        for (lbl in listOf("tracker", "thirdparty", "net")) {
            rdata.write(lbl.length); rdata.write(lbl.toByteArray())
        }
        rdata.write(0x00)
        val rBytes = rdata.toByteArray()
        out.write(0x00); out.write(rBytes.size)
        out.write(rBytes)

        val wireResp = out.toByteArray()
        val cnames = DnsPacketParser.extractCnameTargets(wireResp)
        assertTrue(cnames.contains("tracker.thirdparty.net"))

        // Forwarded round-trip wrapping preserves DNS response bytes exactly
        val qBytes = buildDnsQueryBytes(0x4455, "metrics.shop.example", DnsPacketParser.TYPE_A)
        val pkt = DnsPacketParser.buildIPv4UdpPacket(
            byteArrayOf(10, 255.toByte(), 255.toByte(), 2),
            byteArrayOf(10, 255.toByte(), 255.toByte(), 1),
            44444,
            53,
            qBytes,
        )
        val parsed = DnsPacketParser.parsePacket(pkt, pkt.size)!!
        val wrapped = DnsPacketParser.wrapUdpResponse(parsed, wireResp)
        assertArrayEquals(wireResp, wrapped.copyOfRange(28, wrapped.size))

        // Invalid TCP packet must return null cleanly
        pkt[9] = 6 // TCP
        assertNull(DnsPacketParser.parsePacket(pkt, pkt.size))
    }
}

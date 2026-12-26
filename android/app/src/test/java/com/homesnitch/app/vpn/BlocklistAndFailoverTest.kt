package com.homesnitch.app.vpn

import com.homesnitch.app.data.ApiClient
import com.homesnitch.app.data.PairingConfig
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class BlocklistAndFailoverTest {

    @Test
    fun suffixTrieOverridesAndBypassWorkDeterministically() {
        val store = BlocklistStore(context = null)
        store.loadRulesForTest(
            listOf(
                "vendor-tracker.example" to "ads",
                "telemetry.example.org" to "telemetry",
            ),
        )

        // Built-in seed suffix match
        val builtin = store.decide("pixel.ad.doubleclick.net.", bypassActive = false)
        assertEquals("blocked", builtin.action)
        assertEquals("telemetry", builtin.category)

        // Custom loaded rule suffix match
        val custom = store.decide("sub.vendor-tracker.example", bypassActive = false)
        assertEquals("blocked", custom.action)
        assertEquals("ads", custom.category)

        // Clean unrelated domain
        val clean = store.decide("api.github.com", bypassActive = false)
        assertEquals("allowed", clean.action)

        // Canary DoH disable signals NXDOMAIN
        val canary = store.decide("use-application-dns.net", bypassActive = false)
        assertEquals("blocked", canary.action)
        assertEquals(true, canary.nxdomain)

        // Bypass active flips blocked -> bypassed without mutating trie
        val bypassed = store.decide("sub.telemetry.example.org", bypassActive = true)
        assertEquals("bypassed", bypassed.action)
        assertEquals("telemetry", bypassed.category)

        // Explicit user allow override wins over blocklist; explicit block blocks clean domain
        store.setOverride("ad.doubleclick.net", "allow")
        assertEquals("allowed", store.decide("pixel.ad.doubleclick.net", bypassActive = false).action)
        store.setOverride("chat.custom.example", "block")
        assertEquals("blocked", store.decide("chat.custom.example", bypassActive = false).action)
    }

    @Test
    fun parsesHostsAndAdblockLinesSafely() {
        assertEquals("ads.example.com", BlocklistStore.parseLine("0.0.0.0 ads.example.com # comment"))
        assertEquals("tracker.net", BlocklistStore.parseLine("||tracker.net^"))
        assertEquals("telemetry.io", BlocklistStore.parseLine("127.0.0.1 telemetry.io"))
        assertNull(BlocklistStore.parseLine("# comment only"))
        assertNull(BlocklistStore.parseLine("@@||whitelist.example.com^"))
        assertNull(BlocklistStore.parseLine("0.0.0.0 localhost"))
    }

    @Test
    fun qrPayloadAndLanTailscaleCandidateOrdering() {
        val raw = """
            {"base_url":"http://192.168.1.50:8080/","lan_url":"http://192.168.1.50:8080","tailscale_url":"http://100.90.1.5:8080/","token":"tok_abc123"}
        """.trimIndent()
        val cfg = PairingConfig.parseQrPayload(raw)
        assertNotNull(cfg)
        cfg!!
        assertEquals("http://192.168.1.50:8080", cfg.lanUrl)
        assertEquals("http://100.90.1.5:8080", cfg.tailscaleUrl)
        assertEquals("tok_abc123", cfg.token)

        val wifiOrder = ApiClient.selectOrderedCandidates(cfg, preferLan = true)
        assertEquals(listOf("lan" to "http://192.168.1.50:8080", "tailscale" to "http://100.90.1.5:8080"), wifiOrder)

        val cellularOrder = ApiClient.selectOrderedCandidates(cfg, preferLan = false)
        assertEquals(listOf("tailscale" to "http://100.90.1.5:8080", "lan" to "http://192.168.1.50:8080"), cellularOrder)

        val remoteCfg = cfg.copy(baseUrl = "https://hs.example.net")
        assertEquals(
            listOf(
                "tailscale" to "http://100.90.1.5:8080",
                "remote" to "https://hs.example.net",
                "lan" to "http://192.168.1.50:8080",
            ),
            ApiClient.selectOrderedCandidates(remoteCfg, preferLan = false),
        )

        assertNull(PairingConfig.parseQrPayload("""{"lan_url":"http://192.168.1.50:8080"}"""))
    }
}

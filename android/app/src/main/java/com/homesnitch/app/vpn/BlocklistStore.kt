package com.homesnitch.app.vpn

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient
import okhttp3.Request
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference

/**
 * Thread-safe reverse-label suffix matcher with atomic reload, per-domain
 * user overrides, built-in telemetry seeds, and remote OISD/StevenBlack sync.
 */
class BlocklistStore(private val context: Context? = null) {

    class TrieNode {
        val children = HashMap<String, TrieNode>(4)
        var category: String = ""
    }

    class CompiledRules(
        val root: TrieNode,
        val count: Int,
        val updatedAtMs: Long,
    ) {
        fun match(rawDomain: String): String? {
            val d = normalizeDomain(rawDomain)
            if (!d.contains('.')) return null
            var cur = root
            var matched: String? = null
            var end = d.length
            while (end > 0) {
                val dot = d.lastIndexOf('.', end - 1)
                val label = d.substring(dot + 1, end)
                val child = cur.children[label] ?: break
                cur = child
                if (cur.category.isNotEmpty()) {
                    matched = cur.category
                }
                if (dot < 0) break
                end = dot
            }
            return matched
        }
    }

    private val current = AtomicReference(buildCompiled(emptyList()))
    private val overrides = ConcurrentHashMap<String, String>() // domain -> "allow" | "block"

    val ruleCount: Int
        get() = current.get().count

    val lastUpdatedMs: Long
        get() = current.get().updatedAtMs

    fun loadInitial() {
        val lines = mutableListOf<Pair<String, String>>()
        context?.let { ctx ->
            val cache = File(ctx.filesDir, CACHE_FILE)
            if (cache.exists()) {
                runCatching {
                    cache.bufferedReader().useLines { seq ->
                        seq.forEach { raw ->
                            parseLine(raw)?.let { d -> lines += d to "tracking" }
                        }
                    }
                }
            }
            val ovFile = File(ctx.filesDir, OVERRIDES_FILE)
            if (ovFile.exists()) {
                runCatching {
                    ovFile.readLines().forEach { line ->
                        val parts = line.split("|", limit = 2)
                        if (parts.size == 2 && (parts[1] == "allow" || parts[1] == "block")) {
                            overrides[normalizeDomain(parts[0])] = parts[1]
                        }
                    }
                }
            }
        }
        current.set(buildCompiled(lines))
    }

    fun loadRulesForTest(rules: List<Pair<String, String>>) {
        current.set(buildCompiled(rules))
    }

    fun setOverride(domain: String, action: String?) {
        val d = normalizeDomain(domain)
        if (d.isBlank()) return
        if (action == null) {
            overrides.remove(d)
        } else if (action == "allow" || action == "block") {
            overrides[d] = action
        }
        persistOverrides()
    }

    fun listOverrides(): Map<String, String> = overrides.toMap()

    private fun persistOverrides() {
        val ctx = context ?: return
        runCatching {
            val tmp = File(ctx.filesDir, "$OVERRIDES_FILE.tmp")
            val target = File(ctx.filesDir, OVERRIDES_FILE)
            tmp.writeText(overrides.entries.joinToString("\n") { "${it.key}|${it.value}" })
            if (!tmp.renameTo(target)) {
                tmp.copyTo(target, overwrite = true)
                tmp.delete()
            }
        }
    }

    /**
     * Evaluates a domain against user overrides, bypass window, DoH canary,
     * and the compiled blocklist trie.
     */
    fun decide(rawDomain: String, bypassActive: Boolean): Decision {
        val d = normalizeDomain(rawDomain)
        if (d.isBlank()) return Decision("allowed", "clean")
        if (d == "use-application-dns.net" && !bypassActive && checkOverride(d) != "allow") {
            return Decision("blocked", "telemetry", nxdomain = true)
        }
        when (checkOverride(d)) {
            "block" -> return Decision("blocked", "manual")
            "allow" -> return Decision("allowed", "override")
        }
        val cat = current.get().match(d)
        if (cat != null) {
            return if (bypassActive) {
                Decision("bypassed", cat)
            } else {
                Decision("blocked", cat)
            }
        }
        return Decision("allowed", "clean")
    }

    private fun checkOverride(domain: String): String? {
        var cur = domain
        while (cur.isNotEmpty()) {
            overrides[cur]?.let { return it }
            val dot = cur.indexOf('.')
            if (dot < 0) break
            cur = cur.substring(dot + 1)
        }
        return null
    }

    /**
     * Downloads community blocklists (OISD small + StevenBlack hosts) directly on
     * Android with zero dependency on the home daemon, swapping the trie atomically.
     */
    suspend fun refreshFromNetwork(): Int = withContext(Dispatchers.IO) {
        val ctx = context ?: return@withContext ruleCount
        val client = OkHttpClient.Builder()
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(60, TimeUnit.SECONDS)
            .build()
        val parsed = ArrayList<Pair<String, String>>(100_000)
        val rawSaved = StringBuilder(1024 * 1024)

        val sources = listOf(
            "https://small.oisd.nl/domainswild" to "tracking",
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts" to "ads",
        )
        var anyOk = false
        for ((url, cat) in sources) {
            runCatching {
                client.newCall(Request.Builder().url(url).get().build()).execute().use { resp ->
                    if (!resp.isSuccessful) return@use
                    val body = resp.body ?: return@use
                    var addedHere = 0
                    body.charStream().buffered().useLines { seq ->
                        seq.forEach { line ->
                            parseLine(line)?.let { dom ->
                                parsed += dom to cat
                                rawSaved.append(dom).append('\n')
                                addedHere++
                            }
                        }
                    }
                    if (addedHere > 0) anyOk = true
                }
            }
        }
        if (anyOk && parsed.isNotEmpty()) {
            val tmp = File(ctx.filesDir, "$CACHE_FILE.tmp")
            val target = File(ctx.filesDir, CACHE_FILE)
            tmp.writeText(rawSaved.toString())
            if (!tmp.renameTo(target)) {
                tmp.copyTo(target, overwrite = true)
                tmp.delete()
            }
            current.set(buildCompiled(parsed))
        }
        ruleCount
    }

    data class Decision(
        val action: String, // blocked | allowed | bypassed
        val category: String,
        val nxdomain: Boolean = false,
    )

    companion object {
        private const val CACHE_FILE = "blocklist_cache.txt"
        private const val OVERRIDES_FILE = "domain_overrides.txt"

        val builtinTelemetry = listOf(
            "app-measurement.com",
            "google-analytics.com",
            "analytics.google.com",
            "googletagmanager.com",
            "firebaselogging.googleapis.com",
            "crashlytics.com",
            "appsflyer.com",
            "adjust.com",
            "branch.io",
            "mixpanel.com",
            "segment.io",
            "amplitude.com",
            "heap.io",
            "fullstory.com",
            "hotjar.com",
            "newrelic.com",
            "bugsnag.com",
            "sentry.io",
            "datadoghq.com",
            "applovin.com",
            "vungle.com",
            "inmobi.com",
            "unityads.unity3d.com",
            "scorecardresearch.com",
            "quantserve.com",
            "adnxs.com",
            "doubleclick.net",
        )

        fun normalizeDomain(s: String): String {
            var out = s.trim().lowercase()
            val hash = out.indexOf('#')
            if (hash >= 0) out = out.substring(0, hash).trim()
            out = out.removePrefix("||").removePrefix("|").removePrefix("*.").removePrefix(".")
            out = out.removeSuffix("^")
            val dollar = out.indexOf('$')
            if (dollar >= 0) out = out.substring(0, dollar)
            return out.trimEnd('.')
        }

        fun parseLine(raw: String): String? {
            var line = raw.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("!") || line.startsWith("[") || line.startsWith("@@")) {
                return null
            }
            val cIdx = line.indexOf('#')
            if (cIdx >= 0) line = line.substring(0, cIdx).trim()
            if (line.isEmpty()) return null
            val parts = line.split(Regex("\\s+"))
            val token = when {
                parts.size >= 2 && (parts[0] == "0.0.0.0" || parts[0] == "127.0.0.1" || parts[0] == "::" || parts[0] == "::1") -> parts[1]
                parts.size == 1 -> parts[0]
                else -> return null
            }
            val d = normalizeDomain(token)
            if (d.length < 4 || !d.contains('.') || d == "localhost" || d == "localhost.localdomain" || d == "0.0.0.0") {
                return null
            }
            return d
        }

        fun buildCompiled(extra: List<Pair<String, String>>): CompiledRules {
            val root = TrieNode()
            var count = 0
            fun insert(dom: String, cat: String) {
                val d = normalizeDomain(dom)
                if (!d.contains('.') || d.length > 253) return
                var node = root
                var end = d.length
                while (end > 0) {
                    val dot = d.lastIndexOf('.', end - 1)
                    val label = d.substring(dot + 1, end)
                    node = node.children.getOrPut(label) { TrieNode() }
                    if (dot < 0) break
                    end = dot
                }
                if (node.category.isEmpty()) {
                    node.category = cat
                    count++
                }
            }
            builtinTelemetry.forEach { insert(it, "telemetry") }
            extra.forEach { (d, c) -> insert(d, c) }
            return CompiledRules(root, count, System.currentTimeMillis())
        }
    }
}

package com.phantom.sentinelx.intel

import androidx.room.withTransaction
import com.phantom.sentinelx.core.Http
import com.phantom.sentinelx.core.ServiceLocator
import com.phantom.sentinelx.data.BlockEntry
import com.phantom.sentinelx.data.BlockType
import com.phantom.sentinelx.firewall.PhantomVpnService
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Downloads public threat-intelligence feeds (abuse.ch URLhaus / Feodo Tracker, OpenPhish)
 * and stores them in the local database. Nothing is bundled or invented: if a feed cannot be
 * downloaded the status says so.
 */
object FeedUpdater {
    private val running = AtomicBoolean(false)

    private val ipRegex = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")
    private val domainRegex = Regex("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")

    suspend fun updateAll(): String {
        if (!running.compareAndSet(false, true)) return "Update already running"
        try {
            val parts = ArrayList<String>()
            parts.add(update("urlhaus", "https://urlhaus.abuse.ch/downloads/hostfile/", 400_000) { lines ->
                val now = System.currentTimeMillis()
                val out = ArrayList<BlockEntry>()
                for (l in lines) {
                    val s = l.trim()
                    if (s.isEmpty() || s.startsWith("#")) continue
                    val tok = s.split(Regex("\\s+"))
                    val host = (if (tok.size >= 2) tok[1] else tok[0]).lowercase()
                    if (ipRegex.matches(host)) out.add(BlockEntry(host, BlockType.IP, "urlhaus", now))
                    else if (domainRegex.matches(host)) out.add(BlockEntry(host, BlockType.DOMAIN, "urlhaus", now))
                    if (out.size >= 200_000) break
                }
                out
            })
            parts.add(update("feodo", "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", 2_000_000) { lines ->
                val now = System.currentTimeMillis()
                lines.map { it.trim() }
                    .filter { it.isNotEmpty() && !it.startsWith("#") && ipRegex.matches(it) }
                    .map { BlockEntry(it, BlockType.IP, "feodo", now) }
            })
            parts.add(update("openphish", "https://openphish.com/feed.txt", 4_000_000) { lines ->
                val now = System.currentTimeMillis()
                lines.map { it.trim() }
                    .filter { it.startsWith("http://") || it.startsWith("https://") }
                    .take(50_000)
                    .map { BlockEntry(it.lowercase(), BlockType.URL, "openphish", now) }
            })
            val summary = parts.joinToString(" | ")
            val s = ServiceLocator.settings
            s.lastFeedTs = System.currentTimeMillis()
            s.lastFeedStatus = summary
            PhantomVpnService.requestReload()
            return summary
        } finally {
            running.set(false)
        }
    }

    private suspend fun update(
        source: String,
        url: String,
        maxLines: Int,
        parse: (List<String>) -> List<BlockEntry>
    ): String {
        return try {
            val resp = Http.get(url, maxBytes = 30_000_000, timeoutMs = 25_000)
            if (resp.code != 200) return "$source: HTTP ${resp.code}"
            val entries = parse(resp.body.lineSequence().take(maxLines).toList())
            if (entries.isEmpty()) return "$source: empty feed (kept old data)"
            val db = ServiceLocator.db
            db.withTransaction {
                db.blocks().deleteBySource(source)
                entries.chunked(5000).forEach { db.blocks().insertAll(it) }
            }
            "$source: ${entries.size} entries"
        } catch (e: Exception) {
            "$source: FAILED (${e.javaClass.simpleName}: ${e.message?.take(60)})"
        }
    }

    suspend fun addUserDomain(raw: String): Boolean {
        val d = raw.trim().lowercase().removePrefix("http://").removePrefix("https://").substringBefore('/')
        if (!domainRegex.matches(d)) return false
        ServiceLocator.db.blocks().insertAll(listOf(BlockEntry(d, BlockType.DOMAIN, "user", System.currentTimeMillis())))
        PhantomVpnService.requestReload()
        return true
    }

    suspend fun removeUserDomain(d: String) {
        ServiceLocator.db.blocks().deleteUser(d, BlockType.DOMAIN)
        PhantomVpnService.requestReload()
    }
}

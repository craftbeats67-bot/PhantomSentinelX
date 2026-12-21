package com.phantom.sentinelx.intel

import com.phantom.sentinelx.core.Http
import com.phantom.sentinelx.core.ServiceLocator
import com.phantom.sentinelx.data.BlockType
import com.phantom.sentinelx.data.IpRecord
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONObject
import java.io.File
import java.net.InetAddress

/**
 * IP intelligence: records remote addresses the device talks to and enriches them with
 * ASN / org / approximate geolocation (ipwho.is) and reputation (loaded blocklists, optional AbuseIPDB).
 *
 * IMPORTANT: an IP address is NOT an identity. Geolocation is approximate (usually the ISP's
 * location) and VPNs, proxies, CDNs and carrier-grade NAT hide the real endpoint.
 */
object IpIntel {
    private val mutex = Mutex()
    private val ipChars = Regex("^[0-9a-fA-F:.]+$")

    fun looksLikeIp(s: String): Boolean = s.length in 3..45 && ipChars.matches(s) && (s.contains('.') || s.contains(':'))

    fun isPrivate(ip: String): Boolean {
        if (!looksLikeIp(ip)) return false
        return try {
            val a = InetAddress.getByName(ip) // literal, no DNS lookup
            val raw = a.address
            a.isSiteLocalAddress || a.isLoopbackAddress || a.isLinkLocalAddress || a.isAnyLocalAddress ||
                a.isMulticastAddress ||
                (raw.size == 4 && (raw[0].toInt() and 0xFF) == 100 && (raw[1].toInt() and 0xC0) == 64) ||
                (raw.size == 16 && (raw[0].toInt() and 0xFE) == 0xFC)
        } catch (e: Exception) {
            false
        }
    }

    suspend fun record(
        ip: String,
        port: Int?,
        proto: String?,
        domain: String?,
        source: String,
        blocklisted: Boolean = false
    ) {
        if (!looksLikeIp(ip)) return
        val dao = ServiceLocator.db.ips()
        mutex.withLock {
            val now = System.currentTimeMillis()
            val ex = dao.get(ip)
            if (ex == null) {
                dao.insert(
                    IpRecord(
                        ip = ip, firstSeen = now, lastSeen = now, hits = 1, domain = domain,
                        port = port, protocol = proto, source = source, blocklisted = blocklisted
                    )
                )
            } else {
                dao.update(
                    ex.copy(
                        lastSeen = now,
                        hits = ex.hits + 1,
                        domain = domain ?: ex.domain,
                        port = port ?: ex.port,
                        protocol = proto ?: ex.protocol,
                        blocklisted = ex.blocklisted || blocklisted
                    )
                )
            }
        }
    }

    /** Network lookup. Returns the updated record, or null if the IP is invalid. */
    suspend fun lookup(ip: String): IpRecord? {
        if (!looksLikeIp(ip)) return null
        val dao = ServiceLocator.db.ips()
        if (dao.get(ip) == null) record(ip, null, null, null, "manual")
        var r = dao.get(ip) ?: return null
        val blocklisted = ServiceLocator.db.blocks().exists(ip, BlockType.IP) > 0
        val repParts = ArrayList<String>()
        repParts.add(
            if (blocklisted) "LISTED on botnet C2 blocklist (${ServiceLocator.db.blocks().sourceOf(ip, BlockType.IP)})"
            else "Not on loaded blocklists"
        )

        if (isPrivate(ip)) {
            r = r.copy(
                org = "Private / local network address", asn = null, country = null, city = null,
                reputation = repParts.joinToString("; "), blocklisted = blocklisted,
                lookupTs = System.currentTimeMillis()
            )
            dao.update(r)
            return r
        }

        var asn = r.asn
        var org = r.org
        var country = r.country
        var city = r.city
        try {
            val resp = Http.get("https://ipwho.is/$ip", timeoutMs = 8000)
            if (resp.code == 200) {
                val j = JSONObject(resp.body)
                if (j.optBoolean("success", false)) {
                    country = j.optString("country", "").ifEmpty { null }
                    city = j.optString("city", "").ifEmpty { null }
                    val c = j.optJSONObject("connection")
                    if (c != null) {
                        val n = c.optInt("asn", 0)
                        asn = if (n > 0) "AS$n" else null
                        org = c.optString("org", "").ifEmpty { c.optString("isp", "").ifEmpty { null } }
                    }
                } else {
                    repParts.add("Geo lookup: ${j.optString("message", "no data")}")
                }
            } else {
                repParts.add("Geo lookup failed (HTTP ${resp.code})")
            }
        } catch (e: Exception) {
            repParts.add("Geo lookup unavailable: ${e.javaClass.simpleName}")
        }

        val key = ServiceLocator.settings.abuseIpDbKey
        if (key.isNotEmpty()) {
            try {
                val resp = Http.get(
                    "https://api.abuseipdb.com/api/v2/check?ipAddress=$ip&maxAgeInDays=90",
                    mapOf("Key" to key, "Accept" to "application/json"), timeoutMs = 8000
                )
                if (resp.code == 200) {
                    val d = JSONObject(resp.body).getJSONObject("data")
                    repParts.add(
                        "AbuseIPDB: confidence ${d.optInt("abuseConfidenceScore")}% / ${d.optInt("totalReports")} reports (90d)"
                    )
                } else repParts.add("AbuseIPDB: HTTP ${resp.code}")
            } catch (e: Exception) {
                repParts.add("AbuseIPDB unavailable")
            }
        }

        r = r.copy(
            asn = asn, org = org, country = country, city = city,
            reputation = repParts.joinToString("; "), blocklisted = blocklisted,
            lookupTs = System.currentTimeMillis()
        )
        dao.update(r)
        return r
    }
}

/**
 * Best-effort reader of /proc/net/tcp{,6}. On Android 10+ this file is normally NOT readable
 * by regular apps; in that case [read] returns null and the UI says so instead of faking data.
 */
object ProcNetReader {
    data class Conn(val ip: String, val port: Int, val state: String)

    fun read(): List<Conn>? {
        val out = ArrayList<Conn>()
        var anyReadable = false
        for (name in listOf("tcp", "tcp6")) {
            try {
                val f = File("/proc/net/$name")
                if (!f.canRead()) continue
                val lines = f.readLines()
                anyReadable = true
                for (line in lines.drop(1)) {
                    val t = line.trim().split(Regex("\\s+"))
                    if (t.size < 4) continue
                    val remote = t[2].split(":")
                    if (remote.size != 2) continue
                    val ip = hexToIp(remote[0]) ?: continue
                    val port = remote[1].toIntOrNull(16) ?: continue
                    val st = when (t[3]) {
                        "01" -> "ESTABLISHED"
                        "02" -> "SYN_SENT"
                        "06" -> "TIME_WAIT"
                        "08" -> "CLOSE_WAIT"
                        else -> continue
                    }
                    if (ip == "0.0.0.0" || ip == "::" || ip.startsWith("127.") || ip == "::1") continue
                    out.add(Conn(ip, port, st))
                }
            } catch (e: Exception) {
                // unreadable
            }
        }
        return if (anyReadable) out.distinct() else null
    }

    private fun hexToIp(h: String): String? {
        return try {
            val bytes = ByteArray(h.length / 2) { h.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
            // /proc stores each 32-bit word in host (little-endian) order.
            val fixed = ByteArray(bytes.size)
            var i = 0
            while (i < bytes.size) {
                fixed[i] = bytes[i + 3]
                fixed[i + 1] = bytes[i + 2]
                fixed[i + 2] = bytes[i + 1]
                fixed[i + 3] = bytes[i]
                i += 4
            }
            InetAddress.getByAddress(fixed).hostAddress
        } catch (e: Exception) {
            null
        }
    }
}

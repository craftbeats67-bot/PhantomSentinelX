package com.phantom.sentinelx.firewall

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.system.OsConstants
import com.phantom.sentinelx.core.ServiceLocator
import com.phantom.sentinelx.data.BlockType
import com.phantom.sentinelx.data.DnsRecord
import com.phantom.sentinelx.data.FirewallMode
import com.phantom.sentinelx.data.Severity
import com.phantom.sentinelx.intel.IpIntel
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

data class FwState(
    val running: Boolean = false,
    val mode: FirewallMode = FirewallMode.OFF,
    val queries: Long = 0,
    val blocked: Long = 0,
    val dropped: Long = 0,
    val error: String? = null
)

/**
 * VpnService-based firewall (no root).
 *
 *  DNS_SHIELD : only the virtual DNS address is routed into the tunnel. Every DNS lookup of every
 *               app arrives here, is checked against the blocklists, logged (with the asking app when
 *               Android can attribute it) and forwarded to the upstream resolver through a protected socket.
 *               Non-DNS traffic never enters the tunnel, so browsing speed is unaffected.
 *  APP_BLOCK  : only the selected apps are routed into the tunnel and every packet is dropped.
 *  LOCKDOWN   : every app (except Phantom) is routed into the tunnel and every packet is dropped.
 *
 * Limits: apps using DNS-over-HTTPS/TLS or hard-coded IPs bypass DNS_SHIELD; DNS-over-TCP is not handled.
 */
class PhantomVpnService : VpnService() {

    companion object {
        const val ACTION_START = "com.phantom.sentinelx.VPN_START"
        const val ACTION_STOP = "com.phantom.sentinelx.VPN_STOP"
        const val EXTRA_MODE = "mode"
        const val VPN_ADDR = "10.77.0.1"
        const val DNS_ADDR = "10.77.0.2"

        val state = MutableStateFlow(FwState())
        private val reloadFlag = AtomicBoolean(true)

        fun requestReload() {
            reloadFlag.set(true)
        }
    }

    private var tun: ParcelFileDescriptor? = null
    private var worker: Thread? = null
    private var pool: ExecutorService? = null
    private var output: FileOutputStream? = null
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    @Volatile
    private var stopping = false

    @Volatile
    private var mode = FirewallMode.OFF

    @Volatile
    private var domainMap: Map<String, String> = emptyMap()

    @Volatile
    private var ipMap: Map<String, String> = emptyMap()
    private val loadLock = Any()

    private val queries = AtomicLong()
    private val blockedCount = AtomicLong()
    private val dropped = AtomicLong()
    private val lastEvent = ConcurrentHashMap<String, Long>()
    private val lastIpRecord = ConcurrentHashMap<String, Long>()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            ServiceLocator.settings.firewallMode = FirewallMode.OFF
            shutdown()
            stopSelf()
            return START_NOT_STICKY
        }
        val requested = intent?.getStringExtra(EXTRA_MODE)
        val m = try {
            if (requested != null) FirewallMode.valueOf(requested) else ServiceLocator.settings.firewallMode
        } catch (e: Exception) {
            FirewallMode.OFF
        }
        startVpn(m)
        return START_STICKY
    }

    private fun startVpn(m: FirewallMode) {
        shutdown()
        if (m == FirewallMode.OFF) {
            stopSelf()
            return
        }
        val settings = ServiceLocator.settings
        val b = Builder().setSession("Phantom Firewall").setMtu(1500)
        b.addAddress(VPN_ADDR, 32)
        try {
            b.addAddress("fd00:77::1", 128)
        } catch (e: Exception) {
            // IPv6 address optional
        }
        when (m) {
            FirewallMode.DNS_SHIELD -> {
                b.addDnsServer(DNS_ADDR)
                b.addRoute(DNS_ADDR, 32)
                disallowSelf(b)
            }
            FirewallMode.LOCKDOWN -> {
                b.addRoute("0.0.0.0", 0)
                b.addRoute("::", 0)
                disallowSelf(b)
            }
            FirewallMode.APP_BLOCK -> {
                var added = 0
                for (pkg in settings.blockedApps) {
                    if (pkg == packageName) continue
                    try {
                        b.addAllowedApplication(pkg)
                        added++
                    } catch (e: PackageManager.NameNotFoundException) {
                        // app was uninstalled
                    }
                }
                if (added == 0) {
                    fail("APP BLOCK needs at least one selected app")
                    return
                }
                b.addRoute("0.0.0.0", 0)
                b.addRoute("::", 0)
            }
            FirewallMode.OFF -> return
        }
        val pfd = try {
            b.establish()
        } catch (e: Exception) {
            null
        }
        if (pfd == null) {
            fail("VPN permission not granted (or revoked by another VPN)")
            return
        }
        tun = pfd
        mode = m
        stopping = false
        queries.set(0)
        blockedCount.set(0)
        dropped.set(0)
        output = FileOutputStream(pfd.fileDescriptor)
        pool = Executors.newFixedThreadPool(8)
        settings.firewallMode = m
        publish()
        scope.launch {
            ServiceLocator.logger.log(
                "FIREWALL", "FW_START", if (m == FirewallMode.LOCKDOWN) Severity.MEDIUM else Severity.INFO,
                "Firewall started: ${m.label}", m.desc, notify = false
            )
        }
        worker = Thread({ runLoop(pfd, m) }, "phantom-vpn").also { it.start() }
    }

    private fun disallowSelf(b: Builder) {
        try {
            b.addDisallowedApplication(packageName)
        } catch (e: Exception) {
            // ignore
        }
    }

    private fun fail(msg: String) {
        state.value = FwState(running = false, mode = FirewallMode.OFF, error = msg)
        ServiceLocator.settings.firewallMode = FirewallMode.OFF
        scope.launch {
            ServiceLocator.logger.log("FIREWALL", "FW_ERROR", Severity.LOW, "Firewall could not start", msg, notify = false)
        }
        shutdown()
        stopSelf()
    }

    private fun publish() {
        state.value = FwState(true, mode, queries.get(), blockedCount.get(), dropped.get(), null)
    }

    private fun runLoop(pfd: ParcelFileDescriptor, m: FirewallMode) {
        val input = FileInputStream(pfd.fileDescriptor)
        val buf = ByteArray(32767)
        val dnsAddr = InetAddress.getByName(DNS_ADDR).address
        while (!stopping) {
            val n = try {
                input.read(buf)
            } catch (e: IOException) {
                break
            }
            if (n < 0) break
            if (n == 0) {
                try {
                    Thread.sleep(10)
                } catch (e: InterruptedException) {
                    break
                }
                continue
            }
            try {
                if (m == FirewallMode.DNS_SHIELD) {
                    val udp = PacketUtil.parseUdp(buf, n) ?: continue
                    if (udp.dstPort != 53 || !udp.dstIp.contentEquals(dnsAddr)) continue
                    val q = Dns.parseQuery(udp.payload) ?: continue
                    pool?.execute { handleQuery(udp, q) }
                } else {
                    dropped.incrementAndGet()
                    val info = PacketUtil.parseInfo(buf, n)
                    if (info != null) noteBlockedAttempt(info)
                    if ((dropped.get() and 0x3F) == 0L) publish()
                }
            } catch (e: Exception) {
                // malformed packet or pool shut down: ignore
            }
        }
        if (!stopping) {
            // Tunnel ended unexpectedly (revoked / killed).
            state.value = state.value.copy(running = false)
        }
    }

    private fun noteBlockedAttempt(info: Ipv4Info) {
        val ip = PacketUtil.ipToString(info.dstIp)
        if (ip.isEmpty()) return
        val key = "$ip:${info.dstPort}"
        val now = System.currentTimeMillis()
        val last = lastIpRecord[key]
        if (last != null && now - last < 60_000) return
        if (lastIpRecord.size > 2000) lastIpRecord.clear()
        lastIpRecord[key] = now
        val proto = when (info.protocol) {
            6 -> "TCP"
            17 -> "UDP"
            1 -> "ICMP"
            else -> "PROTO${info.protocol}"
        }
        scope.launch { IpIntel.record(ip, info.dstPort, proto, null, "blocked-attempt") }
    }

    private fun ensureLists() {
        if (!reloadFlag.compareAndSet(true, false)) return
        synchronized(loadLock) {
            try {
                runBlocking {
                    val blocks = ServiceLocator.db.blocks()
                    val d = HashMap<String, String>()
                    for (e in blocks.allOfType(BlockType.DOMAIN)) d[e.value] = e.source
                    val i = HashMap<String, String>()
                    for (e in blocks.allOfType(BlockType.IP)) i[e.value] = e.source
                    domainMap = d
                    ipMap = i
                }
            } catch (e: Exception) {
                reloadFlag.set(true)
            }
        }
    }

    private fun matchDomain(name: String): String? {
        var d = name.trimEnd('.')
        while (true) {
            val hit = domainMap[d]
            if (hit != null) return hit
            val i = d.indexOf('.')
            if (i < 0) return null
            d = d.substring(i + 1)
        }
    }

    private fun resolvePkg(req: Ipv4Udp): String? {
        return try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val uid = cm.getConnectionOwnerUid(
                OsConstants.IPPROTO_UDP,
                InetSocketAddress(InetAddress.getByAddress(req.srcIp), req.srcPort),
                InetSocketAddress(InetAddress.getByAddress(req.dstIp), req.dstPort)
            )
            if (uid < 0) return null
            val pkgs = packageManager.getPackagesForUid(uid)
            if (pkgs != null && pkgs.isNotEmpty()) pkgs[0] else "uid:$uid"
        } catch (e: Exception) {
            null
        }
    }

    private fun reply(req: Ipv4Udp, dnsPayload: ByteArray) {
        val pkt = PacketUtil.buildUdpReply(req, dnsPayload)
        val o = output ?: return
        synchronized(o) {
            try {
                o.write(pkt)
            } catch (e: IOException) {
                // tunnel closed
            }
        }
    }

    private fun forward(data: ByteArray): ByteArray? {
        var sock: DatagramSocket? = null
        return try {
            val s = DatagramSocket()
            sock = s
            if (!protect(s)) return null
            s.soTimeout = 4000
            var upstream = ServiceLocator.settings.upstreamDns
            if (!IpIntel.looksLikeIp(upstream)) upstream = "1.1.1.1"
            s.send(DatagramPacket(data, data.size, InetAddress.getByName(upstream), 53))
            val buf = ByteArray(4096)
            val p = DatagramPacket(buf, buf.size)
            s.receive(p)
            buf.copyOf(p.length)
        } catch (e: Exception) {
            null
        } finally {
            sock?.close()
        }
    }

    private fun handleQuery(req: Ipv4Udp, q: DnsQuery) {
        ensureLists()
        val pkg = resolvePkg(req)
        queries.incrementAndGet()
        val src = matchDomain(q.name)
        if (src != null) {
            blockedCount.incrementAndGet()
            reply(req, Dns.buildNxdomain(q))
            store(q, true, "blocklist:$src", 3, null, pkg)
            logBlock(q.name, src, pkg, null)
            publish()
            return
        }
        val resp = forward(q.raw)
        if (resp == null) {
            store(q, false, "upstream timeout", -1, null, pkg)
            publish()
            return
        }
        val ans = Dns.parseResponse(resp)
        if (ans != null) {
            val bad = ans.ips.firstOrNull { ipMap.containsKey(it) }
            if (bad != null) {
                blockedCount.incrementAndGet()
                reply(req, Dns.buildNxdomain(q))
                val s = ipMap[bad] ?: "feed"
                store(q, true, "ip-blocklist:$s ($bad)", 3, ans.ips.joinToString(","), pkg)
                logBlock(q.name, s, pkg, bad)
                publish()
                return
            }
        }
        reply(req, resp)
        store(q, false, null, ans?.rcode ?: -1, ans?.ips?.joinToString(","), pkg)
        if (ans != null) {
            val now = System.currentTimeMillis()
            for (ip in ans.ips) {
                val last = lastIpRecord[ip]
                if (last != null && now - last < 30_000) continue
                if (lastIpRecord.size > 2000) lastIpRecord.clear()
                lastIpRecord[ip] = now
                scope.launch { IpIntel.record(ip, null, "DNS", q.name, "dns") }
            }
        }
        publish()
    }

    private fun store(q: DnsQuery, blocked: Boolean, reason: String?, rcode: Int, answers: String?, pkg: String?) {
        scope.launch {
            try {
                ServiceLocator.db.dns().insert(
                    DnsRecord(
                        ts = System.currentTimeMillis(), domain = q.name, qtype = q.qtype,
                        blocked = blocked, reason = reason, rcode = rcode, answers = answers, pkg = pkg
                    )
                )
            } catch (e: Exception) {
                // db closed during shutdown
            }
        }
    }

    private fun logBlock(domain: String, source: String, pkg: String?, ip: String?) {
        val now = System.currentTimeMillis()
        val key = "$domain|$pkg"
        val last = lastEvent[key]
        if (last != null && now - last < 600_000) return
        if (lastEvent.size > 2000) lastEvent.clear()
        lastEvent[key] = now
        val sev = if (source == "user") Severity.LOW else Severity.HIGH
        val detail = "Blocked DNS lookup for $domain (source: $source)" +
            (if (ip != null) ", resolved to listed IP $ip" else "") +
            (if (pkg != null) ". Requested by: $pkg" else ". Requesting app could not be attributed by Android.")
        scope.launch {
            ServiceLocator.logger.log(
                "FIREWALL", "DNS_BLOCK", sev, "Blocked: $domain", detail,
                ip = ip, domain = domain, pkg = pkg, notify = sev >= Severity.HIGH
            )
        }
    }

    private fun shutdown() {
        stopping = true
        try {
            tun?.close()
        } catch (e: Exception) {
            // ignore
        }
        tun = null
        worker?.interrupt()
        worker = null
        pool?.shutdownNow()
        pool = null
        output = null
        state.value = FwState(running = false, mode = FirewallMode.OFF, error = state.value.error)
    }

    override fun onRevoke() {
        scope.launch {
            ServiceLocator.logger.log(
                "FIREWALL", "FW_REVOKED", Severity.MEDIUM, "Firewall VPN was revoked",
                "Another VPN took over or the VPN permission was removed. Firewall protection is off.",
                notify = true
            )
        }
        ServiceLocator.settings.firewallMode = FirewallMode.OFF
        shutdown()
        super.onRevoke()
    }

    override fun onDestroy() {
        shutdown()
        scope.cancel()
        super.onDestroy()
    }
}

object FirewallController {
    val state get() = PhantomVpnService.state

    /** Non-null if the user still has to approve the system VPN dialog. */
    fun permissionIntent(ctx: Context): Intent? = VpnService.prepare(ctx)

    fun start(ctx: Context, mode: FirewallMode): Boolean {
        return try {
            val i = Intent(ctx, PhantomVpnService::class.java)
                .setAction(PhantomVpnService.ACTION_START)
                .putExtra(PhantomVpnService.EXTRA_MODE, mode.name)
            ctx.startService(i)
            true
        } catch (e: Exception) {
            false
        }
    }

    fun stop(ctx: Context) {
        ServiceLocator.settings.firewallMode = FirewallMode.OFF
        try {
            ctx.startService(Intent(ctx, PhantomVpnService::class.java).setAction(PhantomVpnService.ACTION_STOP))
        } catch (e: Exception) {
            // service not running
        }
    }
}

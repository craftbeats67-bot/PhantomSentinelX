package com.phantom.sentinelx

import android.app.Application
import android.content.pm.ApplicationInfo
import android.net.Uri
import androidx.compose.runtime.mutableStateListOf
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.phantom.sentinelx.analyzer.IncidentReport
import com.phantom.sentinelx.analyzer.ThreatAnalyzer
import com.phantom.sentinelx.core.Fmt
import com.phantom.sentinelx.core.ScanEngine
import com.phantom.sentinelx.core.SentinelService
import com.phantom.sentinelx.core.ServiceLocator
import com.phantom.sentinelx.data.EventView
import com.phantom.sentinelx.data.FirewallMode
import com.phantom.sentinelx.data.Severity
import com.phantom.sentinelx.firewall.FirewallController
import com.phantom.sentinelx.forensics.ExportFormat
import com.phantom.sentinelx.forensics.ExportResult
import com.phantom.sentinelx.forensics.ReportExporter
import com.phantom.sentinelx.intel.FeedUpdater
import com.phantom.sentinelx.intel.IpIntel
import com.phantom.sentinelx.intel.ProcNetReader
import com.phantom.sentinelx.phishing.UrlAnalyzer
import com.phantom.sentinelx.phishing.UrlVerdict
import com.phantom.sentinelx.sandbox.ApkAnalyzer
import com.phantom.sentinelx.sandbox.ApkReport
import com.phantom.sentinelx.watch.AppRisk
import com.phantom.sentinelx.watch.AppScanner
import com.phantom.sentinelx.watch.DeviceStatus
import com.phantom.sentinelx.watch.StatusCheck
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

data class DashState(
    val serviceRunning: Boolean = false,
    val threats24h: Int = 0,
    val high24h: Int = 0,
    val queries: Int = 0,
    val blockedQueries: Int = 0,
    val files: Int = 0,
    val ips: Int = 0,
    val lastScan: Long = 0,
    val checksOk: Int = 0,
    val checksTotal: Int = 0,
    val failedHigh: Int = 0,
    val level: String = "CHECKING"
)

class MainViewModel(app: Application) : AndroidViewModel(app) {
    private val ctx = app.applicationContext
    private val db = ServiceLocator.db
    private val logger = ServiceLocator.logger
    val settings = ServiceLocator.settings

    private fun <T> flowState(f: kotlinx.coroutines.flow.Flow<T>, init: T): StateFlow<T> =
        f.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5000), init)

    val events: StateFlow<List<EventView>> =
        flowState(db.events().observeRecent(400).map { l -> l.map { logger.decrypt(it) } }, emptyList())
    val dnsLog = flowState(db.dns().observeRecent(200), emptyList())
    val ips = flowState(db.ips().observeRecent(300), emptyList())
    val fileReports = flowState(db.files().observeRecent(100), emptyList())
    val userBlocks = flowState(db.blocks().observeUser(), emptyList())
    val blockCount = flowState(db.blocks().observeCount(), 0)
    val fw = FirewallController.state

    private val _dash = MutableStateFlow(DashState())
    val dash = _dash.asStateFlow()
    val checks = MutableStateFlow<List<StatusCheck>>(emptyList())
    val appRisks = MutableStateFlow<List<AppRisk>>(emptyList())
    val installedApps = MutableStateFlow<List<Pair<String, String>>>(emptyList())
    val busy = MutableStateFlow("")
    val report = MutableStateFlow<IncidentReport?>(null)
    val sandboxReport = MutableStateFlow<ApkReport?>(null)
    val urlVerdict = MutableStateFlow<UrlVerdict?>(null)
    val ipDetail = MutableStateFlow<String?>(null)
    val pendingUrl = MutableStateFlow<String?>(null)
    val toast = MutableSharedFlow<String>(extraBufferCapacity = 8)
    val terminal = mutableStateListOf<String>()
    val feedStatus = MutableStateFlow(settings.lastFeedStatus)

    init {
        terminal.add("PHANTOM SENTINEL X shell. Type 'help'.")
        refresh()
    }

    fun refresh() {
        viewModelScope.launch {
            try {
                val d = withContext(Dispatchers.IO) {
                    val now = System.currentTimeMillis()
                    val st = DeviceStatus.check(ctx)
                    checks.value = st
                    val ev = db.events()
                    val th = ev.countSince(now - 86_400_000L, Severity.MEDIUM)
                    val hi = ev.countSince(now - 86_400_000L, Severity.HIGH)
                    val fh = st.count { it.ok == false && it.severity >= Severity.HIGH }
                    val running = SentinelService.running
                    val level = when {
                        !running -> "UNPROTECTED"
                        hi > 0 || fh > 0 -> "AT RISK"
                        else -> "PROTECTED"
                    }
                    DashState(
                        running, th, hi, db.dns().count(), db.dns().countBlocked(), db.files().count(),
                        db.ips().count(), settings.lastScanTs, st.count { it.ok == true }, st.size, fh, level
                    )
                }
                _dash.value = d
                feedStatus.value = settings.lastFeedStatus
            } catch (e: Exception) {
                // keep previous state
            }
        }
    }

    private fun say(s: String) {
        toast.tryEmit(s)
    }

    fun scanNow() {
        if (busy.value.isNotEmpty()) return
        busy.value = "Scanning device and apps..."
        viewModelScope.launch {
            try {
                val r = withContext(Dispatchers.IO) { ScanEngine.runFullScan(ctx) }
                appRisks.value = r.risks
                report.value = r.report
                say("Scan finished: ${r.risks.size} apps checked, ${r.failed} weak device settings")
            } catch (e: Exception) {
                say("Scan failed: ${e.message}")
            } finally {
                busy.value = ""
                refresh()
            }
        }
    }

    fun loadRisks() {
        viewModelScope.launch {
            appRisks.value = withContext(Dispatchers.IO) { AppScanner.scan(ctx) }
        }
    }

    fun loadInstalledApps() {
        viewModelScope.launch {
            installedApps.value = withContext(Dispatchers.IO) {
                val pm = ctx.packageManager
                pm.getInstalledApplications(0)
                    .filter { (it.flags and ApplicationInfo.FLAG_SYSTEM) == 0 && it.packageName != ctx.packageName }
                    .map { (try { pm.getApplicationLabel(it).toString() } catch (e: Exception) { it.packageName }) to it.packageName }
                    .sortedBy { it.first.lowercase() }
            }
        }
    }

    fun toggleBlockedApp(pkg: String) {
        val cur = settings.blockedApps.toMutableSet()
        if (!cur.add(pkg)) cur.remove(pkg)
        settings.blockedApps = cur
        _blockedTick.value = _blockedTick.value + 1
    }

    private val _blockedTick = MutableStateFlow(0)
    val blockedTick = _blockedTick.asStateFlow()

    fun analyzeUri(uri: Uri) {
        if (busy.value.isNotEmpty()) return
        busy.value = "Hydra Sandbox: analysing (static, nothing is executed)..."
        viewModelScope.launch {
            try {
                sandboxReport.value = withContext(Dispatchers.IO) { ApkAnalyzer.analyzeUri(ctx, uri) }
            } catch (e: Exception) {
                say("Analysis failed: ${e.message}")
            } finally {
                busy.value = ""
                refresh()
            }
        }
    }

    fun analyzeInstalled(pkg: String) {
        val src = appRisks.value.firstOrNull { it.pkg == pkg }?.sourceDir ?: return
        if (busy.value.isNotEmpty()) return
        busy.value = "Hydra Sandbox: analysing installed app..."
        viewModelScope.launch {
            try {
                sandboxReport.value = withContext(Dispatchers.IO) {
                    ApkAnalyzer.analyzeFile(ctx, File(src), pkg + ".apk")
                }
                say("Report ready in Hydra Sandbox")
            } catch (e: Exception) {
                say("Analysis failed: ${e.message}")
            } finally {
                busy.value = ""
                refresh()
            }
        }
    }

    fun checkUrl(url: String, deep: Boolean) {
        if (url.isBlank() || busy.value.isNotEmpty()) return
        busy.value = "Checking link..."
        viewModelScope.launch {
            try {
                urlVerdict.value = withContext(Dispatchers.IO) { UrlAnalyzer.analyze(url, deep) }
            } catch (e: Exception) {
                say("Check failed: ${e.message}")
            } finally {
                busy.value = ""
                refresh()
            }
        }
    }

    fun lookupIp(ip: String) {
        val clean = ip.trim()
        if (!IpIntel.looksLikeIp(clean)) {
            say("Not a valid IP address")
            return
        }
        busy.value = "Looking up $clean..."
        viewModelScope.launch {
            try {
                val r = withContext(Dispatchers.IO) { IpIntel.lookup(clean) }
                ipDetail.value = r?.let {
                    "IP        : ${it.ip}\nASN       : ${it.asn ?: "n/a"}\nNetwork   : ${it.org ?: "n/a"}\n" +
                        "Location  : ${listOfNotNull(it.city, it.country).joinToString(", ").ifEmpty { "n/a" }} (approximate, usually the ISP)\n" +
                        "Reputation: ${it.reputation ?: "n/a"}\nSeen      : ${it.hits}x, last ${Fmt.full(it.lastSeen)}\n" +
                        "Last domain: ${it.domain ?: "n/a"}\n\n" +
                        "This describes a network, NOT a person. VPNs, proxies, CDNs and mobile carriers hide the real endpoint."
                }
            } catch (e: Exception) {
                say("Lookup failed: ${e.message}")
            } finally {
                busy.value = ""
            }
        }
    }

    fun scanActiveConnections() {
        viewModelScope.launch {
            val list = withContext(Dispatchers.IO) { ProcNetReader.read() }
            if (list == null) {
                say("Android blocks /proc/net for apps on this device. Use DNS Shield to record connections.")
            } else {
                withContext(Dispatchers.IO) { list.forEach { IpIntel.record(it.ip, it.port, "TCP", null, "proc-net") } }
                say("Recorded ${list.size} active connection(s)")
            }
            refresh()
        }
    }

    fun updateFeeds() {
        if (busy.value.isNotEmpty()) return
        busy.value = "Downloading threat feeds..."
        viewModelScope.launch {
            try {
                val s = withContext(Dispatchers.IO) { FeedUpdater.updateAll() }
                feedStatus.value = s
                say("Feeds updated")
            } catch (e: Exception) {
                say("Feed update failed: ${e.message}")
            } finally {
                busy.value = ""
            }
        }
    }

    fun addBlock(domain: String) {
        viewModelScope.launch {
            val ok = withContext(Dispatchers.IO) { FeedUpdater.addUserDomain(domain) }
            say(if (ok) "Blocked $domain" else "Not a valid domain")
        }
    }

    fun removeBlock(domain: String) {
        viewModelScope.launch { withContext(Dispatchers.IO) { FeedUpdater.removeUserDomain(domain) } }
    }

    fun runAnalyzer() {
        if (busy.value.isNotEmpty()) return
        busy.value = "Correlating logs..."
        viewModelScope.launch {
            try {
                report.value = withContext(Dispatchers.IO) { ThreatAnalyzer.analyze(ctx, 24, act = true) }
            } catch (e: Exception) {
                say("Analysis failed: ${e.message}")
            } finally {
                busy.value = ""
                refresh()
            }
        }
    }

    fun export(format: ExportFormat, done: (ExportResult) -> Unit) {
        if (busy.value.isNotEmpty()) return
        busy.value = "Exporting ${format.name}..."
        viewModelScope.launch {
            try {
                val r = withContext(Dispatchers.IO) { ReportExporter.export(ctx, format) }
                say(if (r.savedToDownloads) "Saved to Downloads/PhantomSentinelX" else "Report created (not saved to Downloads)")
                done(r)
            } catch (e: Exception) {
                say("Export failed: ${e.message}")
            } finally {
                busy.value = ""
            }
        }
    }

    fun clearAll() {
        viewModelScope.launch {
            withContext(Dispatchers.IO) {
                db.events().clear(); db.dns().clear(); db.ips().clear(); db.files().clear()
            }
            say("Logs cleared")
            refresh()
        }
    }

    // ---------------------------------------------------------------- terminal
    fun terminalCommand(raw: String) {
        val line = raw.trim()
        if (line.isEmpty()) return
        terminal.add("> $line")
        val parts = line.split(Regex("\\s+"))
        val cmd = parts[0].lowercase()
        val arg = parts.drop(1)
        viewModelScope.launch {
            try {
                when (cmd) {
                    "help" -> terminal.addAll(
                        listOf(
                            "status            protection summary",
                            "scan              full device + app scan",
                            "events [n]        last n security events",
                            "dns [n]           last n DNS lookups",
                            "ips [n]           recorded remote IPs",
                            "ip <addr>         ASN / geo / reputation lookup",
                            "check [-d] <url>  phishing check (-d visits the page)",
                            "block <domain>    add to custom blocklist",
                            "unblock <domain>  remove from custom blocklist",
                            "fw dns|apps|lockdown|off   firewall mode",
                            "analyze           AI threat analyzer report",
                            "feeds             update threat feeds",
                            "clear             clear this screen"
                        )
                    )
                    "clear" -> terminal.clear()
                    "status" -> {
                        refresh()
                        val d = withContext(Dispatchers.IO) { _dash.value }
                        val f = fw.value
                        terminal.add("Protection : ${d.level} (service ${if (SentinelService.running) "running" else "stopped"})")
                        terminal.add("Firewall   : ${if (f.running) f.mode.label else "off"}  queries ${f.queries}  blocked ${f.blocked}  dropped ${f.dropped}")
                        terminal.add("Threats 24h: ${d.threats24h} (high+ ${d.high24h})")
                        terminal.add("Last scan  : ${Fmt.ago(d.lastScan)}")
                    }
                    "scan" -> {
                        terminal.add("scanning...")
                        val r = withContext(Dispatchers.IO) { ScanEngine.runFullScan(ctx) }
                        appRisks.value = r.risks
                        report.value = r.report
                        terminal.add("${r.risks.size} apps, ${r.failed}/${r.total} weak settings, threat level ${Severity.name(r.report.level)} (${r.report.score}/100)")
                    }
                    "events" -> {
                        val n = arg.firstOrNull()?.toIntOrNull() ?: 10
                        val l = withContext(Dispatchers.IO) { db.events().recent(n.coerceIn(1, 200)) }
                        if (l.isEmpty()) terminal.add("(no events)")
                        l.forEach { terminal.add("${Fmt.time(it.ts)} [${Severity.name(it.severity)}] ${it.title}") }
                    }
                    "dns" -> {
                        val n = arg.firstOrNull()?.toIntOrNull() ?: 10
                        val l = withContext(Dispatchers.IO) { db.dns().recent(n.coerceIn(1, 200)) }
                        if (l.isEmpty()) terminal.add("(no DNS records - start DNS Shield)")
                        l.forEach { terminal.add("${Fmt.time(it.ts)} ${if (it.blocked) "BLOCK" else "ok   "} ${it.domain} ${it.pkg ?: ""}") }
                    }
                    "ips" -> {
                        val n = arg.firstOrNull()?.toIntOrNull() ?: 10
                        val l = withContext(Dispatchers.IO) { db.ips().recent(n.coerceIn(1, 200)) }
                        if (l.isEmpty()) terminal.add("(no IPs recorded yet)")
                        l.forEach { terminal.add("${it.ip}  x${it.hits}  ${it.domain ?: ""} ${if (it.blocklisted) "[BLOCKLISTED]" else ""}") }
                    }
                    "ip" -> {
                        val a = arg.firstOrNull()
                        if (a == null || !IpIntel.looksLikeIp(a)) terminal.add("usage: ip <address>")
                        else {
                            val r = withContext(Dispatchers.IO) { IpIntel.lookup(a) }
                            if (r == null) terminal.add("lookup failed") else {
                                terminal.add("ASN ${r.asn ?: "n/a"} | ${r.org ?: "n/a"} | ${listOfNotNull(r.city, r.country).joinToString(", ")}")
                                terminal.add(r.reputation ?: "")
                                terminal.add("(network info only, not a person's identity)")
                            }
                        }
                    }
                    "check" -> {
                        val deep = arg.firstOrNull() == "-d"
                        val u = (if (deep) arg.drop(1) else arg).firstOrNull()
                        if (u == null) terminal.add("usage: check [-d] <url>")
                        else {
                            val v = withContext(Dispatchers.IO) { UrlAnalyzer.analyze(u, deep) }
                            terminal.add("${v.label()} (score ${v.score})")
                            v.findings.forEach { terminal.add(" - $it") }
                        }
                    }
                    "block" -> {
                        val d = arg.firstOrNull()
                        if (d == null) terminal.add("usage: block <domain>")
                        else terminal.add(if (withContext(Dispatchers.IO) { FeedUpdater.addUserDomain(d) }) "blocked $d" else "invalid domain")
                    }
                    "unblock" -> {
                        val d = arg.firstOrNull()
                        if (d == null) terminal.add("usage: unblock <domain>")
                        else {
                            withContext(Dispatchers.IO) { FeedUpdater.removeUserDomain(d) }
                            terminal.add("removed $d")
                        }
                    }
                    "fw" -> {
                        val mode = when (arg.firstOrNull()) {
                            "dns" -> FirewallMode.DNS_SHIELD
                            "apps" -> FirewallMode.APP_BLOCK
                            "lockdown" -> FirewallMode.LOCKDOWN
                            "off" -> FirewallMode.OFF
                            else -> null
                        }
                        when {
                            mode == null -> terminal.add("usage: fw dns|apps|lockdown|off")
                            mode == FirewallMode.OFF -> {
                                FirewallController.stop(ctx)
                                terminal.add("firewall stopped")
                            }
                            FirewallController.permissionIntent(ctx) != null ->
                                terminal.add("VPN permission not granted yet. Open the Firewall screen once and approve it.")
                            else -> terminal.add(if (FirewallController.start(ctx, mode)) "starting ${mode.label}" else "could not start")
                        }
                    }
                    "analyze" -> {
                        val r = withContext(Dispatchers.IO) { ThreatAnalyzer.analyze(ctx, 24, act = true) }
                        report.value = r
                        r.render().lines().forEach { terminal.add(it) }
                    }
                    "feeds" -> {
                        terminal.add("downloading feeds...")
                        terminal.add(withContext(Dispatchers.IO) { FeedUpdater.updateAll() })
                    }
                    else -> terminal.add("unknown command '$cmd'. Type 'help'.")
                }
            } catch (e: Exception) {
                terminal.add("error: ${e.javaClass.simpleName}: ${e.message}")
            }
            refresh()
        }
    }
}

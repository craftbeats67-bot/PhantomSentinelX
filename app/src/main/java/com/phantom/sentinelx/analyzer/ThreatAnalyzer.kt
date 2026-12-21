package com.phantom.sentinelx.analyzer

import android.content.Context
import com.phantom.sentinelx.core.Fmt
import com.phantom.sentinelx.core.ServiceLocator
import com.phantom.sentinelx.data.DnsRecord
import com.phantom.sentinelx.data.FirewallMode
import com.phantom.sentinelx.data.Severity
import com.phantom.sentinelx.firewall.FirewallController
import com.phantom.sentinelx.firewall.PhantomVpnService
import com.phantom.sentinelx.watch.AppRisk
import com.phantom.sentinelx.watch.AppScanner
import com.phantom.sentinelx.watch.DeviceStatus
import kotlin.math.ln
import kotlin.math.sqrt

data class Finding(
    val severity: Int,
    val title: String,
    val explanation: String,
    val actions: List<String>,
    val pkg: String? = null
)

data class IncidentReport(
    val ts: Long,
    val score: Int,
    val level: Int,
    val summary: String,
    val findings: List<Finding>
) {
    fun render(): String {
        val sb = StringBuilder()
        sb.appendLine("PHANTOM SENTINEL X - INCIDENT REPORT")
        sb.appendLine("Generated: ${Fmt.full(ts)}")
        sb.appendLine("Threat level: ${Severity.name(level)}   Score: $score/100")
        sb.appendLine(summary)
        sb.appendLine()
        if (findings.isEmpty()) sb.appendLine("No correlated findings.")
        findings.forEachIndexed { i, f ->
            sb.appendLine("${i + 1}. [${Severity.name(f.severity)}] ${f.title}")
            sb.appendLine("   ${f.explanation}")
            f.actions.forEach { sb.appendLine("   -> $it") }
            sb.appendLine()
        }
        sb.appendLine("Method: on-device rule-based correlation of your own logs. No cloud AI, no data leaves the phone.")
        return sb.toString()
    }
}

/**
 * "AI Threat Analyzer": a transparent, on-device, rule-based correlation engine.
 * It reads the real logs (events, DNS records, app risk scores, device settings), classifies and
 * correlates them, assigns a severity and produces a readable report with recommended actions.
 * It does not use a cloud model and it does not invent evidence.
 */
object ThreatAnalyzer {

    private fun entropy(s: String): Double {
        if (s.isEmpty()) return 0.0
        val counts = HashMap<Char, Int>()
        for (c in s) counts[c] = (counts[c] ?: 0) + 1
        var e = 0.0
        for (v in counts.values) {
            val p = v.toDouble() / s.length
            e -= p * (ln(p) / ln(2.0))
        }
        return e
    }

    private fun sld(domain: String): String {
        val l = domain.split('.')
        return if (l.size >= 2) l[l.size - 2] else domain
    }

    suspend fun analyze(ctx: Context, windowHours: Int = 24, act: Boolean = false): IncidentReport {
        val db = ServiceLocator.db
        val now = System.currentTimeMillis()
        val since = now - windowHours * 3600_000L
        val events = db.events().since(since)
        val dns = db.dns().since(since)
        val status = DeviceStatus.check(ctx)
        val risks = AppScanner.scan(ctx)
        val riskMap = risks.associateBy { it.pkg }
        val findings = ArrayList<Finding>()

        fun label(pkg: String): String = riskMap[pkg]?.label ?: pkg
        fun suspicious(r: AppRisk?): Boolean = r != null && (r.score >= 4 || r.sideloaded)

        // R1: apps contacting blocklisted infrastructure
        val blockedBy = dns.filter { it.blocked && it.pkg != null && (it.reason ?: "").let { r -> r.startsWith("blocklist:") || r.startsWith("ip-blocklist:") } }
            .groupBy { it.pkg!! }
        for ((pkg, list) in blockedBy) {
            val src = list.mapNotNull { it.reason }.distinct().take(2).joinToString(", ")
            val domains = list.map { it.domain }.distinct().take(4).joinToString(", ")
            val r = riskMap[pkg]
            val feedHit = list.any { (it.reason ?: "").contains("urlhaus") || (it.reason ?: "").contains("feodo") }
            val sev = when {
                feedHit && suspicious(r) -> Severity.CRITICAL
                feedHit -> Severity.HIGH
                else -> Severity.MEDIUM
            }
            findings.add(
                Finding(
                    sev,
                    "${label(pkg)} contacted blocklisted hosts (${list.size}x)",
                    "Between ${Fmt.short(list.first().ts)} and ${Fmt.short(list.last().ts)} this app looked up: $domains. " +
                        "Matched: $src." + (if (r != null && suspicious(r)) " The app is also rated risky (score ${r.score}${if (r.sideloaded) ", sideloaded" else ""})." else ""),
                    listOf(
                        "Open the app's system settings and uninstall it if you do not recognise or need it",
                        "Revoke its permissions first if you want to keep it",
                        "Change passwords for accounts used on this phone if the app had access to them"
                    ), pkg
                )
            )
        }

        // R2: beaconing from suspicious apps (regular-interval lookups)
        val byPkgDomain = dns.filter { !it.blocked && it.pkg != null && it.rcode == 0 }.groupBy { it.pkg!! to it.domain }
        for ((key, list) in byPkgDomain) {
            if (list.size < 8 || !suspicious(riskMap[key.first])) continue
            val gaps = list.zipWithNext { a, b -> (b.ts - a.ts).toDouble() }.filter { it > 1000 }
            if (gaps.size < 6) continue
            val mean = gaps.average()
            val sd = sqrt(gaps.map { (it - mean) * (it - mean) }.average())
            if (mean in 15_000.0..1_800_000.0 && sd / mean < 0.15) {
                findings.add(
                    Finding(
                        Severity.HIGH,
                        "Beacon-like traffic: ${label(key.first)} -> ${key.second}",
                        "${list.size} lookups at a near-constant interval of ~${(mean / 1000).toInt()}s. Regular check-ins are typical of command-and-control software, " +
                            "though some legitimate apps also sync on a timer. The app is rated risky.",
                        listOf("Check whether you recognise the app and the domain", "Block the domain in Phantom Firewall > Custom blocklist", "Uninstall the app if unsure"),
                        key.first
                    )
                )
            }
        }

        // R3: DGA-like bursts of failed lookups
        val nx = dns.filter { !it.blocked && it.rcode == 3 && it.pkg != null }.groupBy { it.pkg!! }
        for ((pkg, list) in nx) {
            var i = 0
            var worst = 0
            var worstDomains: List<DnsRecord> = emptyList()
            for (j in list.indices) {
                while (list[j].ts - list[i].ts > 600_000) i++
                val win = list.subList(i, j + 1).distinctBy { it.domain }
                val randomish = win.count { entropy(sld(it.domain)) > 3.0 && sld(it.domain).length >= 8 }
                if (win.size >= 15 && randomish >= win.size / 2 && win.size > worst) {
                    worst = win.size
                    worstDomains = win
                }
            }
            if (worst > 0) {
                findings.add(
                    Finding(
                        Severity.HIGH,
                        "${label(pkg)}: burst of lookups to random-looking domains",
                        "$worst distinct non-existent, high-entropy domains within 10 minutes (e.g. ${worstDomains.take(3).joinToString { it.domain }}). " +
                            "Domain-generation algorithms used by some malware look like this.",
                        listOf("Scan the app in Hydra Sandbox", "Uninstall it if it is not from a source you trust"), pkg
                    )
                )
            }
        }

        // R4: high-risk apps even without network evidence
        for (r in risks.filter { it.severity >= Severity.HIGH }.take(5)) {
            if (findings.any { it.pkg == r.pkg }) continue
            findings.add(
                Finding(
                    r.severity, "High-risk app: ${r.label}",
                    "Risk score ${r.score}. " + r.reasons.take(5).joinToString("; "),
                    listOf("Review the permissions in system settings", "Analyse the APK in Hydra Sandbox", "Uninstall if it is not essential"), r.pkg
                )
            )
        }

        // R5: device posture
        val failed = status.filter { it.ok == false && it.severity >= Severity.LOW }
        for (c in failed.filter { it.severity >= Severity.HIGH }) {
            findings.add(Finding(c.severity, c.label + ": weak", c.detail, listOf("Fix this in Android Settings > Security")))
        }
        val medium = failed.filter { it.severity in Severity.MEDIUM until Severity.HIGH }
        if (medium.size >= 2) {
            findings.add(
                Finding(
                    Severity.MEDIUM, "Several device protections are weak (${medium.size})",
                    medium.joinToString("; ") { it.label + " - " + it.detail },
                    listOf("Work through the list in Zero-Day Watch > Device checks")
                )
            )
        }

        // R6: other logged high severity events in window (excluding ones already explained)
        val hiEvents = events.filter { it.severity >= Severity.HIGH && it.module != "AI THREAT ANALYZER" && it.type != "DNS_BLOCK" && it.type != "APP_RISK" }
        if (hiEvents.isNotEmpty()) {
            findings.add(
                Finding(
                    Severity.MEDIUM, "${hiEvents.size} other high-severity event(s) logged",
                    hiEvents.groupBy { it.type }.entries.joinToString("; ") { "${it.key} x${it.value.size}" },
                    listOf("Open Forensics to read each event")
                )
            )
        }
        if (events.any { it.type == "FW_REVOKED" }) {
            findings.add(
                Finding(
                    Severity.MEDIUM, "Firewall VPN was revoked",
                    "Android removed Phantom's VPN (another VPN app took over or the permission was removed). DNS filtering is off until restarted.",
                    listOf("Open Firewall and start DNS Shield again")
                )
            )
        }

        val sorted = findings.sortedByDescending { it.severity }
        var score = 0
        for (f in sorted) score += when (f.severity) {
            Severity.CRITICAL -> 40
            Severity.HIGH -> 20
            Severity.MEDIUM -> 8
            Severity.LOW -> 2
            else -> 0
        }
        score = score.coerceAtMost(100)
        val level = when {
            score >= 60 -> Severity.CRITICAL
            score >= 35 -> Severity.HIGH
            score >= 15 -> Severity.MEDIUM
            score >= 3 -> Severity.LOW
            else -> Severity.INFO
        }
        val summary = "Analysed ${events.size} events, ${dns.size} DNS lookups and ${risks.size} installed apps from the last ${windowHours}h. " +
            if (sorted.isEmpty()) "No threats were correlated. This is a statement about the data collected, not a guarantee of safety."
            else "${sorted.size} finding(s), most severe: ${Severity.name(sorted.first().severity)}."

        if (act) {
            for (f in sorted.filter { it.severity >= Severity.HIGH }) {
                val fresh = ServiceLocator.logger.logOnce(
                    6 * 3600_000L, "AI THREAT ANALYZER", "CORRELATION", f.severity, f.title, f.explanation, pkg = f.pkg
                )
                if (fresh && f.severity == Severity.CRITICAL && ServiceLocator.settings.autoLockdown) {
                    autoLockdown(ctx, f)
                }
            }
        }
        return IncidentReport(now, score, level, summary, sorted)
    }

    private suspend fun autoLockdown(ctx: Context, f: Finding) {
        val st = PhantomVpnService.state.value
        if (st.running && st.mode == FirewallMode.LOCKDOWN) return
        if (FirewallController.permissionIntent(ctx) != null) {
            ServiceLocator.logger.log(
                "EMERGENCY DEFENSE", "AUTO_LOCKDOWN_BLOCKED", Severity.HIGH,
                "Auto-lockdown could not start",
                "Critical threat '${f.title}' detected but the VPN permission has not been granted yet. Open Phantom and enable Firewall once."
            )
            return
        }
        val ok = FirewallController.start(ctx, FirewallMode.LOCKDOWN)
        ServiceLocator.logger.log(
            "EMERGENCY DEFENSE", "AUTO_LOCKDOWN", Severity.CRITICAL,
            if (ok) "Emergency lockdown activated" else "Emergency lockdown failed",
            "Triggered by: ${f.title}. All network traffic is blocked until you disable lockdown in Phantom."
        )
    }
}

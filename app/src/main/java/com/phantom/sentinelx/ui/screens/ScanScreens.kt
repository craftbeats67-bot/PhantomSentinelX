package com.phantom.sentinelx.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.phantom.sentinelx.MainViewModel
import com.phantom.sentinelx.core.Fmt
import com.phantom.sentinelx.data.Severity
import com.phantom.sentinelx.ui.components.GlassCard
import com.phantom.sentinelx.ui.components.NeonButton
import com.phantom.sentinelx.ui.components.SectionTitle
import com.phantom.sentinelx.ui.components.SeverityChip
import com.phantom.sentinelx.ui.components.sevColor
import com.phantom.sentinelx.ui.theme.Px

@Composable
fun WatchScreen(vm: MainViewModel, actions: Actions, onBack: () -> Unit) {
    val checks by vm.checks.collectAsStateWithLifecycle()
    val risks by vm.appRisks.collectAsStateWithLifecycle()
    val busy by vm.busy.collectAsStateWithLifecycle()
    var expanded by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(Unit) {
        vm.refresh()
        if (risks.isEmpty()) vm.loadRisks()
    }
    Page("ZERO-DAY WATCH", onBack) {
        item {
            GlassCard(Modifier.fillMaxWidth()) {
                Text(
                    "Heuristic watch over installed apps and device settings: dangerous permission combinations, " +
                        "sideloaded installs, enabled accessibility / notification-listener / device-admin abuse, " +
                        "and new installs. It reports suspicious behaviour; it does NOT claim to detect every zero-day.",
                    color = Px.Muted, fontSize = 11.sp
                )
                NeonButton("SCAN NOW", { vm.scanNow() }, Modifier.fillMaxWidth().padding(top = 8.dp), filled = true, enabled = busy.isEmpty())
                if (busy.isNotEmpty()) Mono(busy, Px.Amber, 11, Modifier.padding(top = 6.dp))
            }
        }
        item { SectionTitle("DEVICE CHECKS") }
        items(checks, key = { it.id }) { c ->
            val col = when (c.ok) {
                true -> Px.Ok
                false -> sevColor(c.severity)
                null -> Px.Muted
            }
            GlassCard(Modifier.fillMaxWidth(), border = col) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        when (c.ok) { true -> "OK"; false -> "WEAK"; null -> "?" } + "  ",
                        color = col, fontFamily = FontFamily.Monospace, fontSize = 11.sp
                    )
                    Text(c.label, color = Px.Text, fontSize = 13.sp)
                }
                Text(c.detail, color = Px.Muted, fontSize = 11.sp, modifier = Modifier.padding(top = 2.dp))
                if (c.ok == false && c.id == "battery") NeonButton("EXEMPT PHANTOM", { actions.batteryExempt() }, Modifier.padding(top = 6.dp))
                if (c.ok == false && c.id == "private_dns") NeonButton("OPEN NETWORK SETTINGS", { actions.openPrivateDns() }, Modifier.padding(top = 6.dp))
            }
        }
        item { SectionTitle("APP RISK RANKING (${risks.size} non-system apps)") }
        item {
            NeonButton("OPEN ACCESSIBILITY SETTINGS", { actions.openAccessibility() }, Modifier.fillMaxWidth(), color = Px.Purple)
        }
        items(risks.take(60), key = { it.pkg }) { r ->
            val open = expanded == r.pkg
            GlassCard(Modifier.fillMaxWidth(), border = sevColor(r.severity), onClick = { expanded = if (open) null else r.pkg }) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    SeverityChip(r.severity)
                    Text("  ${r.label}", color = Px.Text, fontSize = 13.sp, modifier = Modifier.weight(1f))
                    Mono("score ${r.score}", Px.Muted, 10)
                }
                Mono(r.pkg + "  |  installed " + Fmt.short(r.installTime) + if (r.sideloaded) "  |  SIDELOADED" else "", Px.Muted, 9, Modifier.padding(top = 2.dp))
                if (open) {
                    if (r.reasons.isEmpty()) Text("No risky capabilities found.", color = Px.Muted, fontSize = 11.sp, modifier = Modifier.padding(top = 4.dp))
                    r.reasons.forEach { Text("- $it", color = Px.Text, fontSize = 11.sp, modifier = Modifier.padding(top = 2.dp)) }
                    Row(Modifier.fillMaxWidth().padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        NeonButton("ANALYZE APK", { vm.analyzeInstalled(r.pkg) }, Modifier.weight(1f))
                        NeonButton("APP SETTINGS", { actions.openAppInfo(r.pkg) }, Modifier.weight(1f), color = Px.Amber)
                    }
                }
            }
        }
    }
}

@Composable
fun SandboxScreen(vm: MainViewModel, actions: Actions, onBack: () -> Unit) {
    val rep by vm.sandboxReport.collectAsStateWithLifecycle()
    val history by vm.fileReports.collectAsStateWithLifecycle()
    val busy by vm.busy.collectAsStateWithLifecycle()
    Page("HYDRA SANDBOX", onBack) {
        item {
            GlassCard(Modifier.fillMaxWidth()) {
                Text(
                    "Pick any file (APK, ZIP, document, script). Hydra copies it into private app storage, computes SHA-256/SHA-1/MD5, " +
                        "reads the manifest, permissions, signing certificate and components, scans the code for suspicious strings and " +
                        "checks embedded URLs against the threat feeds. The file is NEVER executed or installed, and the copy is deleted afterwards. " +
                        "Add a VirusTotal key in Settings for a hash-only reputation lookup.",
                    color = Px.Muted, fontSize = 11.sp
                )
                NeonButton("SELECT FILE TO ANALYZE", { actions.pickFile() }, Modifier.fillMaxWidth().padding(top = 8.dp), filled = true, enabled = busy.isEmpty())
                if (busy.isNotEmpty()) Mono(busy, Px.Amber, 11, Modifier.padding(top = 6.dp))
            }
        }
        val r = rep
        if (r != null) {
            item {
                GlassCard(Modifier.fillMaxWidth(), border = sevColor(r.severity)) {
                    Text(r.verdict(), color = sevColor(r.severity), fontFamily = FontFamily.Monospace, fontSize = 15.sp)
                    Mono(r.render(), Px.Text, 10, Modifier.padding(top = 6.dp))
                }
            }
        }
        item { SectionTitle("ANALYSIS HISTORY") }
        if (history.isEmpty()) item { Mono("No files analysed yet.", Px.Muted) }
        items(history, key = { it.id }) { f ->
            GlassCard(Modifier.fillMaxWidth(), border = sevColor(f.severity)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    SeverityChip(f.severity)
                    Text("  ${f.name}", color = Px.Text, fontSize = 12.sp, modifier = Modifier.weight(1f))
                    Mono(Fmt.short(f.ts), Px.Muted, 9)
                }
                Mono("${f.kind}  |  ${Fmt.bytes(f.size)}  |  score ${f.score}", Px.Muted, 9, Modifier.padding(top = 2.dp))
                Mono("SHA-256 ${f.sha256}", Px.Muted, 8, Modifier.padding(top = 2.dp))
            }
        }
    }
}

@Composable
fun IntelScreen(vm: MainViewModel, onBack: () -> Unit) {
    val ips by vm.ips.collectAsStateWithLifecycle()
    val detail by vm.ipDetail.collectAsStateWithLifecycle()
    val busy by vm.busy.collectAsStateWithLifecycle()
    var query by remember { mutableStateOf("") }
    Page("IP INTELLIGENCE", onBack) {
        item {
            GlassCard(Modifier.fillMaxWidth()) {
                Text(
                    "Remote IPs seen by Phantom (DNS answers, traffic dropped by lockdown / app block, readable connections). " +
                        "Lookups add ASN, network owner, approximate location and reputation. " +
                        "An IP address identifies a network endpoint, NOT a person: VPNs, proxies, CDNs and carrier NAT hide the real source.",
                    color = Px.Muted, fontSize = 11.sp
                )
                Row(Modifier.fillMaxWidth().padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    PhantomField(query, { query = it }, "IP address", Modifier.weight(1f))
                    NeonButton("LOOKUP", { vm.lookupIp(query) }, enabled = busy.isEmpty())
                }
                NeonButton("SCAN ACTIVE CONNECTIONS", { vm.scanActiveConnections() }, Modifier.fillMaxWidth().padding(top = 8.dp), color = Px.Purple)
                if (busy.isNotEmpty()) Mono(busy, Px.Amber, 11, Modifier.padding(top = 6.dp))
            }
        }
        val d = detail
        if (d != null) item { GlassCard(Modifier.fillMaxWidth(), border = Px.Cyan) { Mono(d, Px.Text, 11) } }
        item { SectionTitle("RECORDED REMOTE ADDRESSES (${ips.size})") }
        if (ips.isEmpty()) item { Mono("Nothing recorded yet. Start DNS Shield or LOCKDOWN to begin collecting real connection data.", Px.Muted) }
        items(ips.take(100), key = { it.id }) { i ->
            GlassCard(Modifier.fillMaxWidth(), border = if (i.blocklisted) Px.Red else Px.Purple, onClick = { query = i.ip; vm.lookupIp(i.ip) }) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Mono(i.ip, if (i.blocklisted) Px.Red else Px.Text, 13, Modifier.weight(1f))
                    Mono("x${i.hits}", Px.Muted, 10)
                }
                Mono(
                    (i.domain ?: "no domain") + "  |  " + (i.protocol ?: "?") + (if (i.port != null) ":" + i.port else "") + "  |  " + i.source,
                    Px.Muted, 9, Modifier.padding(top = 2.dp)
                )
                Mono("first ${Fmt.short(i.firstSeen)}  last ${Fmt.short(i.lastSeen)}", Px.Muted, 9)
                val geo = listOfNotNull(i.asn, i.org, i.country).joinToString(" / ")
                if (geo.isNotEmpty()) Mono(geo, Px.Cyan, 10)
                if (i.blocklisted) Mono("LISTED on a botnet C2 blocklist", Px.Red, 10)
            }
        }
    }
}

@Composable
fun PhishingScreen(vm: MainViewModel, onBack: () -> Unit) {
    val verdict by vm.urlVerdict.collectAsStateWithLifecycle()
    val busy by vm.busy.collectAsStateWithLifecycle()
    val pending by vm.pendingUrl.collectAsStateWithLifecycle()
    var url by remember { mutableStateOf("") }
    var deep by remember { mutableStateOf(false) }
    LaunchedEffect(pending) {
        val p = pending
        if (p != null) {
            url = p
            vm.pendingUrl.value = null
            vm.checkUrl(p, false)
        }
    }
    Page("PHISHING DEFENSE", onBack) {
        item {
            GlassCard(Modifier.fillMaxWidth()) {
                Text(
                    "Paste a link, or use Share > Phantom Sentinel X from any app. Checks: threat feeds (URLhaus, OpenPhish), look-alike brand domains, " +
                        "punycode/homographs, IP hosts, '@' tricks, shorteners, abused TLDs. Deep check visits the page to look for fake login forms " +
                        "(the site will see your IP). No indicators found never means guaranteed safe.",
                    color = Px.Muted, fontSize = 11.sp
                )
                PhantomField(url, { url = it }, "https://...", Modifier.padding(top = 8.dp))
                Row(Modifier.fillMaxWidth().padding(top = 6.dp), verticalAlignment = Alignment.CenterVertically) {
                    PhantomSwitch(deep) { deep = it }
                    Text("  Deep check (visit page)", color = Px.Text, fontSize = 12.sp)
                }
                NeonButton("CHECK LINK", { vm.checkUrl(url, deep) }, Modifier.fillMaxWidth().padding(top = 8.dp), filled = true, enabled = busy.isEmpty())
                if (busy.isNotEmpty()) Mono(busy, Px.Amber, 11, Modifier.padding(top = 6.dp))
            }
        }
        val v = verdict
        if (v != null) {
            item {
                GlassCard(Modifier.fillMaxWidth(), border = sevColor(v.severity)) {
                    Text(v.label(), color = sevColor(v.severity), fontFamily = FontFamily.Monospace, fontSize = 18.sp)
                    Mono("score ${v.score}  |  host ${v.host}  |  page inspected: ${if (v.pageChecked) "yes" else "no"}", Px.Muted, 10, Modifier.padding(top = 2.dp))
                    v.findings.forEach { Text("- $it", color = Px.Text, fontSize = 12.sp, modifier = Modifier.padding(top = 4.dp)) }
                    if (v.severity >= Severity.MEDIUM) {
                        Text(
                            "Do not enter passwords, OTPs or payment details. If you already did, change that password now and contact your bank.",
                            color = Px.Amber, fontSize = 11.sp, modifier = Modifier.padding(top = 8.dp)
                        )
                    }
                }
            }
        }
    }
}

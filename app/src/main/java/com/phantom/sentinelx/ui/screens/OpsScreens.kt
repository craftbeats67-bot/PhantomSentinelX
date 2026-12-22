package com.phantom.sentinelx.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Text
import com.phantom.sentinelx.sound.Sfx
import com.phantom.sentinelx.sound.SoundEngine
import com.phantom.sentinelx.sound.SoundModule
import com.phantom.sentinelx.ui.components.NeuralGraph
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
import com.phantom.sentinelx.data.FirewallMode
import com.phantom.sentinelx.data.Severity
import com.phantom.sentinelx.forensics.ExportFormat
import com.phantom.sentinelx.forensics.ExportResult
import com.phantom.sentinelx.ui.components.EventRow
import com.phantom.sentinelx.ui.components.GlassCard
import com.phantom.sentinelx.ui.components.NeonButton
import com.phantom.sentinelx.ui.components.SectionTitle
import com.phantom.sentinelx.ui.components.SeverityChip
import com.phantom.sentinelx.ui.components.sevColor
import com.phantom.sentinelx.ui.theme.Px

@Composable
fun AnalyzerScreen(vm: MainViewModel, onBack: () -> Unit) {
    val rep by vm.report.collectAsStateWithLifecycle()
    val busy by vm.busy.collectAsStateWithLifecycle()
    Page("AI THREAT ANALYZER", onBack) {
        item { NeuralGraph(running = busy.startsWith("Correlat")) }
        item {
            GlassCard(Modifier.fillMaxWidth()) {
                Text(
                    "Correlates your real logs of the last 24h (security events, DNS lookups per app, app risk scores, device settings), " +
                        "classifies findings, assigns severity and recommends actions. It is a transparent on-device rule engine: " +
                        "no cloud model, no data leaves the phone, no invented evidence.",
                    color = Px.Muted, fontSize = 11.sp
                )
                NeonButton("RUN ANALYSIS", { vm.runAnalyzer() }, Modifier.fillMaxWidth().padding(top = 8.dp), filled = true, enabled = busy.isEmpty())
                if (busy.isNotEmpty()) Mono(busy, Px.Amber, 11, Modifier.padding(top = 6.dp))
            }
        }
        val r = rep
        if (r != null) {
            item {
                GlassCard(Modifier.fillMaxWidth(), border = sevColor(r.level)) {
                    Text("THREAT SCORE ${r.score}/100", color = sevColor(r.level), fontFamily = FontFamily.Monospace, fontSize = 20.sp)
                    Mono("Level ${Severity.name(r.level)}  |  ${Fmt.full(r.ts)}", Px.Muted, 10, Modifier.padding(top = 2.dp))
                    Text(r.summary, color = Px.Text, fontSize = 12.sp, modifier = Modifier.padding(top = 6.dp))
                }
            }
            items(r.findings) { f ->
                GlassCard(Modifier.fillMaxWidth(), border = sevColor(f.severity)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        SeverityChip(f.severity)
                        Text("  ${f.title}", color = Px.Text, fontSize = 13.sp, modifier = Modifier.weight(1f))
                    }
                    Text(f.explanation, color = Px.Muted, fontSize = 11.sp, modifier = Modifier.padding(top = 4.dp))
                    Mono("RECOMMENDED", Px.Red, 9, Modifier.padding(top = 6.dp))
                    f.actions.forEach { Text("-> $it", color = Px.Text, fontSize = 11.sp, modifier = Modifier.padding(top = 2.dp)) }
                }
            }
        }
    }
}

@Composable
fun ForensicsScreen(vm: MainViewModel, actions: Actions, onBack: () -> Unit) {
    val events by vm.events.collectAsStateWithLifecycle()
    val busy by vm.busy.collectAsStateWithLifecycle()
    var minSev by remember { mutableStateOf(0) }
    var last by remember { mutableStateOf<ExportResult?>(null) }
    var lastFmt by remember { mutableStateOf(ExportFormat.TXT) }
    var confirm by remember { mutableStateOf(false) }
    val shown = events.filter { it.severity >= minSev }
    Page("DIGITAL FORENSICS", onBack) {
        item {
            GlassCard(Modifier.fillMaxWidth()) {
                Text(
                    "Every event is timestamped; free-text details are stored AES-256-GCM encrypted with an Android Keystore key. " +
                        "Exports include events, blocked lookups, IP/connection records and file hashes. IPs are not proof of identity.",
                    color = Px.Muted, fontSize = 11.sp
                )
                Row(Modifier.fillMaxWidth().padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    for (f in ExportFormat.values()) {
                        NeonButton("EXPORT ${f.name}", { lastFmt = f; vm.export(f) { last = it } }, Modifier.weight(1f), enabled = busy.isEmpty(), filled = true)
                    }
                }
                if (busy.isNotEmpty()) Mono(busy, Px.Amber, 11, Modifier.padding(top = 6.dp))
            }
        }
        val l = last
        if (l != null) {
            item {
                GlassCard(Modifier.fillMaxWidth(), border = Px.Ok) {
                    Mono(l.file.name, Px.Ok, 11)
                    Mono(if (l.savedToDownloads) "Saved in Downloads/PhantomSentinelX" else "Not saved to Downloads (use Share)", Px.Muted, 10)
                    Mono("SHA-256 ${l.sha256}", Px.Muted, 8, Modifier.padding(top = 2.dp))
                    NeonButton("SHARE", { actions.share(l.shareUri, lastFmt.mime) }, Modifier.fillMaxWidth().padding(top = 6.dp))
                }
            }
        }
        item { SectionTitle("INCIDENT TIMELINE (${shown.size})") }
        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf("ALL" to 0, "LOW+" to 1, "MED+" to 2, "HIGH+" to 3).forEach { (n, v) ->
                    NeonButton(n, { minSev = v }, Modifier.weight(1f), color = if (minSev == v) Px.Red else Px.Muted, filled = minSev == v)
                }
            }
        }
        if (shown.isEmpty()) item { Mono("No events for this filter.", Px.Muted) }
        items(shown.take(150), key = { it.id }) { EventRow(it) }
        item {
            if (!confirm) NeonButton("CLEAR ALL LOGS", { confirm = true }, Modifier.fillMaxWidth(), color = Px.Muted)
            else Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                NeonButton("YES, DELETE EVERYTHING", { vm.clearAll(); confirm = false }, Modifier.weight(1f), filled = true)
                NeonButton("CANCEL", { confirm = false }, Modifier.weight(1f), color = Px.Muted)
            }
        }
    }
}

@Composable
fun EmergencyScreen(vm: MainViewModel, actions: Actions, onBack: () -> Unit) {
    val fw by vm.fw.collectAsStateWithLifecycle()
    var auto by remember { mutableStateOf(vm.settings.autoLockdown) }
    val locked = fw.running && fw.mode == FirewallMode.LOCKDOWN
    Page("EMERGENCY DEFENSE", onBack) {
        item {
            GlassCard(Modifier.fillMaxWidth(), border = if (locked) Px.Ok else Px.Red) {
                Text(
                    if (locked) "LOCKDOWN ACTIVE" else "LOCKDOWN INACTIVE",
                    color = if (locked) Px.Ok else Px.Red, fontFamily = FontFamily.Monospace, fontSize = 20.sp
                )
                Text(
                    if (locked) "All apps except Phantom are cut off from the network. ${fw.dropped} packet(s) dropped so far."
                    else "One tap blackholes ALL network traffic of every app (Android VPN mechanism, no root). Use it if you suspect an active compromise.",
                    color = Px.Muted, fontSize = 12.sp, modifier = Modifier.padding(top = 4.dp)
                )
                if (locked) NeonButton("DISABLE LOCKDOWN", { actions.stopFirewall() }, Modifier.fillMaxWidth().padding(top = 10.dp), color = Px.Ok, filled = true)
                else NeonButton("ACTIVATE EMERGENCY LOCKDOWN", { actions.startFirewall(FirewallMode.LOCKDOWN) }, Modifier.fillMaxWidth().padding(top = 10.dp), filled = true)
            }
        }
        item {
            GlassCard(Modifier.fillMaxWidth()) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("Auto-lockdown on CRITICAL threat", color = Px.Text, fontSize = 13.sp)
                        Text(
                            "When the analyzer correlates a critical finding (e.g. a risky app contacting a known malware host), lockdown starts by itself. " +
                                "Requires the VPN permission to have been granted once.",
                            color = Px.Muted, fontSize = 10.sp
                        )
                    }
                    PhantomSwitch(auto) { auto = it; vm.settings.autoLockdown = it }
                }
            }
        }
        item { SectionTitle("SAFE RECOVERY GUIDE") }
        val steps = listOf(
            "1. Keep lockdown ON while you work through the steps below.",
            "2. Open Zero-Day Watch and uninstall (via APP SETTINGS) any app you do not recognise, starting with the highest score.",
            "3. Android Settings > Accessibility, Notification access and Device admin apps: remove anything you did not enable yourself.",
            "4. Turn off USB debugging and Developer options; install the latest system update.",
            "5. From ANOTHER trusted device change the passwords of email, banking and social accounts, and enable 2-step verification.",
            "6. Call your bank if you entered card/UPI details on a suspicious page; in India report fraud at cybercrime.gov.in or call 1930.",
            "7. Export a forensic report (Digital Forensics) before clearing anything, then disable lockdown and run a scan.",
            "8. If the problem returns, back up photos/contacts only and factory-reset the phone."
        )
        items(steps) { Text(it, color = Px.Text, fontSize = 12.sp) }
        item {
            Text(
                "Phantom never attacks or traces anyone. Retaliation or unauthorised access is illegal and is not a feature of this app.",
                color = Px.Muted, fontSize = 10.sp
            )
        }
    }
}

@Composable
fun SettingsScreen(vm: MainViewModel, actions: Actions, onBack: () -> Unit) {
    val s = vm.settings
    var interval by remember { mutableStateOf(s.scanIntervalMin) }
    var retention by remember { mutableStateOf(s.retentionDays) }
    var restore by remember { mutableStateOf(s.restoreFirewallOnBoot) }
    var vt by remember { mutableStateOf(s.virusTotalKey) }
    var abuse by remember { mutableStateOf(s.abuseIpDbKey) }
    Page("SETTINGS", onBack) {
        item { SectionTitle("SOUND ENGINE") }
        item {
            val rev = SoundEngine.revision   // recompose when a module switch changes
            GlassCard(Modifier.fillMaxWidth()) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Sound effects (master)", color = Px.Text, fontSize = 13.sp, modifier = Modifier.weight(1f))
                    PhantomSwitch(!SoundEngine.muted) { SoundEngine.applyMuted(!it) }
                }
                Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.padding(top = 6.dp)) {
                    Text("Electric touch effect (blue/red lightning)", color = Px.Text, fontSize = 13.sp, modifier = Modifier.weight(1f))
                    PhantomSwitch(SoundEngine.touchFx) { SoundEngine.applyTouchFx(it) }
                }
                Text("Volume  ${(SoundEngine.volume * 100).toInt()}%", color = Px.Muted, fontFamily = FontFamily.Monospace, fontSize = 11.sp, modifier = Modifier.padding(top = 8.dp))
                Slider(
                    value = SoundEngine.volume, onValueChange = { SoundEngine.applyVolume(it) },
                    onValueChangeFinished = { SoundEngine.play(Sfx.CLICK) },
                    colors = SliderDefaults.colors(thumbColor = Px.Red, activeTrackColor = Px.Red, inactiveTrackColor = Px.RedDeep.copy(alpha = 0.4f))
                )
                Text("One effect plays at a time; urgent alerts are never cut off by clicks.", color = Px.Muted, fontSize = 10.sp)
            }
        }
        for (m in SoundModule.values()) {
            item {
                GlassCard(Modifier.fillMaxWidth()) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(m.label, color = Px.Text, fontSize = 12.sp, modifier = Modifier.weight(1f))
                        NeonButton("TEST", {
                            SoundEngine.play(
                                when (m) {
                                    SoundModule.UI -> Sfx.CLICK
                                    SoundModule.DASHBOARD -> Sfx.DASHBOARD
                                    SoundModule.SCANNER -> Sfx.SCAN
                                    SoundModule.MALWARE -> Sfx.MALWARE
                                    SoundModule.FIREWALL -> Sfx.FIREWALL
                                    SoundModule.RADAR -> Sfx.RADAR
                                    SoundModule.AI -> Sfx.AI
                                    SoundModule.ALERTS -> Sfx.ALERT
                                    SoundModule.SETTINGS -> Sfx.SETTINGS
                                    SoundModule.SYSTEM -> Sfx.SHUTDOWN
                                }
                            )
                        }, Modifier.padding(end = 8.dp), color = Px.Silver, sound = null)
                        PhantomSwitch(SoundEngine.isModuleOn(m)) { SoundEngine.setModule(m, it) }
                    }
                }
            }
        }
        item { SectionTitle("BACKGROUND SCAN INTERVAL") }
        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                for (m in listOf(5, 15, 30, 60)) {
                    NeonButton("$m min", { interval = m; s.scanIntervalMin = m }, Modifier.weight(1f), color = if (interval == m) Px.Ok else Px.Muted)
                }
            }
        }
        item { SectionTitle("LOG RETENTION") }
        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                for (d in listOf(7, 30, 90, 365)) {
                    NeonButton("$d d", { retention = d; s.retentionDays = d }, Modifier.weight(1f), color = if (retention == d) Px.Ok else Px.Muted)
                }
            }
        }
        item {
            GlassCard(Modifier.fillMaxWidth()) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("Restore firewall after reboot", color = Px.Text, fontSize = 13.sp, modifier = Modifier.weight(1f))
                    PhantomSwitch(restore) { restore = it; s.restoreFirewallOnBoot = it }
                }
            }
        }
        item { SectionTitle("OPTIONAL API KEYS (stored Keystore-encrypted)") }
        item {
            GlassCard(Modifier.fillMaxWidth()) {
                PhantomField(vt, { vt = it }, "VirusTotal API key (hash lookups only)")
                PhantomField(abuse, { abuse = it }, "AbuseIPDB API key", Modifier.padding(top = 8.dp))
                NeonButton("SAVE KEYS", { s.virusTotalKey = vt; s.abuseIpDbKey = abuse }, Modifier.fillMaxWidth().padding(top = 8.dp), filled = true)
            }
        }
        item { SectionTitle("BACKGROUND RELIABILITY") }
        item {
            GlassCard(Modifier.fillMaxWidth()) {
                Text(
                    "Android and some manufacturers (Xiaomi, Vivo, Oppo, Samsung, Huawei) can stop background apps. Exempt Phantom from battery optimisation, " +
                        "and lock it in the recent-apps list. If you Force Stop the app from system settings, Android blocks ALL its background work " +
                        "until you open it again: this cannot be bypassed.",
                    color = Px.Muted, fontSize = 11.sp
                )
                NeonButton("BATTERY EXEMPTION", { actions.batteryExempt() }, Modifier.fillMaxWidth().padding(top = 8.dp))
            }
        }
        item { SectionTitle("ABOUT") }
        item {
            GlassCard(Modifier.fillMaxWidth()) {
                Mono("PHANTOM SENTINEL X  v1.0.0", Px.Red, 13)
                Mono("Developer: PHANTOM TEAM", Px.Text, 11, Modifier.padding(top = 4.dp))
                Mono("Created by MrKrrish | Idea given by MrRaunak", Px.Text, 11)
                Mono("Member of Phantom Team | Powered by Phantom Team", Px.Text, 11)
                Text(
                    "Defensive only: detects, monitors, isolates and reports. No retaliation, no tracing of individuals, no fake statistics.",
                    color = Px.Muted, fontSize = 11.sp, modifier = Modifier.padding(top = 6.dp)
                )
            }
        }
    }
}

@Composable
fun TerminalScreen(vm: MainViewModel) {
    val lines = vm.terminal
    var input by remember { mutableStateOf("") }
    val state = rememberLazyListState()
    LaunchedEffect(lines.size) { if (lines.isNotEmpty()) state.animateScrollToItem(lines.size - 1) }
    Column(Modifier.fillMaxSize().background(Px.Black.copy(alpha = 0.55f)).padding(12.dp)) {
        Text("PHANTOM TERMINAL", color = Px.Red, fontFamily = FontFamily.Monospace, fontSize = 16.sp)
        LazyColumn(Modifier.weight(1f).fillMaxWidth().padding(vertical = 8.dp), state = state) {
            items(lines.size) { i ->
                val t = lines[i]
                Text(
                    t, fontFamily = FontFamily.Monospace, fontSize = 11.sp,
                    color = when {
                        t.startsWith(">") -> Px.Red
                        t.contains("BLOCK") || t.contains("error") -> Px.RedSoft
                        else -> Px.Text
                    }
                )
            }
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            PhantomField(input, { input = it }, "command (try: help)", Modifier.weight(1f))
            NeonButton("RUN", { vm.terminalCommand(input); input = "" }, filled = true)
        }
    }
}

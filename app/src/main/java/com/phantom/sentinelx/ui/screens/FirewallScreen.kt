package com.phantom.sentinelx.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CheckboxDefaults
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
import com.phantom.sentinelx.data.FirewallMode
import com.phantom.sentinelx.firewall.Dns
import com.phantom.sentinelx.ui.components.GlassCard
import com.phantom.sentinelx.ui.components.NeonButton
import com.phantom.sentinelx.ui.components.SectionTitle
import com.phantom.sentinelx.ui.theme.Px

@Composable
fun FirewallScreen(vm: MainViewModel, actions: Actions, onBack: () -> Unit) {
    val fw by vm.fw.collectAsStateWithLifecycle()
    val dns by vm.dnsLog.collectAsStateWithLifecycle()
    val userBlocks by vm.userBlocks.collectAsStateWithLifecycle()
    val blockCount by vm.blockCount.collectAsStateWithLifecycle()
    val feed by vm.feedStatus.collectAsStateWithLifecycle()
    val apps by vm.installedApps.collectAsStateWithLifecycle()
    val busy by vm.busy.collectAsStateWithLifecycle()
    val tick by vm.blockedTick.collectAsStateWithLifecycle()
    var newDomain by remember { mutableStateOf("") }
    var showApps by remember { mutableStateOf(false) }
    var upstream by remember { mutableStateOf(vm.settings.upstreamDns) }
    val selected = remember(tick) { vm.settings.blockedApps }
    LaunchedEffect(showApps) { if (showApps && apps.isEmpty()) vm.loadInstalledApps() }

    Page("PHANTOM FIREWALL", onBack) {
        item {
            GlassCard(Modifier.fillMaxWidth(), border = if (fw.running) Px.Ok else Px.Red) {
                Text(
                    if (fw.running) "ACTIVE: ${fw.mode.label}" else "FIREWALL OFF",
                    color = if (fw.running) Px.Ok else Px.Red, fontFamily = FontFamily.Monospace, fontSize = 16.sp
                )
                Mono("Lookups ${fw.queries}   Blocked ${fw.blocked}   Dropped packets ${fw.dropped}", Px.Text, 11, Modifier.padding(top = 4.dp))
                if (fw.error != null) Mono("Last error: ${fw.error}", Px.Amber, 11, Modifier.padding(top = 4.dp))
                if (fw.running) NeonButton("STOP FIREWALL", { actions.stopFirewall() }, Modifier.fillMaxWidth().padding(top = 10.dp), color = Px.Muted)
            }
        }
        item {
            GlassCard(Modifier.fillMaxWidth()) {
                Text("DNS SHIELD", color = Px.Text, fontFamily = FontFamily.Monospace, fontSize = 14.sp)
                Text(FirewallMode.DNS_SHIELD.desc, color = Px.Muted, fontSize = 12.sp, modifier = Modifier.padding(top = 4.dp))
                Text(
                    "Blocks domains from threat feeds and your custom list; also blocks answers that resolve to botnet C2 IPs. " +
                        "Apps that use their own DNS-over-HTTPS or hard-coded IPs bypass this mode.",
                    color = Px.Muted, fontSize = 11.sp, modifier = Modifier.padding(top = 4.dp)
                )
                NeonButton(
                    if (fw.running && fw.mode == FirewallMode.DNS_SHIELD) "RUNNING" else "START DNS SHIELD",
                    { actions.startFirewall(FirewallMode.DNS_SHIELD) }, Modifier.fillMaxWidth().padding(top = 8.dp),
                    filled = true, enabled = !(fw.running && fw.mode == FirewallMode.DNS_SHIELD)
                )
            }
        }
        item {
            GlassCard(Modifier.fillMaxWidth()) {
                Text("APP BLOCK", color = Px.Text, fontFamily = FontFamily.Monospace, fontSize = 14.sp)
                Text(FirewallMode.APP_BLOCK.desc, color = Px.Muted, fontSize = 12.sp, modifier = Modifier.padding(top = 4.dp))
                Mono("Selected apps: ${selected.size}", Px.Cyan, 11, Modifier.padding(top = 4.dp))
                Row(Modifier.fillMaxWidth().padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    NeonButton(if (showApps) "HIDE APPS" else "CHOOSE APPS", { showApps = !showApps }, Modifier.weight(1f))
                    NeonButton(
                        "START", { actions.startFirewall(FirewallMode.APP_BLOCK) }, Modifier.weight(1f), filled = true,
                        enabled = selected.isNotEmpty()
                    )
                }
            }
        }
        if (showApps) {
            if (apps.isEmpty()) item { Mono("Loading apps...", Px.Muted) }
            items(apps, key = { it.second }) { (label, pkg) ->
                val checked = selected.contains(pkg)
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(
                        checked = checked, onCheckedChange = { vm.toggleBlockedApp(pkg) },
                        colors = CheckboxDefaults.colors(checkedColor = Px.Red, uncheckedColor = Px.Muted)
                    )
                    Text("$label  ", color = Px.Text, fontSize = 13.sp)
                    Mono(pkg, Px.Muted, 9)
                }
            }
        }
        item {
            GlassCard(Modifier.fillMaxWidth(), border = Px.Red) {
                Text("LOCKDOWN", color = Px.Red, fontFamily = FontFamily.Monospace, fontSize = 14.sp)
                Text(FirewallMode.LOCKDOWN.desc, color = Px.Muted, fontSize = 12.sp, modifier = Modifier.padding(top = 4.dp))
                NeonButton("ACTIVATE LOCKDOWN", { actions.startFirewall(FirewallMode.LOCKDOWN) }, Modifier.fillMaxWidth().padding(top = 8.dp), filled = true)
            }
        }
        item { SectionTitle("UPSTREAM DNS (for allowed lookups)") }
        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                for (ip in listOf("1.1.1.1", "9.9.9.9", "8.8.8.8", "94.140.14.14")) {
                    NeonButton(
                        ip, { upstream = ip; vm.settings.upstreamDns = ip }, Modifier.weight(1f),
                        color = if (upstream == ip) Px.Ok else Px.Muted
                    )
                }
            }
        }
        item { SectionTitle("THREAT FEEDS") }
        item {
            GlassCard(Modifier.fillMaxWidth()) {
                Mono("Entries loaded: $blockCount", Px.Cyan, 12)
                Mono("Last update: ${Fmt.ago(vm.settings.lastFeedTs)}", Px.Muted, 11, Modifier.padding(top = 2.dp))
                Mono(feed, Px.Muted, 10, Modifier.padding(top = 2.dp))
                Mono("Sources: abuse.ch URLhaus + Feodo Tracker, OpenPhish. Updated daily in background.", Px.Muted, 9, Modifier.padding(top = 2.dp))
                NeonButton("UPDATE NOW", { vm.updateFeeds() }, Modifier.fillMaxWidth().padding(top = 8.dp), enabled = busy.isEmpty())
            }
        }
        item { SectionTitle("CUSTOM BLOCKLIST") }
        item {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                PhantomField(newDomain, { newDomain = it }, "domain, e.g. bad.example.com", Modifier.weight(1f))
                NeonButton("ADD", { vm.addBlock(newDomain); newDomain = "" })
            }
        }
        items(userBlocks, key = { it.value }) { b ->
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Mono(b.value, Px.Text, 12, Modifier.weight(1f))
                NeonButton("REMOVE", { vm.removeBlock(b.value) }, color = Px.Muted)
            }
        }
        item { SectionTitle("LIVE DNS ACTIVITY") }
        if (dns.isEmpty()) item { Mono("No lookups recorded. Start DNS Shield to see every domain your apps resolve.", Px.Muted) }
        items(dns.take(40), key = { it.id }) { r ->
            val c = if (r.blocked) Px.Red else Px.Text
            Column2(
                "${Fmt.time(r.ts)}  ${if (r.blocked) "BLOCKED" else "ok"}  ${Dns.typeName(r.qtype)}  ${r.domain}", c,
                "app: ${r.pkg ?: "unattributed"}" + (if (r.reason != null) "  |  ${r.reason}" else "")
            )
        }
    }
}

@Composable
fun Column2(top: String, topColor: androidx.compose.ui.graphics.Color, bottom: String) {
    androidx.compose.foundation.layout.Column(Modifier.fillMaxWidth()) {
        Mono(top, topColor, 11)
        Mono(bottom, Px.Muted, 9)
    }
}

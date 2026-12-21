package com.phantom.sentinelx.ui.screens

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.phantom.sentinelx.MainViewModel
import com.phantom.sentinelx.core.Fmt
import com.phantom.sentinelx.data.Severity
import com.phantom.sentinelx.ui.components.Blip
import com.phantom.sentinelx.ui.components.EventRow
import com.phantom.sentinelx.ui.components.GlassCard
import com.phantom.sentinelx.ui.components.HoloShield
import com.phantom.sentinelx.ui.components.NeonButton
import com.phantom.sentinelx.ui.components.RadarView
import com.phantom.sentinelx.ui.components.SectionTitle
import com.phantom.sentinelx.ui.components.StatTile
import com.phantom.sentinelx.ui.theme.Px

@Composable
fun DashboardScreen(vm: MainViewModel, actions: Actions, go: (Screen) -> Unit) {
    val d by vm.dash.collectAsStateWithLifecycle()
    val fw by vm.fw.collectAsStateWithLifecycle()
    val events by vm.events.collectAsStateWithLifecycle()
    val busy by vm.busy.collectAsStateWithLifecycle()
    val levelColor = when (d.level) {
        "PROTECTED" -> Px.Ok
        "AT RISK" -> Px.Amber
        else -> Px.Red
    }
    val blips = events.filter { it.severity >= Severity.LOW }.take(14).map { Blip(it.id.toInt(), it.severity) }

    Page("PHANTOM SENTINEL X", null) {
        item {
            Box(Modifier.fillMaxWidth().height(290.dp), contentAlignment = Alignment.Center) {
                RadarView(blips, Modifier.fillMaxSize().padding(4.dp), active = d.serviceRunning)
                HoloShield(Modifier.size(118.dp), color = Px.Red, alert = d.level != "PROTECTED")
            }
        }
        item {
            Text(
                d.level, color = levelColor, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold,
                fontSize = 24.sp, letterSpacing = 4.sp, textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth()
            )
            Text(
                when (d.level) {
                    "PROTECTED" -> "Service running, no high-severity events in the last 24h"
                    "AT RISK" -> "${d.high24h} high-severity event(s) or weak device settings need attention"
                    "UNPROTECTED" -> "Background protection is OFF. Activate it below."
                    else -> "Checking..."
                },
                color = Px.Muted, fontSize = 12.sp, textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth().padding(top = 2.dp)
            )
            Text(
                "Radar blips are real logged events; none shown = none logged.",
                color = Px.Muted.copy(alpha = 0.6f), fontSize = 10.sp, textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth().padding(top = 2.dp)
            )
        }
        item {
            if (d.serviceRunning) NeonButton("STOP PROTECTION", { actions.stopProtection() }, Modifier.fillMaxWidth(), color = Px.Muted)
            else NeonButton("ACTIVATE PROTECTION", { actions.startProtection() }, Modifier.fillMaxWidth(), filled = true)
        }
        if (busy.isNotEmpty()) item { Text(busy, color = Px.Amber, fontFamily = FontFamily.Monospace, fontSize = 11.sp) }
        item {
            TileRow {
                StatTile("DEVICE PROTECTION", d.level, "${d.checksOk}/${d.checksTotal} device checks OK", levelColor, Modifier.weight(1f)) { go(Screen.WATCH) }
                StatTile(
                    "FIREWALL", if (fw.running) fw.mode.label else "OFF",
                    "${fw.queries} lookups, ${fw.blocked} blocked", if (fw.running) Px.Ok else Px.Muted, Modifier.weight(1f)
                ) { go(Screen.FIREWALL) }
            }
        }
        item {
            TileRow {
                StatTile(
                    "ACTIVE SECURITY SERVICE", if (d.serviceRunning) "ACTIVE" else "STOPPED",
                    "Foreground service, scan every ${vm.settings.scanIntervalMin} min", if (d.serviceRunning) Px.Ok else Px.Red, Modifier.weight(1f)
                )
                StatTile(
                    "THREAT EVENTS", "${d.threats24h}", "medium+ in 24h (${d.high24h} high+)",
                    if (d.high24h > 0) Px.Red else if (d.threats24h > 0) Px.Amber else Px.Ok, Modifier.weight(1f)
                ) { go(Screen.FORENSICS) }
            }
        }
        item {
            TileRow {
                StatTile("NETWORK MONITOR", "${d.ips} IPs", "${d.queries} DNS lookups, ${d.blockedQueries} blocked", Px.Purple, Modifier.weight(1f)) { go(Screen.INTEL) }
                StatTile("SANDBOX STATUS", "${d.files} files", "static analyses completed", Px.Purple, Modifier.weight(1f)) { go(Screen.SANDBOX) }
            }
        }
        item {
            TileRow {
                StatTile("LAST SECURITY SCAN", Fmt.ago(d.lastScan), "tap to scan now", Px.Cyan, Modifier.weight(1f)) { vm.scanNow() }
                StatTile(
                    "SYSTEM HEALTH", "${d.checksOk}/${d.checksTotal}",
                    if (d.failedHigh > 0) "${d.failedHigh} critical setting(s) weak" else "no critical settings weak",
                    if (d.failedHigh > 0) Px.Red else Px.Ok, Modifier.weight(1f)
                ) { go(Screen.WATCH) }
            }
        }
        item { SectionTitle("SECURITY EVENT TIMELINE") }
        if (events.isEmpty()) {
            item {
                GlassCard(Modifier.fillMaxWidth()) {
                    Text("No events logged yet. Nothing has been detected (activate protection and run a scan).", color = Px.Muted, fontSize = 12.sp)
                }
            }
        }
        items(events.take(6), key = { it.id }) { EventRow(it) }
        item { SectionTitle("MODULES") }
        item {
            TileRow {
                NeonButton("SANDBOX", { go(Screen.SANDBOX) }, Modifier.weight(1f))
                NeonButton("PHISHING", { go(Screen.PHISHING) }, Modifier.weight(1f))
            }
        }
        item {
            TileRow {
                NeonButton("AI ANALYZER", { go(Screen.ANALYZER) }, Modifier.weight(1f))
                NeonButton("FORENSICS", { go(Screen.FORENSICS) }, Modifier.weight(1f))
            }
        }
        item {
            TileRow {
                NeonButton("EMERGENCY", { go(Screen.EMERGENCY) }, Modifier.weight(1f), filled = true)
                NeonButton("SETTINGS", { go(Screen.SETTINGS) }, Modifier.weight(1f))
            }
        }
        item {
            Text(
                "Created by MrKrrish  |  Idea given by MrRaunak  |  Member of Phantom Team",
                color = Px.Muted.copy(alpha = 0.7f), fontFamily = FontFamily.Monospace, fontSize = 9.sp,
                textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth().padding(top = 8.dp)
            )
        }
    }
}

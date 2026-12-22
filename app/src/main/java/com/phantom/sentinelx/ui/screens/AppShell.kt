package com.phantom.sentinelx.ui.screens

import androidx.activity.compose.BackHandler
import androidx.compose.animation.Crossfade
import androidx.compose.animation.core.tween
import androidx.compose.runtime.remember
import com.phantom.sentinelx.sound.Sfx
import com.phantom.sentinelx.sound.SoundEngine
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Code
import androidx.compose.material.icons.filled.Language
import androidx.compose.material.icons.filled.LocalFireDepartment
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.dp
import com.phantom.sentinelx.ui.gl.GlBackdrop
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.phantom.sentinelx.MainViewModel
import com.phantom.sentinelx.ui.theme.Px
import kotlinx.coroutines.delay

private class NavItem(val screen: Screen, val label: String, val icon: ImageVector)

private val navItems = listOf(
    NavItem(Screen.HOME, "Core", Icons.Filled.Shield),
    NavItem(Screen.FIREWALL, "Firewall", Icons.Filled.LocalFireDepartment),
    NavItem(Screen.WATCH, "Watch", Icons.Filled.Visibility),
    NavItem(Screen.INTEL, "Intel", Icons.Filled.Language),
    NavItem(Screen.TERMINAL, "Terminal", Icons.Filled.Code)
)

@Composable
fun AppShell(vm: MainViewModel, actions: Actions, openPhishing: Boolean) {
    var screen by rememberSaveable { mutableStateOf(Screen.HOME) }
    val pending by vm.pendingUrl.collectAsStateWithLifecycle()
    LaunchedEffect(pending, openPhishing) {
        if (pending != null) screen = Screen.PHISHING
    }
    // Keep the dashboard live while the app is visible.
    LaunchedEffect(Unit) {
        while (true) {
            vm.refresh()
            delay(8000)
        }
    }
    BackHandler(enabled = screen != Screen.HOME) { SoundEngine.play(Sfx.NAV); screen = Screen.HOME }

    // Module entry sounds (every screen has its own)
    LaunchedEffect(screen) {
        SoundEngine.play(
            when (screen) {
                Screen.HOME -> Sfx.DASHBOARD
                Screen.FIREWALL, Screen.EMERGENCY -> Sfx.FIREWALL
                Screen.WATCH, Screen.PHISHING, Screen.FORENSICS -> Sfx.SCAN
                Screen.INTEL -> Sfx.RADAR
                Screen.SANDBOX -> Sfx.MALWARE
                Screen.ANALYZER -> Sfx.AI
                Screen.SETTINGS -> Sfx.SETTINGS
                Screen.TERMINAL -> Sfx.NAV
            }
        )
    }
    // Sounds that follow REAL work: scan started / finished, analyzer, feed download
    val busy by vm.busy.collectAsStateWithLifecycle()
    var prevBusy by remember { mutableStateOf("") }
    LaunchedEffect(busy) {
        if (busy.isNotEmpty() && prevBusy.isEmpty()) {
            SoundEngine.play(
                when {
                    busy.startsWith("Scan") -> Sfx.SCAN
                    busy.startsWith("Correlat") -> Sfx.AI
                    busy.startsWith("Download") -> Sfx.RADAR
                    else -> Sfx.MALWARE
                }
            )
        } else if (busy.isEmpty() && prevBusy.isNotEmpty()) {
            SoundEngine.play(Sfx.COMPLETE)
        }
        prevBusy = busy
    }
    // Threat alert: only when the count of real high-severity events grows
    val dashNow by vm.dash.collectAsStateWithLifecycle()
    var prevHigh by remember { mutableStateOf(-1) }
    LaunchedEffect(dashNow.high24h) {
        if (prevHigh >= 0 && dashNow.high24h > prevHigh) SoundEngine.play(Sfx.ALERT)
        prevHigh = dashNow.high24h
    }
    val isTop = navItems.any { it.screen == screen }

    Box(Modifier.fillMaxSize().background(Px.Black)) {
    GlBackdrop(Modifier.fillMaxSize())
    Scaffold(
        containerColor = Color.Transparent,
        bottomBar = {
            if (isTop) {
                NavigationBar(containerColor = Color(0xD9060205), tonalElevation = 0.dp) {
                    for (n in navItems) {
                        NavigationBarItem(
                            selected = screen == n.screen,
                            onClick = { if (screen != n.screen) SoundEngine.play(Sfx.NAV); screen = n.screen },
                            icon = { Icon(n.icon, contentDescription = n.label) },
                            label = { Text(n.label, fontSize = 10.sp) },
                            colors = NavigationBarItemDefaults.colors(
                                selectedIconColor = Color.White, selectedTextColor = Px.Red,
                                indicatorColor = Px.BlueDeep, unselectedIconColor = Px.Muted, unselectedTextColor = Px.Muted
                            )
                        )
                    }
                }
            }
        }
    ) { pad ->
        Box(Modifier.fillMaxSize().padding(pad)) {
            val back = { screen = Screen.HOME }
            Crossfade(targetState = screen, animationSpec = tween(220), label = "page") { sc ->
            when (sc) {
                Screen.HOME -> DashboardScreen(vm, actions) { screen = it }
                Screen.FIREWALL -> FirewallScreen(vm, actions, back)
                Screen.WATCH -> WatchScreen(vm, actions, back)
                Screen.INTEL -> IntelScreen(vm, back)
                Screen.TERMINAL -> TerminalScreen(vm)
                Screen.SANDBOX -> SandboxScreen(vm, actions, back)
                Screen.PHISHING -> PhishingScreen(vm, back)
                Screen.ANALYZER -> AnalyzerScreen(vm, back)
                Screen.FORENSICS -> ForensicsScreen(vm, actions, back)
                Screen.EMERGENCY -> EmergencyScreen(vm, actions, back)
                Screen.SETTINGS -> SettingsScreen(vm, actions, back)
            }
            }
        }
    }
    }
}

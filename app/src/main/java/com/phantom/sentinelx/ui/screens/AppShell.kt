package com.phantom.sentinelx.ui.screens

import androidx.activity.compose.BackHandler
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
    BackHandler(enabled = screen != Screen.HOME) { screen = Screen.HOME }
    val isTop = navItems.any { it.screen == screen }

    Scaffold(
        containerColor = Px.Black,
        bottomBar = {
            if (isTop) {
                NavigationBar(containerColor = Color(0xFF0A0306)) {
                    for (n in navItems) {
                        NavigationBarItem(
                            selected = screen == n.screen,
                            onClick = { screen = n.screen },
                            icon = { Icon(n.icon, contentDescription = n.label) },
                            label = { Text(n.label, fontSize = 10.sp) },
                            colors = NavigationBarItemDefaults.colors(
                                selectedIconColor = Color.White, selectedTextColor = Px.Red,
                                indicatorColor = Px.RedDeep, unselectedIconColor = Px.Muted, unselectedTextColor = Px.Muted
                            )
                        )
                    }
                }
            }
        }
    ) { pad ->
        Box(Modifier.fillMaxSize().background(Px.Black).padding(pad)) {
            val back = { screen = Screen.HOME }
            when (screen) {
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

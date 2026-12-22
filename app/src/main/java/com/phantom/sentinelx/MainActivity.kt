package com.phantom.sentinelx

import com.phantom.sentinelx.sound.SoundEngine as Snd
import com.phantom.sentinelx.sound.Sfx
import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.repeatOnLifecycle
import com.phantom.sentinelx.core.SentinelService
import com.phantom.sentinelx.data.FirewallMode
import com.phantom.sentinelx.firewall.FirewallController
import com.phantom.sentinelx.ui.screens.Actions
import com.phantom.sentinelx.ui.screens.AppShell
import com.phantom.sentinelx.ui.screens.SplashScreen
import com.phantom.sentinelx.ui.theme.PhantomTheme
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    private val vm: MainViewModel by viewModels()
    private var pendingMode: FirewallMode = FirewallMode.DNS_SHIELD

    private val vpnLauncher = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        if (r.resultCode == RESULT_OK) {
            if (!FirewallController.start(this, pendingMode)) toast("Could not start firewall")
            vm.refresh()
        } else {
            toast("VPN permission is required for the firewall")
        }
    }

    private val notifLauncher = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (!granted) toast("Without notification permission you will not see threat alerts")
    }

    private val pickLauncher = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) vm.analyzeUri(uri)
    }

    private fun toast(s: String) = Toast.makeText(this, s, Toast.LENGTH_LONG).show()

    private fun startFirewall(mode: FirewallMode) {
        val i = FirewallController.permissionIntent(this)
        if (i != null) {
            pendingMode = mode
            vpnLauncher.launch(i)
        } else {
            if (!FirewallController.start(this, mode)) toast("Could not start firewall")
        }
        vm.refresh()
    }

    private fun startProtection() {
        if (Build.VERSION.SDK_INT >= 33 &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            notifLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        try {
            SentinelService.start(this)
        } catch (e: Exception) {
            toast("Android refused to start the service: ${e.message}")
        }
        lifecycleScope.launch {
            kotlinx.coroutines.delay(1200)
            vm.refresh()
        }
    }

    private fun handleIntent(i: Intent?) {
        if (i?.action == Intent.ACTION_SEND && i.type == "text/plain") {
            val t = i.getStringExtra(Intent.EXTRA_TEXT)
            if (!t.isNullOrBlank()) {
                val m = Regex("(https?://\\S+|[A-Za-z0-9.-]+\\.[A-Za-z]{2,}\\S*)").find(t)
                vm.pendingUrl.value = (m?.value ?: t).trim()
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        handleIntent(intent)

        val actions = Actions(
            startProtection = { Snd.play(Sfx.DASHBOARD); startProtection() },
            stopProtection = {
                Snd.play(Sfx.SHUTDOWN)
                SentinelService.stop(this)
                lifecycleScope.launch {
                    kotlinx.coroutines.delay(800)
                    vm.refresh()
                }
            },
            startFirewall = { Snd.play(Sfx.FIREWALL); startFirewall(it) },
            stopFirewall = {
                Snd.play(Sfx.TOGGLE)
                FirewallController.stop(this)
                vm.refresh()
            },
            pickFile = { pickLauncher.launch(arrayOf("*/*")) },
            batteryExempt = {
                try {
                    startActivity(Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$packageName")))
                } catch (e: Exception) {
                    startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
                }
            },
            openAppInfo = { pkg ->
                startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$pkg")))
            },
            openAccessibility = { startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) },
            share = { uri, mime ->
                val send = Intent(Intent.ACTION_SEND).setType(mime).putExtra(Intent.EXTRA_STREAM, uri)
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                startActivity(Intent.createChooser(send, "Share report"))
            },
            openPrivateDns = { startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS)) }
        )

        lifecycleScope.launch {
            repeatOnLifecycle(Lifecycle.State.STARTED) {
                vm.toast.collect {
                    toast(it)
                    val l = it.lowercase()
                    val bad = listOf("fail", "could not", "refused", "required", "without", "denied", "error", "cannot", "invalid")
                    Snd.play(if (bad.any { w -> l.contains(w) }) Sfx.ERROR else Sfx.SUCCESS)
                }
            }
        }

        setContent {
            PhantomTheme {
                com.phantom.sentinelx.ui.components.ElectricTouch {
                    var splash by rememberSaveable { mutableStateOf(true) }
                    if (splash) SplashScreen { splash = false }
                    else AppShell(vm, actions, openPhishing = false)
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleIntent(intent)
    }

    override fun onResume() {
        super.onResume()
        vm.refresh()
    }
}

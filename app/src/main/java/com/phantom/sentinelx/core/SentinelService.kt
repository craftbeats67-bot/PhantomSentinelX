package com.phantom.sentinelx.core

import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import androidx.core.content.ContextCompat
import androidx.work.CoroutineWorker
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import com.phantom.sentinelx.analyzer.IncidentReport
import com.phantom.sentinelx.analyzer.ThreatAnalyzer
import com.phantom.sentinelx.data.FirewallMode
import com.phantom.sentinelx.data.Severity
import com.phantom.sentinelx.firewall.FirewallController
import com.phantom.sentinelx.firewall.PhantomVpnService
import com.phantom.sentinelx.intel.FeedUpdater
import com.phantom.sentinelx.watch.AppRisk
import com.phantom.sentinelx.watch.AppScanner
import com.phantom.sentinelx.watch.DeviceStatus
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** One full scan pass, used by the service, the watchdog worker and the UI "Scan now" button. */
object ScanEngine {
    data class Result(val ts: Long, val failed: Int, val total: Int, val risks: List<AppRisk>, val report: IncidentReport)

    suspend fun runFullScan(ctx: Context): Result {
        val s = ServiceLocator.settings
        val logger = ServiceLocator.logger
        val db = ServiceLocator.db

        // Device status: log only changes from "ok" to "bad".
        val st = DeviceStatus.check(ctx)
        val prev = s.lastStatusSnapshot.associate {
            val i = it.indexOf('=')
            it.substring(0, i) to it.substring(i + 1)
        }
        for (c in st) {
            val before = prev[c.id]
            if (c.ok == false && before == "ok" && c.severity >= Severity.LOW) {
                logger.log("SENTINEL CORE", "DEVICE_SETTING", c.severity, "Device setting weakened: ${c.label}", c.detail)
            }
        }
        s.lastStatusSnapshot = st.map { "${it.id}=" + (when (it.ok) { true -> "ok"; false -> "bad"; null -> "unk" }) }.toSet()

        val risks = AppScanner.scanAndLog(ctx)
        val report = ThreatAnalyzer.analyze(ctx, 24, act = true)

        // Retention
        val now = System.currentTimeMillis()
        val keep = s.retentionDays.coerceIn(1, 365) * 86_400_000L
        db.events().deleteBefore(now - keep)
        db.dns().deleteBefore(now - minOf(keep, 14 * 86_400_000L))
        db.ips().deleteBefore(now - keep)

        s.lastScanTs = now
        return Result(now, st.count { it.ok == false }, st.size, risks, report)
    }
}

class SentinelService : Service() {
    companion object {
        const val ACTION_STOP = "com.phantom.sentinelx.SENTINEL_STOP"

        @Volatile
        var running = false

        fun start(ctx: Context) {
            ContextCompat.startForegroundService(ctx, Intent(ctx, SentinelService::class.java))
        }

        fun stop(ctx: Context) {
            ServiceLocator.settings.protectionEnabled = false
            ctx.startService(Intent(ctx, SentinelService::class.java).setAction(ACTION_STOP))
        }
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var loopStarted = false
    private var receiverRegistered = false

    private val pkgReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            scope.launch {
                try {
                    withContext(Dispatchers.IO) { AppScanner.scanAndLog(applicationContext) }
                    updateNotification()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    // ignore single failure
                }
            }
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            ServiceLocator.settings.protectionEnabled = false
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }
        try {
            val n = Notifier.serviceNotification(this, "Starting protection...")
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(Notifier.ID_SERVICE, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(Notifier.ID_SERVICE, n)
            }
        } catch (e: Exception) {
            scope.launch {
                ServiceLocator.logger.log(
                    "BACKGROUND GUARD", "FGS_DENIED", Severity.MEDIUM, "Android refused to start the protection service",
                    "${e.javaClass.simpleName}: ${e.message}. Open Phantom once to resume protection.", notify = true
                )
            }
            stopSelf()
            return START_NOT_STICKY
        }
        running = true
        ServiceLocator.settings.protectionEnabled = true
        if (!receiverRegistered) {
            val f = IntentFilter().apply {
                addAction(Intent.ACTION_PACKAGE_ADDED)
                addAction(Intent.ACTION_PACKAGE_REPLACED)
                addDataScheme("package")
            }
            ContextCompat.registerReceiver(this, pkgReceiver, f, ContextCompat.RECEIVER_NOT_EXPORTED)
            receiverRegistered = true
        }
        if (!loopStarted) {
            loopStarted = true
            scope.launch { loop() }
            scope.launch {
                PhantomVpnService.state.map { it.running to it.mode }.distinctUntilChanged().collect { updateNotification() }
            }
        }
        return START_STICKY
    }

    private suspend fun loop() {
        while (true) {
            try {
                withContext(Dispatchers.IO) { ScanEngine.runFullScan(applicationContext) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                ServiceLocator.logger.log(
                    "SENTINEL CORE", "SCAN_ERROR", Severity.INFO, "Scan cycle failed",
                    "${e.javaClass.simpleName}: ${e.message}", notify = false
                )
            }
            updateNotification()
            delay(ServiceLocator.settings.scanIntervalMin.coerceIn(5, 240) * 60_000L)
        }
    }

    private suspend fun updateNotification() {
        val fw = PhantomVpnService.state.value
        val threats = try {
            ServiceLocator.db.events().countSince(System.currentTimeMillis() - 86_400_000L, Severity.MEDIUM)
        } catch (e: Exception) {
            0
        }
        val text = "Firewall: " + (if (fw.running) fw.mode.label else "off") +
            "  |  Threat events (24h): $threats  |  Last scan: " + Fmt.ago(ServiceLocator.settings.lastScanTs)
        Notifier.updateService(this, text)
    }

    override fun onDestroy() {
        running = false
        if (receiverRegistered) {
            try {
                unregisterReceiver(pkgReceiver)
            } catch (e: Exception) {
                // ignore
            }
        }
        scope.cancel()
        if (ServiceLocator.settings.protectionEnabled) {
            // Not stopped by the user: ask the watchdog to recover as soon as Android allows.
            try {
                WorkManager.getInstance(applicationContext).enqueue(OneTimeWorkRequestBuilder<WatchdogWorker>().build())
            } catch (e: Exception) {
                // WorkManager unavailable
            }
        }
        super.onDestroy()
    }
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val a = intent.action
        if (a != Intent.ACTION_BOOT_COMPLETED && a != Intent.ACTION_MY_PACKAGE_REPLACED) return
        val s = ServiceLocator.settings
        if (s.protectionEnabled) {
            try {
                SentinelService.start(context)
            } catch (e: Exception) {
                // Android may refuse; the WorkManager watchdog will retry / scan directly.
            }
        }
        if (s.firewallMode != FirewallMode.OFF && s.restoreFirewallOnBoot && FirewallController.permissionIntent(context) == null) {
            FirewallController.start(context, s.firewallMode)
        }
    }
}

/** Runs every ~15 min (WorkManager). Restarts the service when possible, otherwise scans by itself. */
class WatchdogWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result {
        val s = ServiceLocator.settings
        val c = applicationContext
        if (!s.protectionEnabled) return Result.success()
        try {
            if (!SentinelService.running) {
                ServiceLocator.logger.logOnce(
                    30 * 60_000L, "BACKGROUND GUARD", "SERVICE_INTERRUPTED", Severity.MEDIUM,
                    "Background protection was interrupted",
                    "The protection service was not running (stopped by Android, battery saver or the user force-stopping the app). Trying to restart."
                )
                val started = try {
                    SentinelService.start(c)
                    true
                } catch (e: Exception) {
                    false
                }
                if (!started) {
                    Notifier.alert(c, "Protection paused", "Android blocked the background restart. Open Phantom Sentinel X to resume.", Severity.MEDIUM)
                    withContext(Dispatchers.IO) { ScanEngine.runFullScan(c) }
                }
            }
            val st = PhantomVpnService.state.value
            if (s.firewallMode != FirewallMode.OFF && !st.running && s.restoreFirewallOnBoot &&
                FirewallController.permissionIntent(c) == null
            ) {
                FirewallController.start(c, s.firewallMode)
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            return Result.success()
        }
        return Result.success()
    }
}

class FeedUpdateWorker(ctx: Context, params: WorkerParameters) : CoroutineWorker(ctx, params) {
    override suspend fun doWork(): Result {
        return try {
            withContext(Dispatchers.IO) { FeedUpdater.updateAll() }
            Result.success()
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Result.retry()
        }
    }
}

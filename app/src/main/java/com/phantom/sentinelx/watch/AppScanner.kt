package com.phantom.sentinelx.watch

import android.accessibilityservice.AccessibilityServiceInfo
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.os.Build
import android.provider.Settings
import android.view.accessibility.AccessibilityManager
import com.phantom.sentinelx.core.ServiceLocator
import com.phantom.sentinelx.data.Severity

data class AppRisk(
    val pkg: String,
    val label: String,
    val score: Int,
    val severity: Int,
    val reasons: List<String>,
    val sideloaded: Boolean,
    val installTime: Long,
    val sourceDir: String?
)

/** Shared permission / capability scoring used by Zero-Day Watch and the Hydra APK analyzer. */
object RiskRules {
    class Result(val score: Int, val reasons: List<String>)

    fun scorePermissions(perms: Collection<String>): Result {
        var s = 0
        val r = ArrayList<String>()
        fun has(p: String) = perms.contains("android.permission.$p")
        val readSms = has("READ_SMS") || has("RECEIVE_SMS")
        if (readSms) { s += 3; r.add("Can read/intercept SMS (OTP theft vector)") }
        if (has("SEND_SMS")) { s += 2; r.add("Can send SMS (premium-SMS fraud vector)") }
        val overlay = has("SYSTEM_ALERT_WINDOW")
        if (overlay) { s += 2; r.add("Can draw over other apps (overlay / fake login screens)") }
        if (has("REQUEST_INSTALL_PACKAGES")) { s += 2; r.add("Can install other apps") }
        if (has("BIND_DEVICE_ADMIN")) { s += 3; r.add("Declares device-admin capability") }
        if (has("BIND_ACCESSIBILITY_SERVICE")) { s += 4; r.add("Declares an accessibility service (can read screen / perform taps)") }
        if (has("BIND_NOTIFICATION_LISTENER_SERVICE")) { s += 3; r.add("Declares notification listener (can read OTP notifications)") }
        if (has("READ_CALL_LOG") || has("PROCESS_OUTGOING_CALLS")) { s += 1; r.add("Call log / outgoing call access") }
        if (has("RECORD_AUDIO")) { s += 1; r.add("Microphone access") }
        if (has("CAMERA")) { s += 1; r.add("Camera access") }
        if (has("READ_CONTACTS")) { s += 1; r.add("Contacts access") }
        if (has("ACCESS_FINE_LOCATION") || has("ACCESS_BACKGROUND_LOCATION")) { s += 1; r.add("Precise / background location") }
        if (has("MANAGE_EXTERNAL_STORAGE")) { s += 1; r.add("All-files storage access") }
        if (has("READ_PHONE_STATE") || has("READ_PHONE_NUMBERS")) { s += 1; r.add("Phone identity access") }
        if (has("QUERY_ALL_PACKAGES")) { s += 1; r.add("Can list every installed app") }
        if (has("BIND_VPN_SERVICE")) { s += 1; r.add("Can act as a VPN") }
        if (readSms && (overlay || has("BIND_ACCESSIBILITY_SERVICE"))) {
            s += 4; r.add("Pattern: SMS access + overlay/accessibility (typical of banking trojans)")
        }
        return Result(s, r)
    }

    fun severityFor(score: Int): Int = when {
        score >= 12 -> Severity.HIGH
        score >= 7 -> Severity.MEDIUM
        score >= 4 -> Severity.LOW
        else -> Severity.INFO
    }
}

/** Zero-Day Watch: heuristic behaviour/permission analysis of installed apps. It does NOT detect every zero-day. */
object AppScanner {
    private val trustedInstallers = setOf(
        "com.android.vending", "com.amazon.venezia", "com.sec.android.app.samsungapps",
        "com.heytap.market", "com.xiaomi.mipicks", "com.huawei.appmarket", "com.oppo.market",
        "com.vivo.appstore", "org.fdroid.fdroid", "com.google.android.packageinstaller.noop"
    )

    @Suppress("DEPRECATION")
    private fun installedPackages(pm: PackageManager): List<PackageInfo> {
        val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_SERVICES or PackageManager.GET_RECEIVERS
        return if (Build.VERSION.SDK_INT >= 33) pm.getInstalledPackages(PackageManager.PackageInfoFlags.of(flags.toLong()))
        else pm.getInstalledPackages(flags)
    }

    private fun installer(pm: PackageManager, pkg: String): String? = try {
        if (Build.VERSION.SDK_INT >= 30) pm.getInstallSourceInfo(pkg).installingPackageName
        else @Suppress("DEPRECATION") pm.getInstallerPackageName(pkg)
    } catch (e: Exception) {
        null
    }

    fun enabledAccessibilityPackages(ctx: Context): Set<String> = try {
        val am = ctx.getSystemService(Context.ACCESSIBILITY_SERVICE) as AccessibilityManager
        am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK)
            .mapNotNull { it.resolveInfo?.serviceInfo?.packageName }.toSet()
    } catch (e: Exception) {
        emptySet()
    }

    fun notificationListenerPackages(ctx: Context): Set<String> = try {
        val raw = Settings.Secure.getString(ctx.contentResolver, "enabled_notification_listeners") ?: ""
        raw.split(":").mapNotNull { ComponentName.unflattenFromString(it)?.packageName }.toSet()
    } catch (e: Exception) {
        emptySet()
    }

    fun deviceAdminPackages(ctx: Context): Set<String> = try {
        val dpm = ctx.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
        dpm.activeAdmins?.map { it.packageName }?.toSet() ?: emptySet()
    } catch (e: Exception) {
        emptySet()
    }

    /** Returns all non-system apps with their risk assessment, highest first. */
    fun scan(ctx: Context): List<AppRisk> {
        val pm = ctx.packageManager
        val a11y = enabledAccessibilityPackages(ctx)
        val listeners = notificationListenerPackages(ctx)
        val admins = deviceAdminPackages(ctx)
        val now = System.currentTimeMillis()
        val result = ArrayList<AppRisk>()
        for (pi in installedPackages(pm)) {
            val ai = pi.applicationInfo ?: continue
            if (pi.packageName == ctx.packageName) continue
            val isSystem = (ai.flags and ApplicationInfo.FLAG_SYSTEM) != 0
            if (isSystem && (ai.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) == 0) continue
            if (isSystem) continue // updated system apps come from the vendor / Play
            val perms = HashSet<String>(pi.requestedPermissions?.toList() ?: emptyList())
            // Capabilities declared by components (their permission attribute)
            pi.services?.forEach { s -> s.permission?.let { perms.add(it) } }
            pi.receivers?.forEach { r -> r.permission?.let { perms.add(it) } }
            val rs = RiskRules.scorePermissions(perms)
            var score = rs.score
            val reasons = ArrayList(rs.reasons)
            if (a11y.contains(pi.packageName)) { score += 3; reasons.add("Accessibility service is ENABLED right now") }
            if (listeners.contains(pi.packageName)) { score += 3; reasons.add("Notification listener is ENABLED right now") }
            if (admins.contains(pi.packageName)) { score += 3; reasons.add("Is an ACTIVE device administrator") }
            val inst = installer(pm, pi.packageName)
            val sideloaded = inst == null || !trustedInstallers.contains(inst)
            if (sideloaded) { score += 2; reasons.add("Installed outside an app store (installer: ${inst ?: "unknown"})") }
            if ((ai.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0) { score += 2; reasons.add("Debuggable build (not a production app)") }
            val recent = now - pi.firstInstallTime < 48L * 3600_000L
            if (recent) reasons.add("Installed in the last 48 hours")
            val label = try { pm.getApplicationLabel(ai).toString() } catch (e: Exception) { pi.packageName }
            result.add(
                AppRisk(
                    pkg = pi.packageName, label = label, score = score,
                    severity = RiskRules.severityFor(score), reasons = reasons,
                    sideloaded = sideloaded, installTime = pi.firstInstallTime, sourceDir = ai.sourceDir
                )
            )
        }
        return result.sortedByDescending { it.score }
    }

    /** Logs new / worsened findings only (no repeated spam) and notices newly installed apps. */
    suspend fun scanAndLog(ctx: Context): List<AppRisk> {
        val settings = ServiceLocator.settings
        val logger = ServiceLocator.logger
        val risks = scan(ctx)
        val prev = settings.loggedRisks.associate {
            val i = it.lastIndexOf('=')
            (if (i > 0) it.substring(0, i) else it) to (it.substring(i + 1).toIntOrNull() ?: 0)
        }
        val knownBefore = settings.knownPackages
        val first = knownBefore.isEmpty()
        for (r in risks) {
            val before = prev[r.pkg]
            val isNew = !first && !knownBefore.contains(r.pkg)
            if (r.severity >= Severity.MEDIUM && (before == null || r.score > before)) {
                logger.log(
                    "ZERO-DAY WATCH", "APP_RISK", r.severity,
                    "Risky app: ${r.label}",
                    "Package ${r.pkg} scored ${r.score}. " + r.reasons.joinToString("; "),
                    pkg = r.pkg
                )
            } else if (isNew) {
                logger.log(
                    "ZERO-DAY WATCH", "APP_INSTALLED", Severity.INFO,
                    "New app installed: ${r.label}",
                    "Package ${r.pkg}, risk score ${r.score}. " + r.reasons.joinToString("; "),
                    pkg = r.pkg, notify = false
                )
            }
        }
        settings.loggedRisks = risks.filter { it.severity >= Severity.MEDIUM }.map { "${it.pkg}=${it.score}" }.toSet()
        settings.knownPackages = risks.map { it.pkg }.toSet()
        return risks
    }
}

package com.phantom.sentinelx.watch

import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.PowerManager
import android.provider.Settings
import androidx.core.app.NotificationManagerCompat
import com.phantom.sentinelx.data.Severity
import java.io.File
import java.text.SimpleDateFormat
import java.util.Locale

data class StatusCheck(
    val id: String,
    val label: String,
    val ok: Boolean?, // null = could not be determined
    val detail: String,
    val severity: Int // severity if NOT ok
)

/** Reads real Android configuration. Every value comes from a system API; unknown stays unknown. */
object DeviceStatus {

    fun check(ctx: Context): List<StatusCheck> {
        val out = ArrayList<StatusCheck>()
        val cr = ctx.contentResolver

        // Screen lock
        val km = ctx.getSystemService(Context.KEYGUARD_SERVICE) as KeyguardManager
        val secure = km.isDeviceSecure
        out.add(
            StatusCheck(
                "screen_lock", "Screen lock (PIN / pattern / biometric)", secure,
                if (secure) "A secure lock is set" else "No secure screen lock: anyone holding the phone has full access",
                Severity.HIGH
            )
        )

        // Storage encryption
        try {
            val dpm = ctx.getSystemService(Context.DEVICE_POLICY_SERVICE) as DevicePolicyManager
            val st = dpm.storageEncryptionStatus
            val enc = st == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE ||
                st == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER ||
                st == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_DEFAULT_KEY
            out.add(
                StatusCheck(
                    "encryption", "Storage encryption", enc,
                    if (enc) "Device storage is encrypted" else "Storage encryption not active (status $st)",
                    Severity.MEDIUM
                )
            )
        } catch (e: Exception) {
            out.add(StatusCheck("encryption", "Storage encryption", null, "Could not be read", Severity.LOW))
        }

        // Security patch age
        val patch = Build.VERSION.SECURITY_PATCH
        try {
            val d = SimpleDateFormat("yyyy-MM-dd", Locale.US).parse(patch)
            val ageDays = if (d != null) (System.currentTimeMillis() - d.time) / 86_400_000L else -1L
            val ok = ageDays in 0..180
            out.add(
                StatusCheck(
                    "patch", "Android security patch", ok,
                    "Patch level $patch (${if (ageDays >= 0) "$ageDays days old" else "unknown age"})" +
                        if (!ok) ". Older than 180 days: known vulnerabilities may be unpatched" else "",
                    Severity.MEDIUM
                )
            )
        } catch (e: Exception) {
            out.add(StatusCheck("patch", "Android security patch", null, "Patch level: $patch", Severity.LOW))
        }

        // Developer options / USB debugging
        val dev = Settings.Global.getInt(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1
        out.add(
            StatusCheck(
                "dev_options", "Developer options", !dev,
                if (dev) "Developer options are ON (not needed for daily use)" else "Developer options are off",
                Severity.LOW
            )
        )
        val adb = Settings.Global.getInt(cr, Settings.Global.ADB_ENABLED, 0) == 1
        out.add(
            StatusCheck(
                "adb", "USB debugging", !adb,
                if (adb) "USB debugging is ON: a connected computer can control this phone" else "USB debugging is off",
                Severity.MEDIUM
            )
        )

        // Play Protect / package verifier (readable on many devices)
        val ver = Settings.Global.getInt(cr, "package_verifier_enable", -1)
        out.add(
            StatusCheck(
                "verifier", "App verification (Play Protect)",
                if (ver == -1) null else ver == 1,
                when (ver) {
                    1 -> "App verification is enabled"
                    0 -> "App verification is disabled"
                    else -> "Setting not readable on this device"
                },
                Severity.MEDIUM
            )
        )

        // Rooted-device indicators
        val suPaths = listOf("/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/sbin/su", "/vendor/bin/su", "/su/bin/su")
        val found = suPaths.filter { File(it).exists() }
        val testKeys = Build.TAGS?.contains("test-keys") == true
        val rooted = found.isNotEmpty() || testKeys
        out.add(
            StatusCheck(
                "root", "Root / modified system indicators", !rooted,
                if (rooted) "Indicators: ${(found + (if (testKeys) listOf("test-keys build") else emptyList<String>())).joinToString()}"
                else "No common root indicators found (not proof the device is unrooted)",
                Severity.MEDIUM
            )
        )

        // Private DNS bypasses the DNS shield
        val pdns = Settings.Global.getString(cr, "private_dns_mode")
        val fwActive = com.phantom.sentinelx.firewall.PhantomVpnService.state.value.running
        out.add(
            StatusCheck(
                "private_dns", "Private DNS vs DNS Shield",
                if (pdns == "hostname" && fwActive) false else true,
                when {
                    pdns == "hostname" -> "Private DNS (DNS-over-TLS) is set to a hostname: it can bypass Phantom's DNS Shield. Set it to Off/Automatic."
                    else -> "Private DNS mode: ${pdns ?: "default"}"
                },
                Severity.MEDIUM
            )
        )

        // Another VPN active
        try {
            val cm = ctx.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val caps = cm.getNetworkCapabilities(cm.activeNetwork)
            val vpn = caps?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
            val ours = com.phantom.sentinelx.firewall.PhantomVpnService.state.value.running
            out.add(
                StatusCheck(
                    "vpn", "Active VPN", true,
                    when {
                        vpn && ours -> "Phantom Firewall VPN is active"
                        vpn -> "A VPN is active (not Phantom). Phantom firewall cannot run alongside it."
                        else -> "No VPN active"
                    },
                    Severity.INFO
                )
            )
        } catch (e: Exception) {
            // ignore
        }

        // Battery optimisation (affects background protection)
        val pm = ctx.getSystemService(Context.POWER_SERVICE) as PowerManager
        val exempt = pm.isIgnoringBatteryOptimizations(ctx.packageName)
        out.add(
            StatusCheck(
                "battery", "Battery optimisation exemption", exempt,
                if (exempt) "Phantom is exempt: Android will be less likely to stop background protection"
                else "Not exempt: the OS may stop background protection. Tap Settings > Battery exemption.",
                Severity.LOW
            )
        )

        // Notifications
        val notif = NotificationManagerCompat.from(ctx).areNotificationsEnabled()
        out.add(
            StatusCheck(
                "notifications", "Threat notifications", notif,
                if (notif) "Notifications enabled" else "Notifications disabled: you will not see threat alerts",
                Severity.LOW
            )
        )
        return out
    }
}

package com.phantom.sentinelx.data

import android.content.Context
import android.content.SharedPreferences

enum class FirewallMode(val label: String, val desc: String) {
    OFF("OFF", "Firewall disabled"),
    DNS_SHIELD(
        "DNS SHIELD",
        "Intercepts every DNS lookup, blocks malicious domains and logs which app asked for what."
    ),
    APP_BLOCK(
        "APP BLOCK",
        "Cuts all internet access for the apps you select. Other apps are untouched."
    ),
    LOCKDOWN(
        "LOCKDOWN",
        "Emergency: blackholes ALL network traffic of every app except Phantom itself."
    )
}

/** Plain preferences + Keystore-encrypted secrets. */
class Settings(context: Context) {
    private val sp: SharedPreferences =
        context.applicationContext.getSharedPreferences("phantom_prefs", Context.MODE_PRIVATE)

    var protectionEnabled: Boolean
        get() = sp.getBoolean("protection_enabled", false)
        set(v) = sp.edit().putBoolean("protection_enabled", v).apply()

    var firewallMode: FirewallMode
        get() = try {
            FirewallMode.valueOf(sp.getString("fw_mode", FirewallMode.OFF.name) ?: "OFF")
        } catch (e: Exception) {
            FirewallMode.OFF
        }
        set(v) = sp.edit().putString("fw_mode", v.name).apply()

    /** Mode to restore after boot / app restart (never LOCKDOWN unless user set it). */
    var restoreFirewallOnBoot: Boolean
        get() = sp.getBoolean("fw_restore_boot", true)
        set(v) = sp.edit().putBoolean("fw_restore_boot", v).apply()

    var autoLockdown: Boolean
        get() = sp.getBoolean("auto_lockdown", false)
        set(v) = sp.edit().putBoolean("auto_lockdown", v).apply()

    var upstreamDns: String
        get() = sp.getString("upstream_dns", "1.1.1.1") ?: "1.1.1.1"
        set(v) = sp.edit().putString("upstream_dns", v).apply()

    var scanIntervalMin: Int
        get() = sp.getInt("scan_interval", 15)
        set(v) = sp.edit().putInt("scan_interval", v).apply()

    var retentionDays: Int
        get() = sp.getInt("retention_days", 30)
        set(v) = sp.edit().putInt("retention_days", v).apply()

    var lastScanTs: Long
        get() = sp.getLong("last_scan", 0L)
        set(v) = sp.edit().putLong("last_scan", v).apply()

    var lastFeedTs: Long
        get() = sp.getLong("last_feed", 0L)
        set(v) = sp.edit().putLong("last_feed", v).apply()

    var lastFeedStatus: String
        get() = sp.getString("last_feed_status", "never updated") ?: "never updated"
        set(v) = sp.edit().putString("last_feed_status", v).apply()

    var blockedApps: Set<String>
        get() = sp.getStringSet("blocked_apps", emptySet()) ?: emptySet()
        set(v) = sp.edit().putStringSet("blocked_apps", HashSet(v)).apply()

    /** package -> last logged risk score ("pkg=score" entries). */
    var loggedRisks: Set<String>
        get() = sp.getStringSet("logged_risks", emptySet()) ?: emptySet()
        set(v) = sp.edit().putStringSet("logged_risks", HashSet(v)).apply()

    var knownPackages: Set<String>
        get() = sp.getStringSet("known_pkgs", emptySet()) ?: emptySet()
        set(v) = sp.edit().putStringSet("known_pkgs", HashSet(v)).apply()

    /** "id=ok|bad" entries describing the last device status snapshot. */
    var lastStatusSnapshot: Set<String>
        get() = sp.getStringSet("status_snapshot", emptySet()) ?: emptySet()
        set(v) = sp.edit().putStringSet("status_snapshot", HashSet(v)).apply()

    var virusTotalKey: String
        get() = decryptPref("vt_key")
        set(v) = encryptPref("vt_key", v)

    var abuseIpDbKey: String
        get() = decryptPref("abuse_key")
        set(v) = encryptPref("abuse_key", v)

    private fun decryptPref(k: String): String {
        val s = sp.getString(k, "") ?: ""
        return if (s.isEmpty()) "" else CryptoBox.decrypt(s)
    }

    private fun encryptPref(k: String, v: String) {
        val value = v.trim()
        sp.edit().putString(k, if (value.isEmpty()) "" else CryptoBox.encrypt(value)).apply()
    }
}

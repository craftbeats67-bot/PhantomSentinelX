package com.phantom.sentinelx.core

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.room.Room
import com.phantom.sentinelx.MainActivity
import com.phantom.sentinelx.R
import com.phantom.sentinelx.data.AppDatabase
import com.phantom.sentinelx.data.CryptoBox
import com.phantom.sentinelx.data.EventView
import com.phantom.sentinelx.data.SecurityEvent
import com.phantom.sentinelx.data.Settings
import com.phantom.sentinelx.data.Severity
import java.io.ByteArrayOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.atomic.AtomicInteger

/** Tiny manual service locator (no DI framework to keep the build simple). */
object ServiceLocator {
    private lateinit var appContext: Context

    fun init(context: Context) {
        appContext = context.applicationContext
    }

    val context: Context get() = appContext

    val db: AppDatabase by lazy {
        Room.databaseBuilder(appContext, AppDatabase::class.java, "phantom_sentinel.db")
            .fallbackToDestructiveMigration()
            .build()
    }
    val settings: Settings by lazy { Settings(appContext) }
    val logger: EventLogger by lazy { EventLogger(appContext, db) }
}

object Fmt {
    private val full = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
    private val short = SimpleDateFormat("dd MMM HH:mm", Locale.US)
    private val time = SimpleDateFormat("HH:mm:ss", Locale.US)

    @Synchronized
    fun full(ts: Long): String = full.format(Date(ts))

    @Synchronized
    fun short(ts: Long): String = short.format(Date(ts))

    @Synchronized
    fun time(ts: Long): String = time.format(Date(ts))

    fun ago(ts: Long): String {
        if (ts <= 0) return "never"
        val d = (System.currentTimeMillis() - ts) / 1000
        return when {
            d < 60 -> "${d}s ago"
            d < 3600 -> "${d / 60}m ago"
            d < 86400 -> "${d / 3600}h ago"
            else -> "${d / 86400}d ago"
        }
    }

    fun bytes(n: Long): String = when {
        n < 1024 -> "$n B"
        n < 1024 * 1024 -> String.format(Locale.US, "%.1f KB", n / 1024.0)
        n < 1024L * 1024 * 1024 -> String.format(Locale.US, "%.1f MB", n / 1048576.0)
        else -> String.format(Locale.US, "%.2f GB", n / 1073741824.0)
    }
}

object Notifier {
    const val CH_SERVICE = "sentinel_service"
    const val CH_ALERT = "threat_alerts"
    const val ID_SERVICE = 1001
    private val alertId = AtomicInteger(2000)

    fun ensureChannels(ctx: Context) {
        val nm = ctx.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.createNotificationChannel(
            NotificationChannel(CH_SERVICE, "Protection status", NotificationManager.IMPORTANCE_LOW).apply {
                description = "Persistent notification while Sentinel Core is running"
                setShowBadge(false)
            }
        )
        nm.createNotificationChannel(
            NotificationChannel(CH_ALERT, "Threat alerts", NotificationManager.IMPORTANCE_HIGH).apply {
                description = "Alerts for detected security threats"
            }
        )
    }

    private fun openApp(ctx: Context): PendingIntent {
        val i = Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_NEW_TASK)
        return PendingIntent.getActivity(ctx, 0, i, PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE)
    }

    fun serviceNotification(ctx: Context, text: String): Notification =
        NotificationCompat.Builder(ctx, CH_SERVICE)
            .setSmallIcon(R.drawable.ic_stat_shield)
            .setContentTitle("Phantom Sentinel X is protecting this device")
            .setContentText(text)
            .setStyle(NotificationCompat.BigTextStyle().bigText(text))
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setContentIntent(openApp(ctx))
            .build()

    fun updateService(ctx: Context, text: String) {
        try {
            NotificationManagerCompat.from(ctx).notify(ID_SERVICE, serviceNotification(ctx, text))
        } catch (e: SecurityException) {
        }
    }

    fun alert(ctx: Context, title: String, text: String, severity: Int) {
        try {
            val n = NotificationCompat.Builder(ctx, CH_ALERT)
                .setSmallIcon(R.drawable.ic_stat_shield)
                .setContentTitle("[" + Severity.name(severity) + "] " + title)
                .setContentText(text)
                .setStyle(NotificationCompat.BigTextStyle().bigText(text))
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setAutoCancel(true)
                .setContentIntent(openApp(ctx))
                .build()
            NotificationManagerCompat.from(ctx).notify(alertId.incrementAndGet(), n)
        } catch (e: SecurityException) {
            // POST_NOTIFICATIONS not granted: event is still stored in the database.
        }
    }
}

/** Single place that writes security events (encrypted detail) and raises notifications. */
class EventLogger(private val ctx: Context, private val db: AppDatabase) {
    var notifyMinSeverity: Int = Severity.HIGH

    suspend fun log(
        module: String,
        type: String,
        severity: Int,
        title: String,
        detail: String,
        ip: String? = null,
        domain: String? = null,
        pkg: String? = null,
        notify: Boolean = true
    ): Long {
        val id = db.events().insert(
            SecurityEvent(
                ts = System.currentTimeMillis(),
                module = module,
                type = type,
                severity = severity,
                title = title,
                detailEnc = CryptoBox.encrypt(detail),
                ip = ip,
                domain = domain,
                pkg = pkg
            )
        )
        if (notify && severity >= notifyMinSeverity) {
            Notifier.alert(ctx, title, detail.take(220), severity)
        }
        return id
    }

    /** Logs only if an identical (type,title,pkg) event was not logged in the last [windowMs]. */
    suspend fun logOnce(
        windowMs: Long,
        module: String,
        type: String,
        severity: Int,
        title: String,
        detail: String,
        ip: String? = null,
        domain: String? = null,
        pkg: String? = null
    ): Boolean {
        val since = System.currentTimeMillis() - windowMs
        if (db.events().countSame(since, type, title, pkg ?: "") > 0) return false
        log(module, type, severity, title, detail, ip, domain, pkg)
        return true
    }

    fun decrypt(e: SecurityEvent): EventView = EventView(
        e.id, e.ts, e.module, e.type, e.severity, e.title,
        CryptoBox.decrypt(e.detailEnc), e.ip, e.domain, e.pkg
    )
}

/** Minimal HTTP helper (HttpURLConnection, bounded body). */
object Http {
    class Response(val code: Int, val body: String, val finalUrl: String)

    fun get(
        url: String,
        headers: Map<String, String> = emptyMap(),
        maxBytes: Int = 2_000_000,
        timeoutMs: Int = 12_000
    ): Response {
        val conn = URL(url).openConnection() as HttpURLConnection
        try {
            conn.connectTimeout = timeoutMs
            conn.readTimeout = timeoutMs
            conn.instanceFollowRedirects = true
            conn.requestMethod = "GET"
            conn.setRequestProperty("User-Agent", "PhantomSentinelX/1.0 (Android defensive scanner)")
            for ((k, v) in headers) conn.setRequestProperty(k, v)
            val code = conn.responseCode
            val stream = if (code in 200..399) conn.inputStream else conn.errorStream
            val out = ByteArrayOutputStream()
            if (stream != null) {
                stream.use { s ->
                    val buf = ByteArray(8192)
                    while (out.size() < maxBytes) {
                        val n = s.read(buf)
                        if (n < 0) break
                        out.write(buf, 0, n)
                    }
                }
            }
            return Response(code, out.toString("UTF-8"), conn.url.toString())
        } finally {
            conn.disconnect()
        }
    }
}

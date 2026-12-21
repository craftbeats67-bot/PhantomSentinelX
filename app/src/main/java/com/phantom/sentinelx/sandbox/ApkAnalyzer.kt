package com.phantom.sentinelx.sandbox

import android.content.Context
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import com.phantom.sentinelx.core.Fmt
import com.phantom.sentinelx.core.Http
import com.phantom.sentinelx.core.ServiceLocator
import com.phantom.sentinelx.data.BlockType
import com.phantom.sentinelx.data.CryptoBox
import com.phantom.sentinelx.data.FileReport
import com.phantom.sentinelx.data.Severity
import com.phantom.sentinelx.watch.RiskRules
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.File
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Collections
import java.util.zip.ZipFile
import kotlin.math.ln

data class Indicator(val severity: Int, val text: String)

data class ApkReport(
    val name: String,
    val size: Long,
    val sha256: String,
    val md5: String,
    val sha1: String,
    val kind: String,
    val packageName: String?,
    val versionName: String?,
    val versionCode: Long,
    val minSdk: Int,
    val targetSdk: Int,
    val signers: List<String>,
    val permissions: List<String>,
    val components: String,
    val dexCount: Int,
    val nativeAbis: List<String>,
    val indicators: List<Indicator>,
    val score: Int,
    val severity: Int,
    val entropy: Double,
    val vtSummary: String?
) {
    fun verdict(): String = when (severity) {
        Severity.CRITICAL -> "DANGEROUS"
        Severity.HIGH -> "HIGHLY SUSPICIOUS"
        Severity.MEDIUM -> "SUSPICIOUS"
        Severity.LOW -> "CAUTION"
        else -> "NO INDICATORS FOUND (not proof of safety)"
    }

    fun render(): String {
        val sb = StringBuilder()
        sb.appendLine("VERDICT : ${verdict()}  (score $score)")
        sb.appendLine("FILE    : $name")
        sb.appendLine("TYPE    : $kind")
        sb.appendLine("SIZE    : ${Fmt.bytes(size)} ($size bytes)")
        sb.appendLine("SHA-256 : $sha256")
        sb.appendLine("SHA-1   : $sha1")
        sb.appendLine("MD5     : $md5")
        sb.appendLine("ENTROPY : ${"%.2f".format(entropy)} bits/byte (first 1 MB)")
        if (packageName != null) {
            sb.appendLine("PACKAGE : $packageName  v$versionName ($versionCode)")
            sb.appendLine("SDK     : min $minSdk / target $targetSdk")
            sb.appendLine("COMPONENTS: $components")
            sb.appendLine("DEX FILES : $dexCount   NATIVE ABIS: ${if (nativeAbis.isEmpty()) "none" else nativeAbis.joinToString()}")
            sb.appendLine("SIGNERS : ${if (signers.isEmpty()) "NONE / unreadable" else signers.joinToString(" | ")}")
            sb.appendLine("PERMISSIONS (${permissions.size}):")
            permissions.sortedBy { it }.forEach { sb.appendLine("  - ${it.removePrefix("android.permission.")}") }
        }
        if (vtSummary != null) sb.appendLine("VIRUSTOTAL: $vtSummary")
        sb.appendLine("INDICATORS (${indicators.size}):")
        if (indicators.isEmpty()) sb.appendLine("  none")
        indicators.sortedByDescending { it.severity }.forEach { sb.appendLine("  [${Severity.name(it.severity)}] ${it.text}") }
        sb.appendLine()
        sb.appendLine("Static analysis only: the file was never executed or installed.")
        return sb.toString()
    }
}

/**
 * Hydra Sandbox - STATIC analysis only. The sample is copied into the app's private cache
 * (never to a location other apps can read), hashed, parsed with PackageManager's archive parser
 * (this reads AndroidManifest.xml, it does not install or run anything), inspected as a ZIP, and
 * its DEX bytes are searched for suspicious strings. The copy is deleted afterwards.
 */
object ApkAnalyzer {
    private const val MAX_COPY = 600L * 1024 * 1024
    private const val MAX_DEX = 24 * 1024 * 1024

    private class Marker(val needles: List<String>, val weight: Int, val text: String)

    private val markers = listOf(
        Marker(listOf("Ldalvik/system/DexClassLoader;", "Ldalvik/system/InMemoryDexClassLoader;"), 2,
            "Loads additional code at runtime (DexClassLoader): can hide payloads from static review"),
        Marker(listOf("/system/xbin/su", "/system/bin/su", "/sbin/su"), 3,
            "References the 'su' binary (root access attempts)"),
        Marker(listOf("settings put secure enabled_accessibility_services"), 6,
            "Shell command that silently enables an accessibility service"),
        Marker(listOf("pm install", "pm grant "), 3,
            "Shell commands that install apps or grant permissions"),
        Marker(listOf("api.telegram.org/bot"), 2,
            "Talks to the Telegram Bot API (a common data-exfiltration channel)"),
        Marker(listOf("Landroid/accessibilityservice/GestureDescription;"), 2,
            "Can inject taps/gestures (auto-clicking other apps)"),
        Marker(listOf("wipeData"), 2, "Contains device wipe call (wipeData)"),
        Marker(listOf("goldfish", "ranchu"), 1, "Checks for emulator environments (analysis evasion)")
    )

    private val ipUrl = Regex("https?://(\\d{1,3}\\.){3}\\d{1,3}[:/\\w.-]*")
    private val hostRegex = Regex("https?://([A-Za-z0-9][A-Za-z0-9.-]{3,98}[A-Za-z0-9])")
    private val dexName = Regex("classes\\d*\\.dex")
    private val deceptive = Regex("(?i).*\\.(pdf|jpe?g|png|docx?|xlsx?|txt|mp4|mp3)\\.(apk|exe|bat|sh|scr|jar|dex)$")
    private val embeddedExt = Regex("(?i).*\\.(apk|dex|jar|so|elf|sh|exe|bin)$")

    suspend fun analyzeUri(ctx: Context, uri: Uri): ApkReport {
        var name = "sample.bin"
        ctx.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst()) {
                val i = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (i >= 0) name = c.getString(i) ?: name
            }
        }
        val dir = File(ctx.cacheDir, "sandbox").apply { mkdirs() }
        val tmp = File(dir, "sample_${System.nanoTime()}.bin")
        try {
            ctx.contentResolver.openInputStream(uri).use { input ->
                requireNotNull(input) { "Cannot open selected file" }
                tmp.outputStream().use { out ->
                    val buf = ByteArray(65536)
                    var total = 0L
                    while (true) {
                        val n = input.read(buf)
                        if (n < 0) break
                        total += n
                        require(total <= MAX_COPY) { "File larger than ${Fmt.bytes(MAX_COPY)} - refusing to analyse" }
                        out.write(buf, 0, n)
                    }
                }
            }
            return analyzeFile(ctx, tmp, name)
        } finally {
            tmp.delete()
        }
    }

    /** Analyses [file] in place (read-only). The caller owns the file. */
    suspend fun analyzeFile(ctx: Context, file: File, name: String): ApkReport {
        val ind = ArrayList<Indicator>()
        var score = 0
        fun add(sev: Int, pts: Int, text: String) {
            ind.add(Indicator(sev, text))
            score += pts
        }

        val size = file.length()
        val md = listOf(MessageDigest.getInstance("SHA-256"), MessageDigest.getInstance("MD5"), MessageDigest.getInstance("SHA-1"))
        val head = ByteArray(8)
        val ent = LongArray(256)
        var entCount = 0L
        file.inputStream().use { s ->
            val buf = ByteArray(65536)
            var first = true
            while (true) {
                val n = s.read(buf)
                if (n < 0) break
                if (first) {
                    System.arraycopy(buf, 0, head, 0, minOf(8, n))
                    first = false
                }
                for (m in md) m.update(buf, 0, n)
                if (entCount < 1_048_576) {
                    val lim = minOf(n.toLong(), 1_048_576 - entCount).toInt()
                    for (i in 0 until lim) ent[buf[i].toInt() and 0xFF]++
                    entCount += lim
                }
            }
        }
        fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
        val sha256 = hex(md[0].digest())
        val md5 = hex(md[1].digest())
        val sha1 = hex(md[2].digest())
        var entropy = 0.0
        if (entCount > 0) for (c in ent) if (c > 0) {
            val p = c.toDouble() / entCount
            entropy -= p * (ln(p) / ln(2.0))
        }

        val isZip = head[0] == 'P'.code.toByte() && head[1] == 'K'.code.toByte() && head[2].toInt() == 3 && head[3].toInt() == 4
        var kind = when {
            isZip -> "ZIP archive"
            head[0].toInt() == 0x7F && head[1] == 'E'.code.toByte() && head[2] == 'L'.code.toByte() && head[3] == 'F'.code.toByte() -> "Linux/Android ELF executable"
            head[0] == 'd'.code.toByte() && head[1] == 'e'.code.toByte() && head[2] == 'x'.code.toByte() && head[3].toInt() == 10 -> "Dalvik DEX file"
            head[0] == '%'.code.toByte() && head[1] == 'P'.code.toByte() && head[2] == 'D'.code.toByte() && head[3] == 'F'.code.toByte() -> "PDF document"
            head[0] == 'M'.code.toByte() && head[1] == 'Z'.code.toByte() -> "Windows executable (PE)"
            head[0] == '#'.code.toByte() && head[1] == '!'.code.toByte() -> "Script (shebang)"
            else -> "Unknown / other"
        }

        if (deceptive.matches(name)) add(Severity.HIGH, 5, "Deceptive double extension in file name: $name")
        if (kind.contains("executable") || kind.startsWith("Script")) {
            add(Severity.MEDIUM, 3, "File is an executable/script, not a document")
        }
        if (!isZip && entropy > 7.5 && size > 4096) add(Severity.LOW, 2, "Very high entropy: packed or encrypted content")

        var pkgName: String? = null
        var verName: String? = null
        var verCode = 0L
        var minSdk = 0
        var targetSdk = 0
        val signers = ArrayList<String>()
        var perms: List<String> = emptyList()
        var components = ""
        var dexCount = 0
        var abis: List<String> = emptyList()

        if (isZip) {
            try {
                ZipFile(file).use { zf ->
                    val entries = zf.entries().asSequence().toList()
                    val names = entries.map { it.name }
                    val hasManifest = names.contains("AndroidManifest.xml")
                    if (hasManifest) kind = "Android APK"
                    if (entries.size > 100_000) add(Severity.MEDIUM, 3, "Archive has ${entries.size} entries (possible archive bomb)")
                    if (names.any { it.contains("..") || it.startsWith("/") }) {
                        add(Severity.HIGH, 5, "Archive contains path-traversal entry names (zip-slip pattern)")
                    }
                    var unc = 0L
                    var comp = 0L
                    for (e in entries) {
                        if (e.size > 0) unc += e.size
                        if (e.compressedSize > 0) comp += e.compressedSize
                    }
                    if (comp > 0 && unc > 500L * 1024 * 1024 && unc / comp > 100) {
                        add(Severity.HIGH, 4, "Extreme compression ratio (${unc / comp}:1): possible zip bomb")
                    }
                    if (hasManifest) {
                        val dexEntries = entries.filter { dexName.matches(it.name) }
                        dexCount = dexEntries.size
                        abis = names.filter { it.startsWith("lib/") && it.endsWith(".so") }
                            .map { it.removePrefix("lib/").substringBefore('/') }.distinct()
                        val embedded = names.filter { embeddedExt.matches(it) && !it.startsWith("lib/") && !dexName.matches(it) }
                        if (embedded.isNotEmpty()) {
                            add(Severity.MEDIUM, 3, "Embedded executable payload(s): ${embedded.take(4).joinToString()}")
                        }
                        if (dexCount == 0) add(Severity.MEDIUM, 3, "APK has no classes.dex (code hidden elsewhere?)")
                        scanDex(zf, dexEntries, ::add)
                    }
                }
            } catch (e: Exception) {
                add(Severity.LOW, 1, "Archive could not be fully read: ${e.javaClass.simpleName}")
            }
        }

        if (kind == "Android APK") {
            val pi = parseArchive(ctx, file)
            if (pi == null) {
                add(Severity.MEDIUM, 3, "Android could not parse this APK's manifest (corrupt or deliberately malformed)")
            } else {
                pkgName = pi.packageName
                verName = pi.versionName
                verCode = pi.longVersionCode
                val ai = pi.applicationInfo
                if (ai != null) {
                    targetSdk = ai.targetSdkVersion
                    minSdk = ai.minSdkVersion
                    if (targetSdk in 1..27) add(Severity.LOW, 2, "Targets very old Android (API $targetSdk): avoids modern permission restrictions")
                }
                perms = pi.requestedPermissions?.toList() ?: emptyList()
                val extra = HashSet<String>(perms)
                pi.services?.forEach { s -> s.permission?.let { extra.add(it) } }
                pi.receivers?.forEach { r -> r.permission?.let { extra.add(it) } }
                val rs = RiskRules.scorePermissions(extra)
                if (rs.score > 0) {
                    score += rs.score
                    rs.reasons.forEach { ind.add(Indicator(if (rs.score >= 10) Severity.HIGH else Severity.LOW, it)) }
                }
                val exp = (pi.activities?.count { it.exported } ?: 0) +
                    (pi.services?.count { it.exported } ?: 0) +
                    (pi.receivers?.count { it.exported } ?: 0) +
                    (pi.providers?.count { it.exported } ?: 0)
                components = "${pi.activities?.size ?: 0} activities, ${pi.services?.size ?: 0} services, " +
                    "${pi.receivers?.size ?: 0} receivers, ${pi.providers?.size ?: 0} providers ($exp exported)"
                try {
                    val sigs = pi.signingInfo?.apkContentsSigners
                    if (sigs == null || sigs.isEmpty()) {
                        add(Severity.HIGH, 4, "APK has no readable signature (Android would refuse to install it)")
                    } else {
                        val cf = CertificateFactory.getInstance("X.509")
                        for (sg in sigs) {
                            val cert = cf.generateCertificate(ByteArrayInputStream(sg.toByteArray())) as X509Certificate
                            val subj = cert.subjectX500Principal.name
                            val fp = hex(MessageDigest.getInstance("SHA-256").digest(cert.encoded))
                            signers.add("SHA-256 ${fp.take(32)}... [$subj]")
                            if (subj.contains("Android Debug", ignoreCase = true)) {
                                add(Severity.MEDIUM, 2, "Signed with the public Android DEBUG certificate")
                            }
                        }
                    }
                } catch (e: Exception) {
                    add(Severity.LOW, 1, "Signing certificate could not be read: ${e.javaClass.simpleName}")
                }
            }
        }

        var vt: String? = null
        val key = ServiceLocator.settings.virusTotalKey
        if (key.isNotEmpty()) {
            vt = try {
                val r = Http.get("https://www.virustotal.com/api/v3/files/$sha256", mapOf("x-apikey" to key), timeoutMs = 10000)
                when (r.code) {
                    200 -> {
                        val st = JSONObject(r.body).getJSONObject("data").getJSONObject("attributes")
                            .getJSONObject("last_analysis_stats")
                        val mal = st.optInt("malicious")
                        val sus = st.optInt("suspicious")
                        val total = mal + sus + st.optInt("harmless") + st.optInt("undetected")
                        if (mal >= 5) add(Severity.CRITICAL, 12, "VirusTotal: $mal engines flag this exact file as malicious")
                        else if (mal > 0 || sus > 0) add(Severity.MEDIUM, 4, "VirusTotal: $mal malicious / $sus suspicious detections")
                        "$mal malicious, $sus suspicious out of $total engines"
                    }
                    404 -> "Hash not known to VirusTotal (only the hash was sent, the file was not uploaded)"
                    else -> "Lookup failed: HTTP ${r.code}"
                }
            } catch (e: Exception) {
                "Lookup unavailable: ${e.javaClass.simpleName}"
            }
        }

        val sev = when {
            score >= 15 || ind.any { it.severity == Severity.CRITICAL } -> Severity.CRITICAL
            score >= 9 -> Severity.HIGH
            score >= 5 -> Severity.MEDIUM
            score >= 2 -> Severity.LOW
            else -> Severity.INFO
        }
        val report = ApkReport(
            name, size, sha256, md5, sha1, kind, pkgName, verName, verCode, minSdk, targetSdk,
            signers, perms, components, dexCount, abis, ind, score, sev, entropy, vt
        )
        try {
            ServiceLocator.db.files().insert(
                FileReport(
                    ts = System.currentTimeMillis(), name = name, size = size, sha256 = sha256, md5 = md5,
                    sha1 = sha1, kind = kind, severity = sev, score = score,
                    reportEnc = CryptoBox.encrypt(report.render())
                )
            )
            if (sev >= Severity.MEDIUM) {
                ServiceLocator.logger.log(
                    "HYDRA SANDBOX", "FILE_VERDICT", sev, "Suspicious file: $name",
                    "SHA-256 $sha256. Verdict ${report.verdict()} (score $score). " +
                        ind.sortedByDescending { it.severity }.take(4).joinToString("; ") { it.text }
                )
            }
        } catch (e: Exception) {
            // storing the report must not hide the analysis result
        }
        return report
    }

    @Suppress("DEPRECATION")
    private fun parseArchive(ctx: Context, file: File): android.content.pm.PackageInfo? {
        val flags = PackageManager.GET_PERMISSIONS or PackageManager.GET_ACTIVITIES or PackageManager.GET_SERVICES or
            PackageManager.GET_RECEIVERS or PackageManager.GET_PROVIDERS or PackageManager.GET_SIGNING_CERTIFICATES
        return try {
            val pi = if (Build.VERSION.SDK_INT >= 33)
                ctx.packageManager.getPackageArchiveInfo(file.absolutePath, PackageManager.PackageInfoFlags.of(flags.toLong()))
            else ctx.packageManager.getPackageArchiveInfo(file.absolutePath, flags)
            pi?.applicationInfo?.let {
                it.sourceDir = file.absolutePath
                it.publicSourceDir = file.absolutePath
            }
            pi
        } catch (e: Exception) {
            null
        }
    }

    private suspend fun scanDex(
        zf: ZipFile,
        dexEntries: List<java.util.zip.ZipEntry>,
        add: (Int, Int, String) -> Unit
    ) {
        val hits = HashMap<String, Marker>()
        val ips = LinkedHashSet<String>()
        val hosts = LinkedHashSet<String>()
        var skipped = 0
        for (e in dexEntries) {
            if (e.size <= 0 || e.size > MAX_DEX) {
                skipped++
                continue
            }
            val bytes = zf.getInputStream(e).use { it.readBytes() }
            val s = String(bytes, Charsets.ISO_8859_1)
            for (m in markers) if (!hits.containsKey(m.text) && m.needles.any { s.contains(it) }) hits[m.text] = m
            if (ips.size < 5) for (mm in ipUrl.findAll(s)) {
                ips.add(mm.value.take(60))
                if (ips.size >= 5) break
            }
            if (hosts.size < 400) for (mm in hostRegex.findAll(s)) {
                hosts.add(mm.groupValues[1].lowercase())
                if (hosts.size >= 400) break
            }
        }
        for (m in hits.values) add(if (m.weight >= 3) Severity.MEDIUM else Severity.LOW, m.weight, m.text)
        if (ips.isNotEmpty()) add(Severity.MEDIUM, 2, "Hard-coded IP-address URLs: ${ips.joinToString()}")
        if (skipped > 0) add(Severity.INFO, 0, "$skipped DEX file(s) too large to string-scan")

        // Check every URL host found in code against the loaded threat feeds.
        val blocks = ServiceLocator.db.blocks()
        val bad = ArrayList<String>()
        for (h in hosts) {
            var d = h
            while (true) {
                if (blocks.exists(d, BlockType.DOMAIN) > 0) {
                    bad.add("$h (${blocks.sourceOf(d, BlockType.DOMAIN)})")
                    break
                }
                val i = d.indexOf('.')
                if (i < 0) break
                d = d.substring(i + 1)
            }
        }
        if (bad.isNotEmpty()) add(Severity.CRITICAL, 12, "Code references known-malicious domain(s): ${bad.take(5).joinToString()}")
        if (hosts.isNotEmpty()) add(Severity.INFO, 0, "${hosts.size} distinct URL host(s) found in code, e.g. ${hosts.take(5).joinToString()}")
    }
}

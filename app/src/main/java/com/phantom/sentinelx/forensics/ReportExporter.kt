package com.phantom.sentinelx.forensics

import android.content.ContentValues
import android.content.Context
import android.graphics.Paint
import android.graphics.Typeface
import android.graphics.pdf.PdfDocument
import android.net.Uri
import android.os.Build
import android.provider.MediaStore
import androidx.core.content.FileProvider
import com.phantom.sentinelx.core.Fmt
import com.phantom.sentinelx.core.ServiceLocator
import com.phantom.sentinelx.data.CryptoBox
import com.phantom.sentinelx.data.Severity
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest

enum class ExportFormat(val ext: String, val mime: String) {
    TXT("txt", "text/plain"),
    JSON("json", "application/json"),
    PDF("pdf", "application/pdf")
}

class ExportResult(val file: File, val shareUri: Uri, val savedToDownloads: Boolean, val sha256: String)

/** Digital forensics export: TXT, JSON (also consumed by tools/offline_analyzer.py) and PDF. */
object ReportExporter {

    suspend fun export(ctx: Context, format: ExportFormat): ExportResult {
        val db = ServiceLocator.db
        val events = db.events().recent(5000).reversed()
        val dns = db.dns().recent(5000).reversed()
        val ips = db.ips().recent(1000)
        val files = db.files().recent(500)
        val stamp = java.text.SimpleDateFormat("yyyyMMdd_HHmmss", java.util.Locale.US).format(java.util.Date())
        val dir = File(ctx.cacheDir, "exports").apply { mkdirs() }
        val out = File(dir, "PhantomSentinelX_report_$stamp.${format.ext}")

        when (format) {
            ExportFormat.JSON -> out.writeText(buildJson(events, dns, ips, files).toString(2))
            ExportFormat.TXT -> out.writeText(buildText(events, dns, ips, files))
            ExportFormat.PDF -> writePdf(out, buildText(events, dns, ips, files).lines())
        }

        val sha = MessageDigest.getInstance("SHA-256").digest(out.readBytes()).joinToString("") { "%02x".format(it) }
        val share = FileProvider.getUriForFile(ctx, ctx.packageName + ".fileprovider", out)
        val saved = try {
            saveToDownloads(ctx, out, format)
        } catch (e: Exception) {
            false
        }
        return ExportResult(out, share, saved, sha)
    }

    private fun saveToDownloads(ctx: Context, f: File, format: ExportFormat): Boolean {
        val cv = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, f.name)
            put(MediaStore.Downloads.MIME_TYPE, format.mime)
            put(MediaStore.Downloads.RELATIVE_PATH, "Download/PhantomSentinelX")
        }
        val uri = ctx.contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, cv) ?: return false
        ctx.contentResolver.openOutputStream(uri)?.use { o -> f.inputStream().use { it.copyTo(o) } } ?: return false
        return true
    }

    private fun deviceLine(): String =
        "${Build.MANUFACTURER} ${Build.MODEL}, Android ${Build.VERSION.RELEASE} (API ${Build.VERSION.SDK_INT}), patch ${Build.VERSION.SECURITY_PATCH}"

    private fun buildJson(
        events: List<com.phantom.sentinelx.data.SecurityEvent>,
        dns: List<com.phantom.sentinelx.data.DnsRecord>,
        ips: List<com.phantom.sentinelx.data.IpRecord>,
        files: List<com.phantom.sentinelx.data.FileReport>
    ): JSONObject {
        val root = JSONObject()
        root.put("meta", JSONObject().apply {
            put("tool", "Phantom Sentinel X")
            put("version", "1.0.0")
            put("generated", Fmt.full(System.currentTimeMillis()))
            put("generated_ms", System.currentTimeMillis())
            put("device", deviceLine())
            put("note", "IP addresses are not verified identities of any person.")
        })
        root.put("events", JSONArray().apply {
            for (e in events) put(JSONObject().apply {
                put("ts", e.ts); put("time", Fmt.full(e.ts)); put("module", e.module); put("type", e.type)
                put("severity", e.severity); put("severityName", Severity.name(e.severity)); put("title", e.title)
                put("detail", CryptoBox.decrypt(e.detailEnc)); put("ip", e.ip ?: JSONObject.NULL)
                put("domain", e.domain ?: JSONObject.NULL); put("pkg", e.pkg ?: JSONObject.NULL)
            })
        })
        root.put("dns", JSONArray().apply {
            for (d in dns) put(JSONObject().apply {
                put("ts", d.ts); put("domain", d.domain); put("qtype", d.qtype); put("blocked", d.blocked)
                put("reason", d.reason ?: JSONObject.NULL); put("rcode", d.rcode)
                put("answers", d.answers ?: JSONObject.NULL); put("pkg", d.pkg ?: JSONObject.NULL)
            })
        })
        root.put("ips", JSONArray().apply {
            for (i in ips) put(JSONObject().apply {
                put("ip", i.ip); put("firstSeen", i.firstSeen); put("lastSeen", i.lastSeen); put("hits", i.hits)
                put("domain", i.domain ?: JSONObject.NULL); put("port", i.port ?: JSONObject.NULL)
                put("protocol", i.protocol ?: JSONObject.NULL); put("source", i.source)
                put("asn", i.asn ?: JSONObject.NULL); put("org", i.org ?: JSONObject.NULL)
                put("country", i.country ?: JSONObject.NULL); put("blocklisted", i.blocklisted)
                put("reputation", i.reputation ?: JSONObject.NULL)
            })
        })
        root.put("files", JSONArray().apply {
            for (f in files) put(JSONObject().apply {
                put("ts", f.ts); put("name", f.name); put("size", f.size); put("sha256", f.sha256)
                put("md5", f.md5); put("sha1", f.sha1); put("kind", f.kind); put("severity", f.severity)
                put("score", f.score)
            })
        })
        return root
    }

    private fun buildText(
        events: List<com.phantom.sentinelx.data.SecurityEvent>,
        dns: List<com.phantom.sentinelx.data.DnsRecord>,
        ips: List<com.phantom.sentinelx.data.IpRecord>,
        files: List<com.phantom.sentinelx.data.FileReport>
    ): String {
        val sb = StringBuilder()
        sb.appendLine("PHANTOM SENTINEL X - DIGITAL FORENSICS REPORT")
        sb.appendLine("Generated : ${Fmt.full(System.currentTimeMillis())}")
        sb.appendLine("Device    : ${deviceLine()}")
        sb.appendLine("Records   : ${events.size} events, ${dns.size} DNS lookups, ${ips.size} IPs, ${files.size} file reports")
        sb.appendLine("NOTE: an IP address is not proof of who is behind a connection.")
        sb.appendLine()
        sb.appendLine("=== INCIDENT TIMELINE ===")
        if (events.isEmpty()) sb.appendLine("(no events)")
        for (e in events) {
            sb.appendLine("${Fmt.full(e.ts)} [${Severity.name(e.severity)}] ${e.module}/${e.type}: ${e.title}")
            val d = CryptoBox.decrypt(e.detailEnc)
            if (d.isNotEmpty()) sb.appendLine("    ${d.replace('\n', ' ')}")
            val x = listOfNotNull(e.ip?.let { "ip=$it" }, e.domain?.let { "domain=$it" }, e.pkg?.let { "pkg=$it" })
            if (x.isNotEmpty()) sb.appendLine("    ${x.joinToString("  ")}")
        }
        sb.appendLine()
        sb.appendLine("=== IP / CONNECTION RECORDS ===")
        if (ips.isEmpty()) sb.appendLine("(none)")
        for (i in ips) {
            sb.appendLine(
                "${i.ip}  first ${Fmt.full(i.firstSeen)}  last ${Fmt.full(i.lastSeen)}  hits ${i.hits}  " +
                    "src=${i.source}  ${i.protocol ?: ""}${if (i.port != null) ":" + i.port else ""}  ${i.domain ?: ""}"
            )
            val geo = listOfNotNull(i.asn, i.org, i.country, i.city).joinToString(" / ")
            if (geo.isNotEmpty() || i.blocklisted) sb.appendLine("    ${geo}${if (i.blocklisted) "  [BLOCKLISTED]" else ""}")
        }
        sb.appendLine()
        sb.appendLine("=== BLOCKED DNS LOOKUPS ===")
        val blocked = dns.filter { it.blocked }
        if (blocked.isEmpty()) sb.appendLine("(none)")
        for (d in blocked) sb.appendLine("${Fmt.full(d.ts)}  ${d.domain}  ${d.reason ?: ""}  app=${d.pkg ?: "unknown"}")
        sb.appendLine()
        sb.appendLine("=== FILE HASHES / SANDBOX REPORTS ===")
        if (files.isEmpty()) sb.appendLine("(none)")
        for (f in files) {
            sb.appendLine("${Fmt.full(f.ts)}  ${f.name}  ${f.kind}  [${Severity.name(f.severity)}] score ${f.score}")
            sb.appendLine("    SHA-256 ${f.sha256}")
            sb.appendLine("    SHA-1   ${f.sha1}   MD5 ${f.md5}")
        }
        return sb.toString()
    }

    private fun writePdf(out: File, lines: List<String>) {
        val pageW = 595
        val pageH = 842
        val margin = 36
        val paint = Paint().apply {
            typeface = Typeface.MONOSPACE
            textSize = 8f
            color = android.graphics.Color.BLACK
        }
        val lineH = 10.5f
        val maxChars = ((pageW - 2 * margin) / (paint.measureText("M"))).toInt()
        val wrapped = ArrayList<String>()
        for (l in lines) {
            var s = l
            if (s.isEmpty()) wrapped.add("")
            while (s.isNotEmpty()) {
                wrapped.add(s.take(maxChars))
                s = s.drop(maxChars)
            }
        }
        val perPage = ((pageH - 2 * margin) / lineH).toInt()
        val doc = PdfDocument()
        try {
            var idx = 0
            var pageNo = 1
            do {
                val page = doc.startPage(PdfDocument.PageInfo.Builder(pageW, pageH, pageNo).create())
                var y = margin.toFloat()
                var n = 0
                while (idx < wrapped.size && n < perPage) {
                    page.canvas.drawText(wrapped[idx], margin.toFloat(), y, paint)
                    y += lineH
                    idx++
                    n++
                }
                doc.finishPage(page)
                pageNo++
            } while (idx < wrapped.size)
            out.outputStream().use { doc.writeTo(it) }
        } finally {
            doc.close()
        }
    }
}

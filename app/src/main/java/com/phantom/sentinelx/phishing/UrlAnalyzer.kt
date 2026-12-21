package com.phantom.sentinelx.phishing

import com.phantom.sentinelx.core.Http
import com.phantom.sentinelx.core.ServiceLocator
import com.phantom.sentinelx.data.BlockType
import com.phantom.sentinelx.data.Severity
import java.net.IDN
import java.net.URI

data class UrlVerdict(
    val url: String,
    val host: String,
    val score: Int,
    val severity: Int,
    val findings: List<String>,
    val feedHit: String?,
    val pageChecked: Boolean
) {
    fun label(): String = when (severity) {
        Severity.CRITICAL -> "DANGEROUS"
        Severity.HIGH -> "LIKELY PHISHING"
        Severity.MEDIUM -> "SUSPICIOUS"
        Severity.LOW -> "CAUTION"
        else -> "NO INDICATORS FOUND"
    }
}

/**
 * Phishing Defense: offline heuristics + threat-feed lookup + optional page inspection.
 * A clean result means "no indicators found", never "guaranteed safe".
 */
object UrlAnalyzer {
    private val brands: Map<String, Set<String>> = mapOf(
        "paypal" to setOf("paypal.com", "paypal.me"),
        "google" to setOf("google.com", "google.co.in", "gmail.com", "youtube.com", "goo.gl", "gstatic.com", "googleapis.com"),
        "facebook" to setOf("facebook.com", "fb.com", "fb.me", "messenger.com"),
        "instagram" to setOf("instagram.com"),
        "whatsapp" to setOf("whatsapp.com", "whatsapp.net", "wa.me"),
        "amazon" to setOf("amazon.com", "amazon.in", "amazon.co.uk", "amazon.de", "amzn.to", "amzn.in"),
        "flipkart" to setOf("flipkart.com"),
        "paytm" to setOf("paytm.com", "paytmbank.com"),
        "phonepe" to setOf("phonepe.com"),
        "hdfcbank" to setOf("hdfcbank.com"),
        "icicibank" to setOf("icicibank.com"),
        "axisbank" to setOf("axisbank.com"),
        "onlinesbi" to setOf("onlinesbi.sbi", "onlinesbi.com", "sbi.co.in"),
        "microsoft" to setOf("microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com"),
        "apple" to setOf("apple.com", "icloud.com"),
        "netflix" to setOf("netflix.com"),
        "telegram" to setOf("telegram.org", "t.me"),
        "linkedin" to setOf("linkedin.com", "lnkd.in"),
        "twitter" to setOf("twitter.com", "x.com", "t.co"),
        "dropbox" to setOf("dropbox.com"),
        "github" to setOf("github.com", "githubusercontent.com"),
        "incometax" to setOf("incometax.gov.in", "incometaxindia.gov.in"),
        "aadhaar" to setOf("uidai.gov.in")
    )

    private val shorteners = setOf(
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rebrand.ly", "ow.ly",
        "shorturl.at", "tiny.cc", "rb.gy", "buff.ly", "t.ly"
    )
    private val badTlds = setOf(
        "tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "zip", "mov", "icu", "cyou", "rest",
        "buzz", "monster", "work", "support", "country", "loan", "men"
    )
    private val twoLevelSuffix = setOf("co.in", "co.uk", "com.au", "co.jp", "com.br", "org.in", "net.in", "gov.in", "ac.in", "co.za", "com.cn", "com.mx")
    private val keywords = listOf("login", "signin", "verify", "secure", "account", "update", "confirm", "wallet", "otp", "kyc", "claim", "reward", "prize", "free", "bonus", "suspend", "unlock")

    fun normalize(input: String): String {
        var s = input.trim().trim('"', '\'', '<', '>')
        if (s.isEmpty()) return s
        if (!s.contains("://") && !s.startsWith("data:") && !s.startsWith("javascript:")) s = "http://$s"
        return s
    }

    private fun registrable(host: String): String {
        val labels = host.split('.')
        if (labels.size <= 2) return host
        val last2 = labels.takeLast(2).joinToString(".")
        return if (twoLevelSuffix.contains(last2) && labels.size >= 3) labels.takeLast(3).joinToString(".") else last2
    }

    private fun lev(a: String, b: String): Int {
        val dp = IntArray(b.length + 1) { it }
        for (i in 1..a.length) {
            var prev = dp[0]
            dp[0] = i
            for (j in 1..b.length) {
                val tmp = dp[j]
                dp[j] = minOf(dp[j] + 1, dp[j - 1] + 1, prev + if (a[i - 1] == b[j - 1]) 0 else 1)
                prev = tmp
            }
        }
        return dp[b.length]
    }

    suspend fun analyze(rawInput: String, deep: Boolean): UrlVerdict {
        val url = normalize(rawInput)
        val findings = ArrayList<String>()
        var score = 0
        if (url.startsWith("javascript:") || url.startsWith("data:")) {
            return UrlVerdict(url.take(80), "", 10, Severity.CRITICAL,
                listOf("Script/data URI: runs code or shows injected content instead of opening a website"), null, false)
        }
        val uri = try {
            URI(url)
        } catch (e: Exception) {
            null
        }
        val host = (uri?.host ?: "").lowercase().trimEnd('.')
        if (host.isEmpty()) {
            return UrlVerdict(url.take(120), "", 3, Severity.MEDIUM, listOf("URL is malformed or has no readable host name"), null, false)
        }

        // 1. Threat feeds
        val blocks = ServiceLocator.db.blocks()
        var feedHit: String? = null
        val urlKey = url.lowercase()
        val urlSrc = blocks.sourceOf(urlKey, BlockType.URL) ?: blocks.sourceOf(urlKey.trimEnd('/'), BlockType.URL)
        if (urlSrc != null) {
            feedHit = "Exact URL listed in $urlSrc threat feed"
            score += 12
        }
        var d = host
        while (feedHit == null) {
            val src = blocks.sourceOf(d, BlockType.DOMAIN)
            if (src != null) {
                feedHit = "Domain $d listed in $src threat feed"
                score += 12
                break
            }
            val i = d.indexOf('.')
            if (i < 0) break
            d = d.substring(i + 1)
        }
        if (feedHit != null) findings.add(feedHit)

        // 2. Structure heuristics
        val isIp = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$").matches(host) || host.contains(':')
        if (url.startsWith("http://")) { score += 2; findings.add("Not encrypted (http): data can be read or altered in transit") }
        if (isIp) { score += 4; findings.add("Host is a raw IP address instead of a domain name") }
        if ((uri?.rawUserInfo ?: "").isNotEmpty()) { score += 4; findings.add("Contains user-info before the host ('@' trick hides the real destination)") }
        val labels = host.split('.')
        if (host.split('.').any { it.startsWith("xn--") }) { score += 3; findings.add("Punycode (xn--) label: possible look-alike Unicode domain") }
        if (host.any { it.code > 127 }) {
            score += 4
            val ascii = try { IDN.toASCII(host) } catch (e: Exception) { host }
            findings.add("Non-ASCII characters in host (homograph risk). ASCII form: $ascii")
        }
        if (!isIp && labels.size >= 5) { score += 2; findings.add("Unusually deep sub-domain chain (${labels.size} labels)") }
        if (url.length > 90) { score += 1; findings.add("Very long URL (${url.length} chars)") }
        val tld = labels.last()
        if (!isIp && badTlds.contains(tld)) { score += 2; findings.add("Top-level domain .$tld is heavily abused for scams") }
        if (shorteners.contains(host)) { score += 2; findings.add("URL shortener: the real destination is hidden") }
        val port = uri?.port ?: -1
        if (port != -1 && port != 80 && port != 443) { score += 1; findings.add("Non-standard port $port") }

        // 3. Brand impersonation
        val reg = registrable(host)
        val sld = reg.substringBefore('.')
        val tokens = host.split('.', '-').filter { it.isNotEmpty() }.toSet()
        var brandFlag = false
        for ((brand, official) in brands) {
            if (official.contains(reg)) continue
            if (tokens.contains(brand)) {
                score += 5; brandFlag = true
                findings.add("Uses the brand name '$brand' but the domain $reg is not an official $brand domain")
                break
            }
            if (sld.length >= 5 && sld != brand) {
                val dist = lev(sld, brand)
                if (dist in 1..2 && kotlin.math.abs(sld.length - brand.length) <= 2) {
                    score += 5; brandFlag = true
                    findings.add("Domain '$sld' is a near-copy of '$brand' (typosquatting)")
                    break
                }
            }
        }
        val path = (uri?.rawPath ?: "") + (uri?.rawQuery ?: "")
        val kw = keywords.filter { host.contains(it) || path.lowercase().contains(it) }
        if (kw.isNotEmpty()) {
            score += minOf(kw.size, 3)
            findings.add("Pressure/credential keywords: ${kw.take(5).joinToString()}")
        }

        // 4. Optional live page inspection (this contacts the site)
        var checked = false
        if (deep && feedHit == null) {
            try {
                val r = Http.get(url, maxBytes = 300_000, timeoutMs = 10000)
                checked = true
                val finalHost = try { URI(r.finalUrl).host?.lowercase() ?: host } catch (e: Exception) { host }
                if (registrable(finalHost) != reg) {
                    score += 2
                    findings.add("Redirects to a different site: $finalHost")
                }
                val html = r.body
                val lower = html.lowercase()
                val hasPassword = Regex("<input[^>]+type\\s*=\\s*[\"']?password", RegexOption.IGNORE_CASE).containsMatchIn(html)
                if (hasPassword) {
                    findings.add("Page contains a password field")
                    if (!r.finalUrl.startsWith("https://")) { score += 4; findings.add("Password form served over plain http") }
                    for (m in Regex("<form[^>]+action\\s*=\\s*[\"']([^\"']+)[\"']", RegexOption.IGNORE_CASE).findAll(html)) {
                        val act = m.groupValues[1]
                        if (act.startsWith("http")) {
                            val ah = try { URI(act).host?.lowercase() ?: "" } catch (e: Exception) { "" }
                            if (ah.isNotEmpty() && registrable(ah) != registrable(finalHost)) {
                                score += 4
                                findings.add("Login form submits to a different domain: $ah")
                                break
                            }
                        }
                    }
                    val title = Regex("<title[^>]*>(.*?)</title>", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))
                        .find(html)?.groupValues?.get(1)?.lowercase() ?: ""
                    for ((brand, official) in brands) {
                        if (title.contains(brand) && !official.contains(registrable(finalHost))) {
                            score += 4
                            findings.add("Login page claims to be '$brand' but is hosted on ${registrable(finalHost)}")
                            break
                        }
                    }
                }
                val obf = listOf("eval(atob(", "unescape(", "document.write(unescape", "fromcharcode").count { lower.contains(it) }
                if (obf >= 2) { score += 2; findings.add("Obfuscated JavaScript patterns on the page") }
                if (lower.contains("http-equiv=\"refresh\"") || lower.contains("http-equiv='refresh'")) {
                    score += 1; findings.add("Meta-refresh redirect")
                }
            } catch (e: Exception) {
                findings.add("Page could not be fetched (${e.javaClass.simpleName}); result based on URL only")
            }
        }
        if (brandFlag && kw.isNotEmpty()) score += 1

        val sev = when {
            score >= 10 -> Severity.CRITICAL
            score >= 7 -> Severity.HIGH
            score >= 4 -> Severity.MEDIUM
            score >= 2 -> Severity.LOW
            else -> Severity.INFO
        }
        if (findings.isEmpty()) findings.add("No phishing indicators found by the checks that ran")
        val v = UrlVerdict(url.take(300), host, score, sev, findings, feedHit, checked)
        if (sev >= Severity.MEDIUM) {
            ServiceLocator.logger.log(
                "PHISHING DEFENSE", "URL_VERDICT", sev, "${v.label()}: $host",
                "URL ${url.take(200)} scored $score. " + findings.take(4).joinToString("; "),
                domain = host
            )
        }
        return v
    }
}

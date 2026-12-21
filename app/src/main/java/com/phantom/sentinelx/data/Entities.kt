package com.phantom.sentinelx.data

import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

object Severity {
    const val INFO = 0
    const val LOW = 1
    const val MEDIUM = 2
    const val HIGH = 3
    const val CRITICAL = 4

    fun name(s: Int): String = when (s) {
        INFO -> "INFO"
        LOW -> "LOW"
        MEDIUM -> "MEDIUM"
        HIGH -> "HIGH"
        else -> "CRITICAL"
    }
}

/** A security event. The free-text [detailEnc] is AES-256-GCM encrypted with an Android Keystore key. */
@Entity(
    tableName = "events",
    indices = [Index("ts"), Index("severity")]
)
data class SecurityEvent(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val ts: Long,
    val module: String,
    val type: String,
    val severity: Int,
    val title: String,
    val detailEnc: String,
    val ip: String? = null,
    val domain: String? = null,
    val pkg: String? = null
)

/** Decrypted view used by UI / export. */
data class EventView(
    val id: Long,
    val ts: Long,
    val module: String,
    val type: String,
    val severity: Int,
    val title: String,
    val detail: String,
    val ip: String?,
    val domain: String?,
    val pkg: String?
)

@Entity(
    tableName = "dns_log",
    indices = [Index("ts"), Index("domain")]
)
data class DnsRecord(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val ts: Long,
    val domain: String,
    val qtype: Int,
    val blocked: Boolean,
    val reason: String?,
    val rcode: Int,
    val answers: String?,
    val pkg: String?
)

@Entity(
    tableName = "ip_records",
    indices = [Index(value = ["ip"], unique = true), Index("lastSeen")]
)
data class IpRecord(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val ip: String,
    val firstSeen: Long,
    val lastSeen: Long,
    val hits: Int,
    val domain: String?,
    val port: Int?,
    val protocol: String?,
    val source: String,
    val asn: String? = null,
    val org: String? = null,
    val country: String? = null,
    val city: String? = null,
    val reputation: String? = null,
    val blocklisted: Boolean = false,
    val lookupTs: Long = 0
)

@Entity(tableName = "file_reports", indices = [Index("ts")])
data class FileReport(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    val ts: Long,
    val name: String,
    val size: Long,
    val sha256: String,
    val md5: String,
    val sha1: String,
    val kind: String,
    val severity: Int,
    val score: Int,
    val reportEnc: String
)

@Entity(
    tableName = "blocklist",
    primaryKeys = ["value", "type"],
    indices = [Index("type"), Index("source")]
)
data class BlockEntry(
    val value: String,
    val type: String, // "domain" | "ip" | "url"
    val source: String,
    val addedTs: Long
)

object BlockType {
    const val DOMAIN = "domain"
    const val IP = "ip"
    const val URL = "url"
}

package com.phantom.sentinelx.firewall

import java.net.InetAddress

/** Parsed IPv4/UDP datagram read from the TUN interface. */
class Ipv4Udp(
    val srcIp: ByteArray,
    val dstIp: ByteArray,
    val srcPort: Int,
    val dstPort: Int,
    val payload: ByteArray
)

class Ipv4Info(val protocol: Int, val dstIp: ByteArray, val dstPort: Int)

private fun u16(b: ByteArray, off: Int): Int =
    ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

object PacketUtil {

    /** Returns UDP details or null if the packet is not an un-fragmented IPv4 UDP datagram. */
    fun parseUdp(p: ByteArray, len: Int): Ipv4Udp? {
        if (len < 28) return null
        if (((p[0].toInt() ushr 4) and 0xF) != 4) return null
        val ihl = (p[0].toInt() and 0xF) * 4
        if (ihl < 20 || len < ihl + 8) return null
        if ((p[9].toInt() and 0xFF) != 17) return null
        if ((u16(p, 6) and 0x3FFF) != 0) return null // fragmented
        val total = minOf(u16(p, 2), len)
        val udpLen = u16(p, ihl + 4)
        val end = minOf(ihl + udpLen, total)
        if (end < ihl + 8) return null
        return Ipv4Udp(
            srcIp = p.copyOfRange(12, 16),
            dstIp = p.copyOfRange(16, 20),
            srcPort = u16(p, ihl),
            dstPort = u16(p, ihl + 2),
            payload = p.copyOfRange(ihl + 8, end)
        )
    }

    /** Light-weight header info (IPv4 only) used to log traffic dropped by lockdown / app block. */
    fun parseInfo(p: ByteArray, len: Int): Ipv4Info? {
        if (len < 20) return null
        if (((p[0].toInt() ushr 4) and 0xF) != 4) return null
        val ihl = (p[0].toInt() and 0xF) * 4
        if (ihl < 20 || len < ihl) return null
        val proto = p[9].toInt() and 0xFF
        var port = 0
        if ((proto == 6 || proto == 17) && len >= ihl + 4) port = u16(p, ihl + 2)
        return Ipv4Info(proto, p.copyOfRange(16, 20), port)
    }

    /** Builds an IPv4/UDP packet that answers [req] (addresses and ports swapped). */
    fun buildUdpReply(req: Ipv4Udp, payload: ByteArray): ByteArray {
        val total = 20 + 8 + payload.size
        val out = ByteArray(total)
        out[0] = 0x45
        out[2] = (total shr 8).toByte()
        out[3] = total.toByte()
        out[6] = 0x40 // DF
        out[8] = 64 // TTL
        out[9] = 17 // UDP
        System.arraycopy(req.dstIp, 0, out, 12, 4)
        System.arraycopy(req.srcIp, 0, out, 16, 4)
        val sum = checksum(out, 0, 20)
        out[10] = (sum shr 8).toByte()
        out[11] = sum.toByte()
        out[20] = (req.dstPort shr 8).toByte()
        out[21] = req.dstPort.toByte()
        out[22] = (req.srcPort shr 8).toByte()
        out[23] = req.srcPort.toByte()
        val udpLen = 8 + payload.size
        out[24] = (udpLen shr 8).toByte()
        out[25] = udpLen.toByte()
        // UDP checksum 0 = "not computed", valid for IPv4.
        System.arraycopy(payload, 0, out, 28, payload.size)
        return out
    }

    fun checksum(b: ByteArray, off: Int, len: Int): Int {
        var sum = 0L
        var i = off
        val end = off + len
        while (i + 1 < end) {
            sum += u16(b, i)
            i += 2
        }
        if (i < end) sum += (b[i].toInt() and 0xFF) shl 8
        while ((sum shr 16) != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        return (sum.inv() and 0xFFFF).toInt()
    }

    fun ipToString(b: ByteArray): String = try {
        InetAddress.getByAddress(b).hostAddress ?: ""
    } catch (e: Exception) {
        ""
    }
}

class DnsQuery(val id: Int, val name: String, val qtype: Int, val raw: ByteArray, val questionEnd: Int)

class DnsAnswer(val rcode: Int, val ips: List<String>)

object Dns {

    fun parseQuery(d: ByteArray): DnsQuery? {
        if (d.size < 12) return null
        val flags = u16(d, 2)
        if ((flags and 0x8000) != 0) return null // a response, not a query
        if (u16(d, 4) < 1) return null
        var pos = 12
        val sb = StringBuilder()
        while (true) {
            if (pos >= d.size) return null
            val l = d[pos].toInt() and 0xFF
            if (l == 0) {
                pos++
                break
            }
            if ((l and 0xC0) != 0) return null
            if (pos + 1 + l > d.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            for (i in 0 until l) sb.append((d[pos + 1 + i].toInt() and 0xFF).toChar())
            pos += 1 + l
        }
        if (pos + 4 > d.size) return null
        val qtype = u16(d, pos)
        pos += 4
        return DnsQuery(u16(d, 0), sb.toString().lowercase(), qtype, d, pos)
    }

    /** NXDOMAIN response (RCODE 3) echoing the question. */
    fun buildNxdomain(q: DnsQuery): ByteArray {
        val out = ByteArray(q.questionEnd)
        System.arraycopy(q.raw, 0, out, 0, q.questionEnd)
        out[2] = 0x81.toByte() // QR=1, RD=1
        out[3] = 0x83.toByte() // RA=1, RCODE=3
        out[4] = 0
        out[5] = 1 // QDCOUNT=1
        for (i in 6..11) out[i] = 0 // AN/NS/AR = 0
        return out
    }

    private fun skipName(d: ByteArray, start: Int): Int {
        var pos = start
        while (pos < d.size) {
            val l = d[pos].toInt() and 0xFF
            if (l == 0) return pos + 1
            if ((l and 0xC0) == 0xC0) return pos + 2
            pos += 1 + l
        }
        return d.size
    }

    fun parseResponse(d: ByteArray): DnsAnswer? {
        if (d.size < 12) return null
        val rcode = d[3].toInt() and 0x0F
        val qd = u16(d, 4)
        val an = u16(d, 6)
        var pos = 12
        repeat(qd) {
            pos = skipName(d, pos) + 4
            if (pos > d.size) return DnsAnswer(rcode, emptyList())
        }
        val ips = ArrayList<String>()
        repeat(an) {
            if (pos >= d.size) return DnsAnswer(rcode, ips)
            pos = skipName(d, pos)
            if (pos + 10 > d.size) return DnsAnswer(rcode, ips)
            val type = u16(d, pos)
            val rdLen = u16(d, pos + 8)
            pos += 10
            if (pos + rdLen > d.size) return DnsAnswer(rcode, ips)
            if (type == 1 && rdLen == 4) {
                ips.add(PacketUtil.ipToString(d.copyOfRange(pos, pos + 4)))
            } else if (type == 28 && rdLen == 16) {
                ips.add(PacketUtil.ipToString(d.copyOfRange(pos, pos + 16)))
            }
            pos += rdLen
        }
        return DnsAnswer(rcode, ips)
    }

    fun typeName(t: Int): String = when (t) {
        1 -> "A"
        28 -> "AAAA"
        5 -> "CNAME"
        15 -> "MX"
        16 -> "TXT"
        12 -> "PTR"
        33 -> "SRV"
        65 -> "HTTPS"
        else -> "TYPE$t"
    }
}

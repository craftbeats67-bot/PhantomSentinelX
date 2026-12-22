#!/usr/bin/env python3
"""
Phantom Sentinel X - optional offline analyzer.

Reads a JSON report exported from the app (Digital Forensics > EXPORT JSON) and prints a
Markdown summary: severity/module counts, blocked domains per app, beacon-like DNS patterns
and DGA-like bursts. Pure standard library, nothing is uploaded anywhere.

Usage:  python3 offline_analyzer.py report.json [-o summary.md]
"""
import argparse
import json
import math
import statistics
import sys
from collections import Counter, defaultdict


def entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def sld(domain: str) -> str:
    parts = domain.split(".")
    return parts[-2] if len(parts) >= 2 else domain


def beacons(dns):
    groups = defaultdict(list)
    for d in dns:
        if not d.get("blocked") and d.get("pkg") and d.get("rcode", 0) == 0:
            groups[(d["pkg"], d["domain"])].append(d["ts"])
    out = []
    for (pkg, dom), ts in groups.items():
        ts.sort()
        if len(ts) < 8:
            continue
        gaps = [(b - a) / 1000.0 for a, b in zip(ts, ts[1:]) if b - a > 1000]
        if len(gaps) < 6:
            continue
        mean = statistics.mean(gaps)
        sd = statistics.pstdev(gaps)
        if 15 <= mean <= 1800 and sd / mean < 0.15:
            out.append((pkg, dom, len(ts), mean))
    return out


def dga_bursts(dns):
    by_pkg = defaultdict(list)
    for d in dns:
        if not d.get("blocked") and d.get("rcode") == 3 and d.get("pkg"):
            by_pkg[d["pkg"]].append(d)
    out = []
    for pkg, lst in by_pkg.items():
        lst.sort(key=lambda d: d["ts"])
        i = 0
        worst = 0
        sample = []
        for j in range(len(lst)):
            while lst[j]["ts"] - lst[i]["ts"] > 600_000:
                i += 1
            seen = {}
            for d in lst[i:j + 1]:
                seen[d["domain"]] = d
            win = list(seen.values())
            rnd = sum(1 for d in win if entropy(sld(d["domain"])) > 3.0 and len(sld(d["domain"])) >= 8)
            if len(win) >= 15 and rnd >= len(win) // 2 and len(win) > worst:
                worst = len(win)
                sample = [d["domain"] for d in win[:3]]
        if worst:
            out.append((pkg, worst, sample))
    return out


def build_report(data):
    ev = data.get("events", [])
    dns = data.get("dns", [])
    ips = data.get("ips", [])
    files = data.get("files", [])
    meta = data.get("meta", {})
    L = []
    L.append("# Phantom Sentinel X - offline analysis")
    L.append(f"Report generated: {meta.get('generated', 'unknown')}  ")
    L.append(f"Device: {meta.get('device', 'unknown')}  ")
    L.append(f"Records: {len(ev)} events, {len(dns)} DNS lookups, {len(ips)} IPs, {len(files)} files")
    L.append("")
    L.append("## Events by severity")
    sev = Counter(e.get("severityName", "?") for e in ev)
    for k in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        L.append(f"- {k}: {sev.get(k, 0)}")
    L.append("")
    L.append("## Events by module")
    for k, v in Counter(e.get("module", "?") for e in ev).most_common():
        L.append(f"- {k}: {v}")
    L.append("")
    L.append("## Blocked DNS lookups by app")
    blocked = [d for d in dns if d.get("blocked")]
    if not blocked:
        L.append("- none")
    per = defaultdict(Counter)
    for d in blocked:
        per[d.get("pkg") or "unattributed"][d["domain"]] += 1
    for pkg, c in sorted(per.items(), key=lambda kv: -sum(kv[1].values())):
        L.append(f"- {pkg}: {sum(c.values())} blocked ({', '.join(f'{d} x{n}' for d, n in c.most_common(3))})")
    L.append("")
    L.append("## Beacon-like lookups (regular interval, 8+ hits)")
    b = beacons(dns)
    if not b:
        L.append("- none")
    for pkg, dom, n, mean in b:
        L.append(f"- {pkg} -> {dom}: {n} lookups every ~{mean:.0f}s")
    L.append("")
    L.append("## DGA-like bursts (15+ distinct random-looking NXDOMAIN in 10 min)")
    g = dga_bursts(dns)
    if not g:
        L.append("- none")
    for pkg, n, sample in g:
        L.append(f"- {pkg}: {n} domains, e.g. {', '.join(sample)}")
    L.append("")
    L.append("## Blocklisted IPs seen")
    bl = [i for i in ips if i.get("blocklisted")]
    if not bl:
        L.append("- none")
    for i in bl:
        L.append(f"- {i['ip']} ({i.get('domain') or 'no domain'}) hits={i.get('hits')}")
    L.append("")
    L.append("## High-severity timeline")
    hi = [e for e in ev if e.get("severity", 0) >= 3]
    if not hi:
        L.append("- none")
    for e in sorted(hi, key=lambda e: e["ts"]):
        L.append(f"- {e.get('time')} [{e.get('severityName')}] {e.get('title')}")
    L.append("")
    L.append("_An IP address is not a verified identity of any person._")
    return "\n".join(L)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("report")
    ap.add_argument("-o", "--output")
    a = ap.parse_args()
    with open(a.report, encoding="utf-8") as f:
        data = json.load(f)
    text = build_report(data)
    if a.output:
        with open(a.output, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())

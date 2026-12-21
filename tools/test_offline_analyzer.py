"""Self-test: builds a synthetic export in the app's JSON schema and checks the detections."""
import json, random, subprocess, sys, tempfile, os

random.seed(1)
base = 1_700_000_000_000
dns = []
# beacon: every 60s +-1s from a sideloaded app
for i in range(12):
    dns.append({"ts": base + i * 60_000 + random.randint(-1000, 1000), "domain": "c2.example.net", "qtype": 1,
                "blocked": False, "reason": None, "rcode": 0, "answers": "203.0.113.5", "pkg": "com.bad.app"})
# DGA burst: 20 random NXDOMAIN within 5 minutes
letters = "abcdefghijklmnopqrstuvwxyz0123456789"
for i in range(20):
    name = "".join(random.choice(letters) for _ in range(14)) + ".com"
    dns.append({"ts": base + i * 10_000, "domain": name, "qtype": 1, "blocked": False, "reason": None,
                "rcode": 3, "answers": None, "pkg": "com.dga.app"})
# blocked lookups
for i in range(3):
    dns.append({"ts": base + i, "domain": "malware.test", "qtype": 1, "blocked": True,
                "reason": "blocklist:urlhaus", "rcode": 3, "answers": None, "pkg": "com.bad.app"})
# normal irregular traffic must NOT be flagged
t = base
for i in range(12):
    t += random.randint(5_000, 400_000)
    dns.append({"ts": t, "domain": "news.example.org", "qtype": 1, "blocked": False, "reason": None,
                "rcode": 0, "answers": "198.51.100.1", "pkg": "com.good.app"})
data = {"meta": {"generated": "t", "device": "test"},
        "events": [{"ts": base, "time": "t", "module": "FIREWALL", "severity": 3, "severityName": "HIGH", "title": "Blocked: malware.test"}],
        "dns": dns, "ips": [{"ip": "203.0.113.5", "hits": 12, "domain": "c2.example.net", "blocklisted": True}], "files": []}

with tempfile.TemporaryDirectory() as d:
    p = os.path.join(d, "r.json")
    json.dump(data, open(p, "w"))
    out = subprocess.run([sys.executable, os.path.join(os.path.dirname(__file__), "offline_analyzer.py"), p],
                         capture_output=True, text=True, check=True).stdout
print(out)
assert "com.bad.app -> c2.example.net" in out, "beacon not detected"
assert "com.good.app" not in out.split("## Beacon")[1].split("## DGA")[0], "false positive on irregular traffic"
assert "com.dga.app: 20 domains" in out, "DGA burst not detected"
assert "com.bad.app: 3 blocked" in out
assert "203.0.113.5" in out.split("## Blocklisted IPs seen")[1]
print("ALL TESTS PASSED")

"""Measure encodings and compressors for a NordVPN server-list cache."""
import gzip, json, lzma, sys, collections
from compression import zstd  # Python 3.14+

raw = open(sys.argv[1], "rb").read()
servers = json.loads(raw)
print("servers:", len(servers), "| top-level keys:", sorted(servers[0].keys()))

def wg_key(s):
    for t in s.get("technologies", []):
        if t["identifier"] == "wireguard_udp":
            for m in t.get("metadata", []):
                if m["name"] == "public_key": return m["value"]
    return None

GROUP_SKIP = {"europe", "the_americas", "asia_pacific", "africa_the_middle_east_and_india"}
rows = []
for s in servers:
    loc = (s.get("locations") or [{}])[0]; c = loc.get("country", {})
    rows.append({
        "h": s["hostname"].removesuffix(".nordvpn.com"),
        "ip": s["station"],
        "k": wg_key(s),
        "cc": c.get("code"), "city": c.get("city", {}).get("dns_name"),
        "g": sorted(g["identifier"].removeprefix("legacy_") for g in s.get("groups", []) if g["identifier"] not in GROUP_SKIP),
        "t": sorted(t["identifier"] for t in s.get("technologies", []) if t["identifier"] in ("wireguard_udp", "nordwhisper", "nordwhisper_udp", "openvpn_tcp")),
    })
keys = collections.Counter(r["k"] for r in rows if r["k"])
print("wireguard-capable:", sum(keys.values()), "| distinct public keys:", len(keys), "| servers sharing the most common key:", keys.most_common(1)[0][1])
print("distinct IPs:", len({r["ip"] for r in rows}), "| status values:", dict(collections.Counter(s.get("status") for s in servers)))

minimal_json = json.dumps(rows, separators=(",", ":")).encode()
jsonl = ("\n".join(json.dumps(r, separators=(",", ":")) for r in rows) + "\n").encode()
# columnar: one array per field, rows sorted so similar values sit together
rows_sorted = sorted(rows, key=lambda r: (r["cc"] or "", r["city"] or "", r["h"]))
columnar = json.dumps({k: [r[k] for r in rows_sorted] for k in rows[0]}, separators=(",", ":")).encode()

def sizes(label, b):
    print("  %-34s raw=%9d  gzip-9=%8d  zstd-19=%8d  xz=%8d" % (
        label, len(b), len(gzip.compress(b, 9)), len(zstd.compress(b, level=19)), len(lzma.compress(b, preset=9))))
print("\nSIZES (bytes)")
sizes("API response as fetched", raw)
sizes("minimal fields, one JSON array", minimal_json)
sizes("minimal fields, JSONL", jsonl)
sizes("minimal fields, columnar JSON", columnar)
print("\nsample JSONL line:", jsonl.split(b"\n")[0].decode())

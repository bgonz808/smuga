"""Check that zstd frames can be appended like gzip members, and what small appends cost."""
import gzip, json, sys
from compression import zstd

rows = []
servers = json.load(open(sys.argv[1], encoding="utf-8"))
for i, s in enumerate(servers[:2000]):
    # an observation record of the kind a rolling history would hold
    rows.append(json.dumps({"ts": 1795000000 + i * 37, "ev": "seen" if i % 9 else "gone",
                            "h": s["hostname"].removesuffix(".nordvpn.com"), "ip": s["station"], "load": s["load"]},
                           separators=(",", ":")) + "\n")
blob = "".join(rows).encode()

# 1. concatenated frames decode as one stream?
a, b = zstd.compress(rows[0].encode()), zstd.compress(rows[1].encode())
print("zstd concatenated frames decode as one stream:", zstd.decompress(a + b) == (rows[0] + rows[1]).encode())
print("gzip concatenated members decode as one stream:", gzip.decompress(gzip.compress(rows[0].encode()) + gzip.compress(rows[1].encode())) == (rows[0] + rows[1]).encode())

# 2. cost of appending in different batch sizes
def framed(batch, **kw):
    return sum(len(zstd.compress("".join(rows[i:i + batch]).encode(), **kw)) for i in range(0, len(rows), batch))
print("\n2000 observation records, %d bytes raw" % len(blob))
print("  one frame for all (rewrite on every change): %7d" % len(zstd.compress(blob, level=19)))
for batch in (1, 10, 100, 500):
    print("  one frame per %3d records (true append):      %7d" % (batch, framed(batch, level=19)))

# 3. a trained dictionary rescues tiny frames
d = zstd.train_dict([r.encode() for r in rows[:1000]], 16 * 1024)
dict_size = len(d.dict_content)
per1 = sum(len(zstd.compress(r.encode(), level=19, zstd_dict=d)) for r in rows[1000:])
plain1 = sum(len(zstd.compress(r.encode(), level=19)) for r in rows[1000:])
raw1 = sum(len(r) for r in rows[1000:])
print("\nlast 1000 records, one frame each: raw=%d  plain zstd=%d  with %d-byte trained dictionary=%d" % (raw1, plain1, dict_size, per1))
print("empty-frame overhead bytes:", len(zstd.compress(b"")))

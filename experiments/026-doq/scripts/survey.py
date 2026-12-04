"""Which public resolvers answer over DoQ, DoH/2 and DoH/3, from here.
Each is asked one name (www.ietf.org, A) through `resolvelab` with
RESOLVELAB_CUSTOM: DoQ by `ask custom-doq`; DoH by a short `serve`,
whose counters say which version of HTTP Windows used (HTTP/2 offered
alone, then HTTP/2 and 3 offered). Standard library only.

python -I -B scripts/survey.py <resolvelab.exe> <svcb json from svcb_probe.py> [--out results.json]
"""

import json
import os
import random
import re
import socket
import struct
import subprocess
import sys
import time

# Paths where the RFC 8484 default (/dns-query) is not the one used.
PATHS = {"doh.applied-privacy.net": "/query", "freedns.controld.com": "/p0", "dns.controld.com": "/p0"}


def question(name: str) -> bytes:
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return struct.pack(">HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">HH", 1, 1)


def doq(exe: str, host: str, address: str) -> str:
    r = subprocess.run([exe, "ask", "custom-doq", "www.ietf.org", "A"], capture_output=True, text=True, timeout=60, env={**os.environ, "RESOLVELAB_CUSTOM": f"{host},{address}"})
    m = re.search(r"first: \w+, (\w+), ([\d.]+ \w+)", r.stdout)
    return f"{m.group(1)} {m.group(2)}" if m else "error: " + (r.stderr.strip().splitlines() or ["?"])[-1][:60]


def doh(exe: str, host: str, address: str, path: str, h3: bool) -> str:
    port = random.randrange(54100, 54900)
    env = {**os.environ, "RESOLVELAB_CUSTOM": f"{host},{address},{path}"}
    if h3:
        env["RESOLVELAB_HTTP3"] = "1"
    p = subprocess.Popen([exe, "serve", f"127.0.0.1:{port}", "4", "custom"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, env=env)
    time.sleep(1)
    began = time.perf_counter()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(4)
        s.sendto(question("www.ietf.org"), ("127.0.0.1", port))
        try:
            m, _ = s.recvfrom(65535)
            code = {0: "Found", 2: "Failed", 3: "NoSuchName"}.get(m[3] & 15, f"rcode {m[3] & 15}")
        except TimeoutError:
            code = "no reply"
    took = (time.perf_counter() - began) * 1000
    out, _ = p.communicate(timeout=30)
    v = re.search(r"replies by HTTP version: 1\.1 (\d+), 2 (\d+), 3 (\d+)", out)
    by = ""
    if v:
        by = " by " + "/".join(n for n, c in zip(("HTTP/1.1", "HTTP/2", "HTTP/3"), v.groups()) if int(c)) if any(int(c) for c in v.groups()) else " (no replies)"
    return f"{code} {took:.0f} ms{by}"


def main() -> None:
    exe, svcb = sys.argv[1], json.load(open(sys.argv[2], encoding="utf-8"))
    out_path = sys.argv[sys.argv.index("--out") + 1] if "--out" in sys.argv else None
    rows = {}
    for name, found in svcb.items():
        addresses = [r["a"] for r in found["A"][1] if "a" in r]
        if not addresses:
            print(f"{name:32} no address")
            continue
        address, path = addresses[0], PATHS.get(name, "/dns-query")
        row = {"address": address, "path": path, "DoQ": doq(exe, name, address), "DoH/2": doh(exe, name, address, path, False), "DoH/3 offered": doh(exe, name, address, path, True)}
        rows[name] = row
        print(f"{name:32} DoQ: {row['DoQ']:22} | HTTP/2 alone: {row['DoH/2']:30} | HTTP/3 offered: {row['DoH/3 offered']}", flush=True)
    if out_path:
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(rows, f, indent=1)


if __name__ == "__main__":
    main()

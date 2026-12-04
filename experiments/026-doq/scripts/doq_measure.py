"""DoQ against DoH/2, both to Quad9: a new process's first question, a
question after quiet spells, forty new names at once, and memory.
Standard library only; it talks only to the program, on loopback.

python -I -B scripts/doq_measure.py <resolvelab.exe> <023's scripts/burst.py>
(Windows paths: `cygpath -w` them from Git Bash.)
"""

import random
import re
import socket
import struct
import subprocess
import sys
import time

EXE, BURST = sys.argv[1], sys.argv[2]
NAMES = [f"{w}.{d}" for d in ("wikipedia.org", "mozilla.org", "python.org", "rust-lang.org", "gnu.org", "kernel.org", "apache.org", "debian.org", "w3.org", "ietf.org") for w in ("www",)]
NAMES += ["example.com", "example.net", "iana.org", "icann.org", "nlnetlabs.nl", "isc.org", "cloudflare.com", "quad9.net", "github.com", "gitlab.com", "fsf.org", "eff.org", "torproject.org", "archlinux.org", "ubuntu.com", "fedoraproject.org", "opensuse.org", "freebsd.org", "openbsd.org", "netbsd.org"]


def cold(word: str, name: str) -> float:
    out = subprocess.run([EXE, "ask", word, name, "A"], capture_output=True, text=True, timeout=60).stdout
    m = re.search(r"first: \w+, (\w+), ([\d.]+) (ms|s|us)", out)
    if not m:
        return float("nan")
    v = float(m.group(2)) * {"ms": 1, "s": 1000, "us": 0.001}[m.group(3)]
    return v if m.group(1) == "Found" else -v


def ask(port: int, name: str) -> float:
    q = struct.pack(">HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0) + b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">HH", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(8)
        began = time.perf_counter()
        s.sendto(q, ("127.0.0.1", port))
        try:
            m, _ = s.recvfrom(65535)
        except TimeoutError:
            return float("nan")
    ms = (time.perf_counter() - began) * 1000
    return ms if (m[3] & 15) == 0 else -ms


def private_mb(pid: int) -> str:
    out = subprocess.run(["powershell", "-NoProfile", "-Command", f"(Get-Process -Id {pid}).PrivateMemorySize64/1MB"], capture_output=True, text=True).stdout.strip()
    return f"{float(out):.1f} MB" if out else "?"


print("== cold start: a new process, one question (ms; negative: not found)")
names = iter(NAMES)
for word in ("quad9", "quad9-doq", "adguard-doq"):
    print(f"  {word:12}", [round(cold(word, n), 1) for n in [next(names) for _ in range(3)]] + [round(cold(word, "example.com"), 1) for _ in range(2)])

print("== one process each, asked at chosen moments (ms)")
serves = {"doh2": (53541, "quad9"), "doq": (53542, "quad9-doq")}
procs = {k: subprocess.Popen([EXE, "serve", f"127.0.0.1:{p}", "330", w], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) for k, (p, w) in serves.items()}
time.sleep(2)
plan = [(0, "opening"), (5, "warm"), (45, "after 40 s quiet"), (195, "after 150 s quiet"), (200, "warm again")]
began = time.time()
pool = [n for n in NAMES if n not in ("example.com",)]
random.shuffle(pool)
for at, what in plan:
    time.sleep(max(0, at - (time.time() - began)))
    name = pool.pop()
    print(f"  {what:20} {name:22}", {k: round(ask(p, name), 1) for k, (p, _) in serves.items()}, flush=True)
for k, (p, _) in serves.items():
    out = subprocess.run([sys.executable, "-I", "-B", BURST, str(p)], capture_output=True, text=True).stdout
    first = [l.strip() for l in out.splitlines() if "40 at once" in l][:1]
    print(f"  burst {k:5} {first[0][:120] if first else out[-200:]}")
    print(f"  {k}: private memory after the burst {private_mb(procs[k].pid)}")
for p in procs.values():
    p.kill()

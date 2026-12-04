"""HTTP/3 kept off the hot path (RESOLVELAB_HTTP3=promote), against
WinHTTP's own way (RESOLVELAB_HTTP3=1) and HTTP/2 alone. One question a
second (or as given), each timed here; which version answered and every
change of mind read from the program's trace. Standard library only.

python -I -B scripts/promote_test.py <resolvelab.exe>

Scenarios, all with one resolver:
  quad9       Quad9 directly (it has HTTP/3)
  opendns     OpenDNS directly (it has not)
  blocked     Quad9 through a relay on this computer that drops all UDP
  midway      Quad9 through that relay: UDP open, dropped from 15 s to
              45 s, open again after (HTTP/3 tried again a minute after
              it was set aside)
"""

import os
import pathlib
import random
import re
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

EXE = sys.argv[1]
HERE = pathlib.Path(__file__).resolve().parent
ZONES = ["example.com", "example.org", "example.net", "ietf.org", "iana.org", "isc.org"]


def question(name: str) -> bytes:
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return struct.pack(">HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">HH", 1, 1)


def ask(port: int) -> tuple:
    name = "q" + "".join(random.choices("abcdefghijklmnopqrstuvwxyz", k=10)) + "." + random.choice(ZONES)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(15)
        began = time.perf_counter()
        s.sendto(question(name), ("127.0.0.1", port))
        try:
            m, _ = s.recvfrom(65535)
            return (time.perf_counter() - began) * 1000, (m[3] & 15) == 2
        except TimeoutError:
            return 15000.0, True


def run(label: str, mode: str, word: str, env: dict, seconds: int, every: float, drop_window=None) -> None:
    port = random.randrange(55000, 55900)
    full = {**os.environ, "RESOLVELAB_TRACE": "1", **env}
    if mode == "h2":
        full.pop("RESOLVELAB_HTTP3", None)
    else:
        full["RESOLVELAB_HTTP3"] = mode
    err = tempfile.NamedTemporaryFile("w+", delete=False, suffix=".err")
    p = subprocess.Popen([EXE, "serve", f"127.0.0.1:{port}", str(seconds + 20), word], stdout=subprocess.DEVNULL, stderr=err, env=full)
    time.sleep(1.5)
    began, rows, drop = time.time(), [], env.get("_DROP")
    while time.time() - began < seconds:
        t = time.time() - began
        if drop and drop_window:
            want = drop_window[0] <= t < drop_window[1]
            if want and not os.path.exists(drop):
                open(drop, "w").close()
            elif not want and os.path.exists(drop):
                os.remove(drop)
        rows.append((t,) + ask(port))
        time.sleep(max(0, every - (time.time() - began - t)))
    if drop and os.path.exists(drop):
        os.remove(drop)
    p.kill()
    p.wait()
    err.seek(0)
    trace = err.read()
    err.close()
    os.unlink(err.name)
    by = re.findall(r"answered by HTTP/([\d.]+)", trace)
    changes = [l.split(": ", 1)[1] for l in trace.splitlines() if "HTTP/3 answered in the background" in l or "HTTP/2 until it is tried again" in l]
    t = sorted(r[1] for r in rows)
    slow = [(round(r[0]), round(r[1])) for r in rows if r[1] > 300]
    print(f"== {label} ({mode})", flush=True)
    print(f"   {len(rows)} questions: middle {t[len(t) // 2]:.0f} ms, slowest {t[-1]:.0f} ms, failed {sum(1 for r in rows if r[2])}; "
          f"answered by HTTP/2 {by.count('2')}, HTTP/3 {by.count('3')}")
    if slow:
        print(f"   slower than 300 ms (second, ms): {slow[:12]}{' ...' if len(slow) > 12 else ''}")
    for c in changes:
        print(f"   {c}")


def main() -> None:
    drop = str(pathlib.Path(tempfile.gettempdir()) / f"smuga-drop-udp-{os.getpid()}")
    relay = subprocess.Popen([sys.executable, "-I", "-B", str(HERE / "wsl_relay.py"), "9.9.9.9", "443", "443", drop], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.5)
    via = {"RESOLVELAB_VIA": "127.0.0.1", "_DROP": drop}
    opendns = {"RESOLVELAB_CUSTOM": "doh.opendns.com,146.112.41.2"}
    try:
        for mode in ("promote", "1", "h2"):
            run("quad9", mode, "quad9", {}, 15, 0.5)
        for mode in ("promote", "1", "h2"):
            run("opendns", mode, "custom", opendns, 15 if mode != "1" else 25, 0.5)
        open(drop, "w").close()
        for mode in ("promote", "1"):
            run("blocked", mode, "quad9", via, 15 if mode != "1" else 25, 0.5, drop_window=(0, 10_000))
        run("midway", "promote", "quad9", via, 100, 1.0, drop_window=(15, 45))
    finally:
        if os.path.exists(drop):
            os.remove(drop)
        relay.kill()


if __name__ == "__main__":
    main()

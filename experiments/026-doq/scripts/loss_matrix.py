"""The DoQ lab's loss test: DoH over HTTP/2, DoH over HTTP/3 (both Windows'
own WinHTTP) and DoQ (hickory, quinn), each through relays in WSL to one
resolver, with netem adding delay and loss on the relays' far side.
Standard library only. Needs WSL (Ubuntu-24.04, mirrored networking) and
runs the relays and netem there as root; netem is cleared at the end
whatever happens.

python -I -B scripts/loss_matrix.py <resolvelab.exe> [--loss 0,1,3,5]
       [--delay 25] [--rounds 2] [--bursts 4] [--seq 20] [--out results.json]

One resolver per transport (Quad9), so that the asking of two resolvers
does not hide a stalled connection. A question is "failed" if the answer
is SERVFAIL (the resolver's own wait of 2 s ran out) or nothing came
within 8 s.
"""

import argparse
import collections
import json
import os
import pathlib
import random
import socket
import statistics
import string
import struct
import subprocess
import threading
import time

DISTRO = "Ubuntu-24.04"
RESOLVER = "9.9.9.9"
ZONES = ["example.com", "example.org", "example.net", "ietf.org", "iana.org", "isc.org", "nlnetlabs.nl"]
TRANSPORTS = {
    "DoH/2": ({}, "quad9"),
    "DoH/3": ({"RESOLVELAB_HTTP3": "1"}, "quad9"),
    "DoQ": ({}, "quad9-doq"),
}
HERE = pathlib.Path(__file__).resolve().parent


def wsl_path(p: pathlib.Path) -> str:
    return subprocess.run(["wsl.exe", "-d", DISTRO, "-e", "wslpath", "-a", str(p).replace("\\", "/")], capture_output=True, text=True, check=True).stdout.strip()


def as_root(*args: str) -> str:
    r = subprocess.run(["wsl.exe", "-d", DISTRO, "-u", "root", "-e", *args], capture_output=True, text=True)
    return (r.stdout + r.stderr).replace("\0", "").strip()


def question(name: str) -> bytes:
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return struct.pack(">HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">HH", 1, 1)


def new_name() -> str:
    return "q" + "".join(random.choices(string.ascii_lowercase, k=10)) + "." + random.choice(ZONES)


def ask(port: int, name: str, out: list) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(8)
        began = time.perf_counter()
        s.sendto(question(name), ("127.0.0.1", port))
        try:
            m, _ = s.recvfrom(65535)
            out.append((time.perf_counter() - began, (m[3] & 15) == 2))
        except TimeoutError:
            out.append((8.0, True))


def burst(port: int, n: int) -> list:
    out: list = []
    threads = [threading.Thread(target=ask, args=(port, new_name(), out)) for _ in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return out


def summary(rows: list) -> str:
    if not rows:
        return "-"
    t = sorted(r[0] * 1000 for r in rows)
    failed = sum(1 for r in rows if r[1])
    p90 = t[min(len(t) - 1, int(len(t) * 0.9))]
    return f"middle {statistics.median(t):5.0f}  9 in 10 {p90:5.0f}  most {t[-1]:5.0f} ms  over 1 s {sum(1 for x in t if x > 1000):3}  failed {failed:2} of {len(t)}"


def main() -> None:
    a = argparse.ArgumentParser()
    a.add_argument("exe")
    a.add_argument("--loss", default="0,1,3,5")
    a.add_argument("--delay", type=int, default=25)
    a.add_argument("--rounds", type=int, default=2)
    a.add_argument("--bursts", type=int, default=4)
    a.add_argument("--seq", type=int, default=20)
    a.add_argument("--out")
    o = a.parse_args()
    losses = [float(x) for x in o.loss.split(",")]
    netem, relay = wsl_path(HERE / "wsl_netem.sh"), wsl_path(HERE / "wsl_relay.py")
    serves, flows, results = {}, [], {}
    relay_proc = subprocess.Popen(["wsl.exe", "-d", DISTRO, "-u", "root", "-e", "python3", "-u", relay, RESOLVER, "443", "443,853"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

    def read_relay() -> None:
        for line in relay_proc.stdout:
            flows.append(line.strip())

    threading.Thread(target=read_relay, daemon=True).start()
    try:
        print(as_root("bash", netem, "clear"))
        time.sleep(2)
        for i, (label, (env, word)) in enumerate(TRANSPORTS.items()):
            port = 53960 + i
            serves[label] = (port, subprocess.Popen([o.exe, "serve", f"127.0.0.1:{port}", "7200", word], env={**os.environ, "RESOLVELAB_VIA": "127.0.0.1", **env}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        time.sleep(2)
        for label, (port, _) in serves.items():
            # The checking's chain for each zone, before anything is measured.
            warm: list = []
            for z in ZONES:
                ask(port, "q" + "".join(random.choices(string.ascii_lowercase, k=10)) + "." + z, warm)
            print(f"warmed {label}: {summary(warm)}", flush=True)
        for r in range(o.rounds):
            for loss in losses:
                print(as_root("bash", netem, "set", RESOLVER, str(o.delay), str(loss)), flush=True)
                time.sleep(1)
                order = list(serves.items())
                random.shuffle(order)
                for label, (port, _) in order:
                    before = len(flows)
                    warm: list = []
                    ask(port, new_name(), warm)
                    b, q = [], []
                    for _ in range(o.bursts):
                        b += burst(port, 40)
                        time.sleep(0.5)
                    for _ in range(o.seq):
                        ask(port, new_name(), q)
                    key = f"{loss}|{label}"
                    results.setdefault(key, {"burst": [], "seq": [], "relay": []})
                    results[key]["burst"] += b
                    results[key]["seq"] += q
                    results[key]["relay"] += flows[before:]
                    print(f"round {r + 1}, loss {loss}%, {label:6} bursts: {summary(b)}", flush=True)
                    print(f"{'':27} one by one: {summary(q)}   relay: {', '.join(f"{n} {k}" for k, n in sorted(collections.Counter(flows[before:]).items())) or 'nothing new'}", flush=True)
        print("\n== All rounds, delay {0} ms each way (round trip about {1} ms more)".format(o.delay, 2 * o.delay))
        for loss in losses:
            for label in TRANSPORTS:
                k = results.get(f"{loss}|{label}")
                if k:
                    print(f"loss {loss:3}%  {label:6} bursts of 40: {summary(k['burst'])}")
                    print(f"{'':14} one at a time: {summary(k['seq'])}")
        if o.out:
            pathlib.Path(o.out).write_text(json.dumps({k: {"burst": v["burst"], "seq": v["seq"], "relay": v["relay"]} for k, v in results.items()}), encoding="utf-8")
    finally:
        print(as_root("bash", netem, "clear"), flush=True)
        for _, p in serves.values():
            p.kill()
        as_root("pkill", "-f", "wsl_relay.py")
        relay_proc.kill()


if __name__ == "__main__":
    main()

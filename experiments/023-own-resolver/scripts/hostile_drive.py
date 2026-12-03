"""Ask `resolvelab serve` a few questions and say what came back.

    python -I -B hostile_drive.py PORT [--burst N]

For experiment 023's test of a hostile resolver (scripts/vm-hostile-lab.ps1):
the asker's side. Each name once, one after another, then N different
questions at once. For each: the answer's code, how many addresses and
the first, the extended reason (RFC 8914) if one was given, and the
time. Standard library only; asks this computer's own address only.
"""

import argparse
import random
import socket
import struct
import threading
import time

NAMES = ["www.ietf.org", "example.com", "www.wikipedia.org", "neverssl.com"]
CODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


def query(name: str, ident: int) -> bytes:
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    # With an EDNS record, so that an extended reason can come back.
    return struct.pack(">HHHHHH", ident, 0x0100, 1, 0, 0, 1) + labels + struct.pack(">HH", 1, 1) + b"\0" + struct.pack(">HHIH", 41, 1232, 0, 0)


def skip_name(m: bytes, at: int) -> int:
    while True:
        n = m[at]
        if n & 0xC0 == 0xC0:
            return at + 2
        if n == 0:
            return at + 1
        at += 1 + n


def read(m: bytes) -> str:
    code = m[3] & 0xF
    qd, an, ns, ar = struct.unpack(">HHHH", m[4:12])
    at = 12
    for _ in range(qd):
        at = skip_name(m, at) + 4
    addresses, ede, tc = [], None, bool(m[2] & 0x02)
    for section, count in enumerate((an, ns, ar)):
        for _ in range(count):
            at = skip_name(m, at)
            kind, _, ttl, length = struct.unpack(">HHIH", m[at : at + 10])
            data = m[at + 10 : at + 10 + length]
            if section == 0 and kind == 1 and length == 4:
                addresses.append((".".join(map(str, data)), ttl))
            if kind == 41:
                o = 0
                while o + 4 <= len(data):
                    code_o, len_o = struct.unpack(">HH", data[o : o + 4])
                    if code_o == 15:
                        ede = struct.unpack(">H", data[o + 4 : o + 6])[0]
                    o += 4 + len_o
            at += 10 + length
    first = f"{addresses[0][0]} ttl {addresses[0][1]}" if addresses else "-"
    return f"{CODES.get(code, code)}{' TC' if tc else ''}, {len(addresses)} addresses, first {first}{f', reason {ede}' if ede is not None else ''}"


def ask(port: int, name: str, ident: int, wait: float = 8.0) -> str:
    began = time.perf_counter()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(wait)
        s.sendto(query(name, ident), ("127.0.0.1", port))
        try:
            m, _ = s.recvfrom(65535)
        except TimeoutError:
            return f"no answer in {wait:.0f} s"
    return f"{read(m)} ({(time.perf_counter() - began) * 1000:.0f} ms)"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("port", type=int)
    parser.add_argument("--burst", type=int, default=20)
    args = parser.parse_args()
    for i, name in enumerate(NAMES):
        print(f"  {name}: {ask(args.port, name, 1000 + i)}", flush=True)
    results: list[str] = []
    began = time.perf_counter()

    def one(i: int) -> None:
        name = f"x{random.randrange(10**9)}.example.org"
        results.append(ask(args.port, name, 2000 + i))

    threads = [threading.Thread(target=one, args=(i,)) for i in range(args.burst)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    kinds: dict[str, int] = {}
    for r in results:
        kinds[r.split(" (")[0].split(", first")[0]] = kinds.get(r.split(" (")[0].split(", first")[0], 0) + 1
    print(f"  {args.burst} new names at once, {(time.perf_counter() - began) * 1000:.0f} ms in all: {kinds}", flush=True)


if __name__ == "__main__":
    main()

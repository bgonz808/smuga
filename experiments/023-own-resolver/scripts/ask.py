"""Ask `resolvelab serve` a list of names, twice, and time it.

    resolvelab serve 127.0.0.1:53535 40 cloudflare,quad9,dnssb   (in another window)
    python -I -B scripts/ask.py [port]

A measurement for experiment 023. The questions go to this computer's
own loopback address and nowhere else; what `resolvelab` then asks the
resolvers is the same names, over HTTPS. Round one is from nothing
(the first question also pays for three TLS connections); round two is
from the resolver's memory.
"""

import socket
import struct
import sys
import time

NAMES = [
    "example.com", "ietf.org", "www.wikipedia.org", "www.microsoft.com", "github.com", "www.cloudflare.com",
    "nlnetlabs.nl", "www.bbc.co.uk", "www.debian.org", "www.rust-lang.org", "crates.io", "www.eff.org",
    "dnssec-failed.org", "no-such-name-zz9.ietf.org", "www.apple.com", "www.amazon.com", "www.netflix.com",
    "en.wikipedia.org", "www.mozilla.org", "www.kernel.org",
]
A, AAAA = 1, 28
CODES = {0: "found", 2: "REFUSED TO SAY", 3: "no such name"}


def question(name: str, kind: int, number: int) -> bytes:
    out = struct.pack(">HHHHHH", number, 0x0100, 1, 0, 0, 1)
    for label in name.split("."):
        out += bytes([len(label)]) + label.encode("ascii")
    # With an EDNS record saying 1232 bytes are welcome, as Windows sends.
    return out + b"\x00" + struct.pack(">HH", kind, 1) + b"\x00" + struct.pack(">HHIH", 41, 1232, 0, 0)


def ms(ns: int) -> str:
    """Three figures and a unit, as the program shows times (src/show.rs)."""
    for size, unit in ((1_000_000_000, "s"), (1_000_000, "ms"), (1_000, "us")):
        if ns >= size:
            return f"{ns / size:.3g} {unit}" if ns < 1000 * size else f"{ns // size} {unit}"
    return f"{ns} ns"


def ask(port: int, name: str, kind: int, number: int) -> tuple[int, str, int]:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(4)
        # The clock that only goes forward, in nanoseconds.
        started = time.perf_counter_ns()
        s.sendto(question(name, kind, number), ("127.0.0.1", port))
        try:
            reply, _ = s.recvfrom(4096)
        except OSError:
            return time.perf_counter_ns() - started, "NO ANSWER", 0
        took = time.perf_counter_ns() - started
    got, flags, _, answers = struct.unpack(">HHHH", reply[:8])
    if got != number:
        return took, "ANOTHER QUESTION'S NUMBER", 0
    return took, CODES.get(flags & 15, f"code {flags & 15}"), answers


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 53535
    number = 1000
    for round_name in ("from nothing", "again"):
        times = []
        print(f"\n{round_name}:")
        for name in NAMES:
            for kind in (A, AAAA):
                number += 1
                took, said, answers = ask(port, name, kind, number)
                times.append(took)
                print(f"  {name:28} {'A' if kind == A else 'AAAA':4} {ms(took):>8}  {said}, {answers} records")
        times.sort()
        print(f"  {len(times)} questions: middle {ms(times[len(times) // 2])}, nine in ten within {ms(times[int(len(times) * 0.9)])}, slowest {ms(times[-1])}")


if __name__ == "__main__":
    main()

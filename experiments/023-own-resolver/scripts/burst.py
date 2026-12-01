"""Ask `resolvelab serve` many questions at the same moment, and time them.

    resolvelab serve 127.0.0.1:53535 40 cloudflare,quad9,dnssb check   (in another window)
    python -I -B scripts/burst.py [port] [--after-one]

A measurement for experiment 023: what happens when questions are in
flight together, as they are when a browser opens a page. Three rounds:

  1. forty different questions at once, from nothing
  2. the same forty at once, again (from the resolver's memory)
  3. one name nobody has asked for yet, asked forty times at once

Round 3 is the one that shows whether questions for the same thing
share one asking or each go out for themselves: the program's own
counts, printed when it stops, say how many times it asked a resolver.

The questions go to this computer's own loopback address and nowhere
else; what `resolvelab` then asks the resolvers is the same names, over
HTTPS. Forty at once is what a page with many hosts does; this is not
a load test of anybody's resolver.
"""

import socket
import struct
import sys
import threading
import time

NAMES = [
    "example.com", "ietf.org", "www.wikipedia.org", "www.microsoft.com", "github.com", "www.cloudflare.com",
    "nlnetlabs.nl", "www.bbc.co.uk", "www.debian.org", "www.rust-lang.org", "crates.io", "www.eff.org",
    "www.isc.org", "www.icann.org", "www.apple.com", "www.amazon.com", "www.netflix.com",
    "en.wikipedia.org", "www.mozilla.org", "www.kernel.org",
]
A, AAAA = 1, 28
ONE_NEW_NAME = "www.iana.org"


def question(name: str, kind: int, number: int) -> bytes:
    out = struct.pack(">HHHHHH", number, 0x0100, 1, 0, 0, 1)
    for label in name.split("."):
        out += bytes([len(label)]) + label.encode("ascii")
    # With an EDNS record saying 1232 bytes are welcome, as Windows sends.
    return out + b"\x00" + struct.pack(">HH", kind, 1) + b"\x00" + struct.pack(">HHIH", 41, 1232, 0, 0)


def shown(ns: int) -> str:
    """Three figures and a unit, as the program shows times (src/show.rs)."""
    for size, unit in ((1_000_000_000, "s"), (1_000_000, "ms"), (1_000, "us")):
        if ns >= size:
            return f"{ns / size:.3g} {unit}"
    return f"{ns} ns"


def ask(port: int, name: str, kind: int, number: int, start: threading.Barrier, took: list, at: int) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(8)
        packet = question(name, kind, number)
        start.wait()
        # The clock that only goes forward, in nanoseconds.
        began = time.perf_counter_ns()
        s.sendto(packet, ("127.0.0.1", port))
        try:
            reply, _ = s.recvfrom(4096)
        except OSError:
            took[at] = (time.perf_counter_ns() - began, "NO ANSWER")
            return
        code = struct.unpack(">H", reply[2:4])[0] & 15
        took[at] = (time.perf_counter_ns() - began, {0: "found", 2: "REFUSED TO SAY", 3: "no such name"}.get(code, f"code {code}"))


def at_once(port: int, what: str, questions: list) -> None:
    start = threading.Barrier(len(questions) + 1)
    took: list = [None] * len(questions)
    threads = [
        threading.Thread(target=ask, args=(port, name, kind, 2000 + i, start, took, i))
        for i, (name, kind) in enumerate(questions)
    ]
    for t in threads:
        t.start()
    start.wait()
    began = time.perf_counter_ns()
    for t in threads:
        t.join()
    whole = time.perf_counter_ns() - began
    times = sorted(t for t, _ in took)
    said: dict = {}
    for _, word in took:
        said[word] = said.get(word, 0) + 1
    print(f"{what}:")
    print(f"  {len(times)} at once, all answered after {shown(whole)}: quickest {shown(times[0])}, "
          f"middle {shown(times[len(times) // 2])}, nine in ten within {shown(times[int(len(times) * 0.9)])}, "
          f"slowest {shown(times[-1])}")
    print("  " + ", ".join(f"{count} {word}" for word, count in sorted(said.items())))


def main() -> None:
    port = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 53535
    forty = [(name, kind) for name in NAMES for kind in (A, AAAA)]
    if "--after-one" in sys.argv:
        # One question first, by itself, so that the connections to the
        # resolvers are open and the root's keys are in hand before the
        # forty arrive: what a service that has been running a while is.
        at_once(port, "one question by itself, first", [("example.net", A)])
    at_once(port, "forty different questions, from nothing", forty)
    at_once(port, "the same forty, again", forty)
    at_once(port, "one new name, forty times", [(ONE_NEW_NAME, A)] * 40)
    at_once(port, "that name, forty times, again", [(ONE_NEW_NAME, A)] * 40)


if __name__ == "__main__":
    main()

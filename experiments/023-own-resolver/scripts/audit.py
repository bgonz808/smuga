"""What the resolver costs the computer it runs on, beyond the size of its file.

    ./build.sh count
    python -I -B scripts/audit.py [--names N] [--warm N]

Starts `built/count/resolvelab.exe serve` on this computer's own
address (once without checking of signatures, once with), and in each:

    at rest       two seconds with nothing asked
    new names     N names not asked for before, one after another
    remembered    the same names again, N at a time, `--warm` questions in all
    at rest       two seconds more

At the edge of each it writes down, for the resolver's process: memory
it alone holds (private bytes), memory in use (working set) and the
most that was, page faults, processor time (its own, and the
system's on its behalf), threads and handles; from the resolver
itself (feature `count`): allocations, bytes allocated, bytes held and
the most held at once, and what its memory of answers weighs; and for
the whole computer: switches from one thread to another. Then says
what each part cost, and per question.

What to keep in mind reading it:

- Switches between threads are counted for the whole computer (Windows
  gives no running total for one process that includes threads since
  ended, and this resolver ends one for every question). What the
  computer did at rest over the same length of time is taken off; the
  asking program's own are in it. A rough figure, good for comparing
  one way of building the resolver with another.
- New names depend on the resolvers and the network that day.
- The names are a fixed list of well-known ones: nothing of the
  owner's.

Needs `psutil`.
"""

import argparse
import pathlib
import re
import socket
import struct
import subprocess
import sys
import threading
import time

import psutil

HERE = pathlib.Path(__file__).resolve().parent.parent
PORT = 5398
NAMES = """www.wikipedia.org www.microsoft.com github.com www.cloudflare.com nlnetlabs.nl www.bbc.co.uk www.debian.org
www.rust-lang.org crates.io www.eff.org www.isc.org www.icann.org www.apple.com www.amazon.com www.netflix.com
en.wikipedia.org www.mozilla.org www.kernel.org www.python.org www.iana.org www.ietf.org www.rfc-editor.org
www.nasa.gov www.mit.edu www.stanford.edu www.ox.ac.uk www.nytimes.com www.theguardian.com www.reuters.com
www.spotify.com www.dropbox.com www.gitlab.com www.stackoverflow.com www.reddit.com www.ubuntu.com
www.archlinux.org www.freebsd.org www.openbsd.org www.sqlite.org www.postgresql.org www.nginx.org www.apache.org
www.gnu.org www.fsf.org www.torproject.org www.signal.org www.proton.me www.fastmail.com www.sidn.nl
www.internetsociety.org www.w3.org www.unicode.org www.iso.org www.itu.int www.un.org www.who.int www.cern.ch
www.esa.int www.nature.com www.arxiv.org""".split()


def question(name: str, number: int) -> bytes:
    out = struct.pack(">HHHHHH", number & 0xFFFF, 0x0100, 1, 0, 0, 0)
    for label in name.split("."):
        out += bytes([len(label)]) + label.encode("ascii")
    return out + bytes([0]) + struct.pack(">HH", 1, 1)


class Resolver:
    def __init__(self, exe: pathlib.Path, check: bool) -> None:
        words = [str(exe), "serve", f"127.0.0.1:{PORT}", "60", "cloudflare,quad9,dnssb"] + (["check"] if check else [])
        self.process = subprocess.Popen(words, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace")
        self.seen = psutil.Process(self.process.pid)
        self.counts: list[tuple[int, dict[str, int]]] = []
        self.out: list[str] = []
        threading.Thread(target=self.read_counts, daemon=True).start()
        threading.Thread(target=lambda: self.out.extend(self.process.stdout), daemon=True).start()

    def read_counts(self) -> None:
        for line in self.process.stderr:
            found = re.match(r"COUNT (\d+) (.*)", line)
            if found:
                words = found.group(2).split()
                self.counts.append((int(found.group(1)), {words[i]: int(words[i + 1]) for i in range(0, len(words), 2)}))

    def now(self) -> dict[str, float]:
        """Everything that can be read at this moment."""
        time.sleep(0.3)  # its own count is said four times a second: let one come that is after what was just done
        memory, times = self.seen.memory_info(), self.seen.cpu_times()
        mark = int(time.time() * 1000)
        own = next((c for at, c in reversed(self.counts) if at <= mark), {})
        return {
            "when": time.perf_counter(),
            "private": memory.private,
            "working": memory.wset,
            "most working": memory.peak_wset,
            "faults": memory.num_page_faults,
            "user": times.user,
            "system": times.system,
            "threads": self.seen.num_threads(),
            "handles": self.seen.num_handles(),
            "switches": psutil.cpu_stats().ctx_switches,
            **own,
        }

    def stop(self) -> str:
        self.process.terminate()
        self.process.wait(timeout=10)
        return "".join(self.out)


def ask(names: list[str], count: int) -> list[float]:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.connect(("127.0.0.1", PORT))
    s.settimeout(10)
    took = []
    for i in range(count):
        packet = question(names[i % len(names)], i + 1)
        began = time.perf_counter()
        s.send(packet)
        while s.recv(4096)[:2] != packet[:2]:
            pass
        took.append((time.perf_counter() - began) * 1e6)
    s.close()
    return sorted(took)


def spread(took: list[float]) -> str:
    at = lambda share: took[min(len(took) - 1, int(len(took) * share))]
    unit = (1000, "ms") if at(0.5) >= 2000 else (1, "us")
    return f"middle {at(0.5) / unit[0]:.3g} {unit[1]}, nine in ten {at(0.9) / unit[0]:.3g}, 99 in 100 {at(0.99) / unit[0]:.3g}, slowest {took[-1] / unit[0]:.3g}"


def cost(before: dict, after: dict, per: int, at_rest_switches_a_second: float) -> str:
    d = lambda key: after.get(key, 0) - before.get(key, 0)
    seconds = d("when")
    switches = d("switches") - at_rest_switches_a_second * seconds
    each = lambda value: f"{value / per:,.1f}" if per else "-"
    lines = [
        f"    allocations {d('calls'):>9,.0f} ({each(d('calls'))} a question), {d('bytes') / 1e6:8.2f} MB asked for ({each(d('bytes'))} bytes a question); held now {after.get('held', 0) / 1e6:.2f} MB (most ever {after.get('most', 0) / 1e6:.2f})",
        f"    page faults {d('faults'):>9,.0f} ({each(d('faults'))} a question); private memory {after['private'] / 1e6:.2f} MB ({d('private') / 1e6:+.2f}), in use {after['working'] / 1e6:.2f} MB (most ever {after['most working'] / 1e6:.2f})",
        f"    processor   {d('user') * 1000:>7.0f} ms its own + {d('system') * 1000:.0f} ms the system's ({each((d('user') + d('system')) * 1e6)} us a question); threads now {after['threads']:.0f}, handles {after['handles']:.0f}",
        f"    switches    {switches:>9,.0f} over what the computer does at rest ({each(switches)} a question; whole computer, rough)",
        f"    remembered  {after.get('kept', 0):,.0f} answers, {after.get('answers', 0) / 1e3:.1f} kB of answers and {after.get('names', 0) / 1e3:.1f} kB of names",
    ]
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--names", type=int, default=40, help="how many new names (of a fixed list)")
    parser.add_argument("--warm", type=int, default=4000, help="how many questions for names already remembered")
    parser.add_argument("--build", default="count", help="which build under built/ (count, segment-heap)")
    args = parser.parse_args()
    exe = HERE / "built" / args.build / "resolvelab.exe"
    if not exe.exists():
        sys.exit(f"built/{args.build}/resolvelab.exe is not there: ./build.sh {args.build}")
    names = NAMES[: args.names]
    print(f"the program: {exe.stat().st_size:,} bytes (with the counting in it)")
    for check in (False, True):
        print(f"\n== checking of signatures {'ON' if check else 'off'}: {len(names)} new names, then {args.warm} questions for them again")
        resolver = Resolver(exe, check)
        try:
            time.sleep(1.5)
            started = resolver.now()
            time.sleep(2.0)
            rested = resolver.now()
            at_rest = (rested["switches"] - started["switches"]) / (rested["when"] - started["when"])
            print(f"  started and at rest: private memory {rested['private'] / 1e6:.2f} MB, in use {rested['working'] / 1e6:.2f} MB, {rested['faults']:,.0f} page faults so far, {rested.get('calls', 0):,.0f} allocations so far ({rested.get('held', 0) / 1e6:.2f} MB held), threads {rested['threads']:.0f}; the computer at rest: {at_rest:,.0f} switches a second")
            new = ask(names, len(names))
            after_new = resolver.now()
            print(f"  new names: {spread(new)}")
            print(cost(rested, after_new, len(names), at_rest))
            again = ask(names, args.warm)
            after_again = resolver.now()
            print(f"  remembered: {spread(again)}")
            print(cost(after_new, after_again, args.warm, at_rest))
            time.sleep(2.0)
            idle = resolver.now()
            print("  two seconds at rest afterwards:")
            print(cost(after_again, idle, 0, at_rest))
        finally:
            said = resolver.stop()
        for line in said.splitlines():
            if "what is kept weighs" in line or "memory:" in line:
                print(" " + line)


if __name__ == "__main__":
    main()

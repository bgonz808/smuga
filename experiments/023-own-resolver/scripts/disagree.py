"""Where this resolver's checking of signatures and the public resolvers' disagree.

    python -I -B scripts/disagree.py [--per-algorithm N] [--workers N] [--out FILE]

The same question is put to the resolvers (`resolvelab ask`, which says
which of them set "authentic data") and to this resolver's listener,
running with checking on (`resolvelab serve ... check`): what a
computer using it is given, its answer code, its "authentic data" and
the reason it gives. For names chosen to cover as many ways of signing
as there are:

- for top zones of the root, chosen by the algorithm their keys use (from the
  root zone as IANA publishes it): `nic.<zone>`, and a name that is not
  there under the zone (the proof that it is not there comes from the zone
  itself, NSEC or NSEC3, with or without opt-out);
- for some sixty well-known names: kinds of record they are unlikely to
  have (MX, CAA, HTTPS), whose answer is a proof that the name has no such
  record.

Each answer is sorted:

    REFUSED BY US     we would refuse (wrongly signed, or not settled) what the
                      resolvers answered: the kind of fault found on 2026-12-02
                      under debian.org. Every one is to be looked at.
    UNSIGNED TO US    we call unsigned what a resolver says it checked: an
                      algorithm we do not take (SHA-1 by RFC 9905; Ed448), or
                      a fault.
    SIGNED TO US ONLY we call signed what no resolver says it checked.
    agree             the rest.

Nothing of the owner's is asked: the names are the root zone's and a fixed
list. Needs `built/validate/resolvelab.exe` (./build.sh) and `httpx`.
"""

import argparse
import collections
import concurrent.futures
import pathlib
import random
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time

import httpx

HERE = pathlib.Path(__file__).resolve().parent.parent
PROGRAM = HERE / "built" / "validate" / "resolvelab.exe"
RESOLVERS = "cloudflare,quad9,dnssb"
ALGORITHMS = {5: "RSA/SHA-1", 7: "RSA/SHA-1 (NSEC3)", 8: "RSA/SHA-256", 10: "RSA/SHA-512", 13: "ECDSA P-256", 14: "ECDSA P-384", 15: "Ed25519", 16: "Ed448"}
WELL_KNOWN = """www.wikipedia.org www.microsoft.com github.com www.cloudflare.com nlnetlabs.nl www.bbc.co.uk www.debian.org
www.rust-lang.org crates.io www.eff.org www.isc.org www.icann.org www.apple.com www.amazon.com www.netflix.com
www.mozilla.org www.kernel.org www.python.org www.iana.org www.ietf.org www.rfc-editor.org www.nasa.gov www.mit.edu
www.stanford.edu www.ox.ac.uk www.nytimes.com www.theguardian.com www.reuters.com www.spotify.com www.dropbox.com
www.gitlab.com www.reddit.com www.ubuntu.com www.archlinux.org www.freebsd.org www.openbsd.org www.sqlite.org
www.postgresql.org www.nginx.org www.apache.org www.gnu.org www.torproject.org www.signal.org www.proton.me
www.fastmail.com www.sidn.nl www.internetsociety.org www.w3.org www.unicode.org www.iso.org www.itu.int www.un.org
www.who.int www.cern.ch www.esa.int www.nature.com www.arxiv.org www.europa.eu www.gov.uk www.admin.ch""".split()
ABSENT = "zz9-no-such-name-check"
PORT = 5393


def top_zones() -> dict[str, set[int]]:
    """Each top zone of the root and the algorithms its DS records name (empty: not signed)."""
    with httpx.Client(http2=True, timeout=httpx.Timeout(connect=10.0, read=60.0, write=10.0, pool=10.0), transport=httpx.HTTPTransport(retries=3, http2=True), headers={"User-Agent": "root-zone-reader"}) as http:
        reply = http.get("https://www.internic.net/domain/root.zone")
        reply.raise_for_status()
    zones: dict[str, set[int]] = collections.defaultdict(set)
    for line in reply.text.splitlines():
        fields = line.split()
        if len(fields) >= 5 and fields[0] != "." and fields[3] in ("NS", "DS"):
            zone = fields[0].rstrip(".").lower()
            zones[zone]
            if fields[3] == "DS":
                zones[zone].add(int(fields[5]))
    return zones


def questions(per_algorithm: int, seed: int) -> list[tuple[str, str, str]]:
    """(name, kind, what it is for) to put."""
    chosen = random.Random(seed)
    by_algorithm: dict[str, list[str]] = collections.defaultdict(list)
    for zone, algorithms in sorted(top_zones().items()):
        label = "+".join(ALGORITHMS.get(a, str(a)) for a in sorted(algorithms)) or "not signed"
        by_algorithm[label].append(zone)
    asked = []
    for label, zones in sorted(by_algorithm.items()):
        for zone in chosen.sample(zones, min(per_algorithm, len(zones))):
            asked.append((f"nic.{zone}", "A", f"top zone, {label}"))
            asked.append((f"{ABSENT}.{zone}", "A", f"top zone, {label}, no such name"))
    for name in WELL_KNOWN:
        for kind in ("15", "257", "65"):
            asked.append((name, kind, "well-known name, a kind it may not have"))
    return asked


def question(name: str, kind: int, number: int) -> bytes:
    """As Windows asks, and asking to be told whether it was checked (AD), with EDNS to read a reason by."""
    out = struct.pack(">HHHHHH", number, 0x0120, 1, 0, 0, 1)
    for label in name.split("."):
        out += bytes([len(label)]) + label.encode("ascii")
    return out + bytes([0]) + struct.pack(">HH", kind, 1) + bytes([0]) + struct.pack(">HHIH", 41, 1232, 0, 0)


def read(reply: bytes) -> tuple[int, bool, list[int], bool]:
    """Answer code, "authentic data", the reasons given (RFC 8914), "cut short"."""
    code, checked, cut = reply[3] & 15, bool(reply[3] & 0x20), bool(reply[2] & 0x02)
    reasons = [int.from_bytes(reply[m.start() + 4 : m.start() + 6], "big") for m in re.finditer(re.escape(b"\x00\x0f\x00"), reply)]
    return code, checked, reasons, cut


def ours(name: str, kind: int, number: int) -> dict:
    packet = question(name, kind, number)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(15)
            s.sendto(packet, ("127.0.0.1", PORT))
            reply = s.recv(65535)
        if read(reply)[3]:
            with socket.create_connection(("127.0.0.1", PORT), timeout=15) as t:
                t.sendall(len(packet).to_bytes(2, "big") + packet)
                length = int.from_bytes(t.recv(2), "big")
                reply = b""
                while len(reply) < length:
                    reply += t.recv(length - len(reply))
    except OSError:
        return {"ours": "none", "why": "no answer from the listener"}
    code, checked, reasons, _ = read(reply)
    verdict = "Signed" if checked else {6: "Wrong", 5: "Unsettled"}.get(next(iter(reasons), -1), "Unsigned" if code in (0, 3) else "Failed")
    return {"ours": verdict, "why": f"answer code {code}, authentic data {int(checked)}, reasons {reasons}"}


def put(name: str, kind: str, number: int) -> dict:
    try:
        said = subprocess.run([str(PROGRAM), "ask", RESOLVERS, name, kind], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
        text = said.stdout + said.stderr
    except subprocess.TimeoutExpired:
        text = ""
    first = next((line for line in text.splitlines() if line.startswith("first: ")), "")
    found = re.match(r"first: (\w+), (\w+),", first)
    return {
        "theirs": found.group(2) if found else "no answer",
        "vouched": first.count("(says checked)"),
        "answered": len(re.findall(r"(?:cloudflare|quad9|dnssb) (?:Found|Nothing|NoName|Failed)", first)),
        **ours(name, {"A": 1, "AAAA": 28}.get(kind) or int(kind), number),
    }


def sort(r: dict) -> str:
    if r["ours"] in ("Wrong", "Unsettled", "Failed") and r["theirs"] in ("Found", "Nothing", "NoName"):
        return "REFUSED BY US"
    if r["ours"] == "Unsigned" and r["vouched"] > 0:
        return "UNSIGNED TO US"
    if r["ours"] == "Signed" and r["vouched"] == 0 and r["theirs"] != "Failed":
        return "SIGNED TO US ONLY"
    if r["ours"] == "none" or r["theirs"] == "no answer":
        return "no answer"
    return "agree"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--per-algorithm", type=int, default=25, help="top zones of each kind of signing (all, if fewer)")
    parser.add_argument("--workers", type=int, default=6, help="questions put at once")
    parser.add_argument("--seed", type=int, default=20261202)
    parser.add_argument("--out", help="every answer, one to a line, to this file")
    args = parser.parse_args()
    if not PROGRAM.exists():
        sys.exit(f"{PROGRAM} is not there: ./build.sh")
    asked = questions(args.per_algorithm, args.seed)
    print(f"{len(asked)} questions")
    # The listener, checking, for as long as this takes; what it writes
    # goes to a file (down a pipe nobody reads it would stop answering).
    with tempfile.TemporaryDirectory() as folder, open(pathlib.Path(folder) / "said.txt", "w", encoding="utf-8") as said:
        serving = subprocess.Popen([str(PROGRAM), "serve", f"127.0.0.1:{PORT}", "3600", RESOLVERS, "check"], stdout=said, stderr=subprocess.STDOUT)
        time.sleep(1.5)
        try:
            with concurrent.futures.ThreadPoolExecutor(args.workers) as pool:
                results = list(pool.map(lambda iq: (iq[1], put(iq[1][0], iq[1][1], iq[0] + 1)), enumerate(asked)))
        finally:
            serving.terminate()
            serving.wait(timeout=10)
    tally: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for (name, kind, what), r in results:
        tally[what.split(", no such name")[0]][sort(r)] += 1
    print("\nby what was asked:")
    for what, counts in sorted(tally.items()):
        print(f"  {what:58} " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())))
    for heading in ("REFUSED BY US", "UNSIGNED TO US", "SIGNED TO US ONLY", "no answer"):
        rows = [(q, r) for q, r in results if sort(r) == heading]
        if rows:
            print(f"\n{heading} ({len(rows)}):")
            for (name, kind, what), r in rows:
                print(f"  {name} {kind} [{what}]: resolvers {r['theirs']}, {r['vouched']} of {r['answered']} say checked; here {r['ours']}: {r['why'][:220]}")
    if args.out:
        with open(args.out, "w", encoding="utf-8", newline="\n") as out:
            for (name, kind, what), r in results:
                out.write("\t".join([name, kind, what, sort(r), r["theirs"], str(r["vouched"]), str(r["answered"]), r["ours"], r["why"]]) + "\n")


if __name__ == "__main__":
    main()

"""Are Nord's servers' addresses on the free lists of abusive addresses,
and does it differ from server to server?

    python -I -B scripts/reputation.py [how many servers]

A measurement, not part of any program (owner, 2026-11-30: "should we
consider looking up the IP addresses ... to ensure we don't land
somewhere with actively bad reputation?"). It takes the servers built
into the service (`crates/service/bootstrap.txt`) and asks, for each
address:

- five lists that are asked by DNS (a name made of the address
  backwards and the list's own; an answer means "listed"), through
  Cloudflare's resolver over HTTPS;
- Stop Forum Spam, which is asked by HTTPS and needs no account.

What goes out: the addresses of Nord's servers, which are public, to
Cloudflare and to Stop Forum Spam. Nothing of this computer's or the
account's.

What it does not show: these are the addresses we connect TO. The
address a web site sees us come FROM may be another of the server's;
that is only known once connected.
"""

import collections
import concurrent.futures
import json
import pathlib
import subprocess
import sys

# (the list's zone, what it lists)
LISTS = [
    ("dnsbl.dronebl.org", "abused hosts, proxies, bots"),
    ("bl.blocklist.de", "attacks reported in the last days"),
    ("bl.spamcop.net", "mail abuse, recent"),
    ("psbl.surriel.com", "mail abuse"),
    ("all.s5h.net", "mail and web abuse"),
]
# An address every such list answers for, to tell "asked and not
# listed" from "this list does not answer us at all".
TEST_ADDRESS = "127.0.0.2"


def get(url: str, accept: str | None = None) -> dict | None:
    command = ["curl", "-s", "--max-time", "15", url]
    if accept:
        command += ["-H", f"accept: {accept}"]
    try:
        return json.loads(subprocess.run(command, capture_output=True, text=True).stdout)
    except (json.JSONDecodeError, OSError):
        return None


def listed(address: str, zone: str) -> bool | None:
    """True if the list answers for the address; None if it could not be asked."""
    name = ".".join(reversed(address.split("."))) + "." + zone
    reply = get(f"https://cloudflare-dns.com/dns-query?name={name}&type=A", "application/dns-json")
    if reply is None or reply.get("Status") not in (0, 3):
        return None
    # A list's answers are 127.0.0.x; one that refuses whoever asks
    # through a public resolver answers with an address that says so.
    answers = [a["data"] for a in reply.get("Answer", []) if a.get("type") == 1]
    if any(a.startswith("127.255.") for a in answers):
        return None
    return bool(answers)


def forum_spam(address: str) -> tuple[int, str] | None:
    """How often Stop Forum Spam has seen the address, and when last."""
    reply = get(f"https://api.stopforumspam.org/api?ip={address}&json")
    try:
        entry = reply["ip"]
        return int(entry.get("frequency", 0)), str(entry.get("lastseen", ""))[:10]
    except (KeyError, TypeError, ValueError):
        return None


def main() -> None:
    here = pathlib.Path(__file__).resolve().parent.parent
    most = int(sys.argv[1]) if len(sys.argv) > 1 else 120
    servers = [line.split("\t") for line in (here.parent.parent / "crates" / "service" / "bootstrap.txt").read_text(encoding="utf-8").splitlines() if not line.startswith("#")][:most]
    answering = [zone for zone, _ in LISTS if listed(TEST_ADDRESS, zone)]
    print(f"lists that answer when asked through a public resolver: {len(answering)} of {len(LISTS)}: {', '.join(answering)}")

    def look(server: list[str]) -> tuple[str, str, list[str], tuple[int, str] | None]:
        name, address, place = server[0], server[1], server[2]
        return name, place, [zone for zone in answering if listed(address, zone)], forum_spam(address)

    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        found = list(pool.map(look, servers))
    on_lists = collections.Counter(len(zones) for _, _, zones, _ in found)
    print(f"\n{len(found)} servers; on how many of those lists: " + ", ".join(f"{n} lists: {count}" for n, count in sorted(on_lists.items())))
    by_zone = collections.Counter(zone for _, _, zones, _ in found for zone in zones)
    for zone, what in LISTS:
        if zone in answering:
            print(f"  {zone} ({what}): {by_zone[zone]} of {len(found)}")
    seen = [(spam, name, place) for name, place, _, spam in found if spam]
    counted = sorted(spam[0] for spam, _, _ in seen)
    if counted:
        print(f"\nStop Forum Spam answered for {len(seen)}: never seen {sum(c == 0 for c in counted)}; seen 1-9 times {sum(1 <= c < 10 for c in counted)}; 10-99 {sum(10 <= c < 100 for c in counted)}; 100 or more {sum(c >= 100 for c in counted)}")
    # The same city, two servers: do they differ?
    by_place = collections.defaultdict(list)
    for name, place, zones, spam in found:
        by_place[place].append((name, len(zones), spam[0] if spam else None))
    pairs = [v for v in by_place.values() if len(v) == 2]
    differ = [v for v in pairs if v[0][1:] != v[1][1:]]
    print(f"\ncities with two servers here: {len(pairs)}; where the two differ in lists or in sightings: {len(differ)}")
    for pair in differ[:8]:
        print("  " + " | ".join(f"{name.split('.')[0]}: on {lists} lists, seen {spam} times" for name, lists, spam in pair))
    worst = sorted(found, key=lambda f: (-len(f[2]), -(f[3][0] if f[3] else 0)))[:6]
    print("\nthe most listed:")
    for name, place, zones, spam in worst:
        print(f"  {name.split('.')[0]} ({place}): {', '.join(zones) or 'no list'}; forum spam: {spam}")


if __name__ == "__main__":
    main()

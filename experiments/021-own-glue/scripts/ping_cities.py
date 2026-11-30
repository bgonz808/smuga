"""Can the city nearest this computer be found by pinging, without
asking Nord "which is fastest"?

A measurement, not part of any program. Run by hand:

    python -I -B scripts/ping_cities.py [folder for the downloads]

What it does:

1. Asks Nord's public API, with no account, for its recommendation from
   here (one server) and for the whole list of WireGuard servers, field
   by field as the service does (about 4.5 MB).
2. Picks one server in every city, the least loaded that really is
   there (not marked `virtual_location`), and a few that are virtual.
3. Pings each three times (Windows' own `ping`), many at once, and
   keeps the lowest time. The virtual ones are also timed by opening a
   TCP connection to port 443.
4. Prints the cities that answered soonest, where the recommended city
   comes among them, how well distance on the map foretells the delay,
   and what a search in two rounds (a few far-apart cities, then the
   ones around the best of those) would have found.

What goes out: two anonymous HTTPS requests to api.nordvpn.com, and
three ICMP echoes to one Nord server per city (and one TCP connection
to each virtual one). Nothing of the account.

What is printed names cities and delays, which together say roughly
where this computer is: do not paste it into the repository as it is.
"""

import concurrent.futures
import json
import math
import re
import socket
import subprocess
import sys
import time
from pathlib import Path

API = "https://api.nordvpn.com/v1/servers"
WIREGUARD = 35
FIELDS = [
    "servers.station",
    "servers.load",
    "servers.locations.latitude",
    "servers.locations.longitude",
    "servers.locations.country.code",
    "servers.locations.country.city.id",
    "servers.locations.country.city.name",
    "servers.specifications.identifier",
    "servers.groups.identifier",
]
ADDRESS = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")


def fetch(url: str, to: Path) -> list:
    """One GET by curl (the brackets in Nord's names are sent as they are)."""
    subprocess.run(["curl", "-s", "-g", "--fail", "--max-time", "120", "-o", str(to), url], check=True)
    return json.loads(to.read_text(encoding="utf-8"))


def ping(address: str) -> int | None:
    """The lowest of three echoes in ms; None if none came back."""
    if not ADDRESS.match(address):
        return None
    out = subprocess.run(["ping", "-n", "3", "-w", "1500", address], capture_output=True, text=True).stdout
    found = re.search(r"Minimum = (\d+)ms", out)
    return int(found.group(1)) if found else None


def connect(address: str) -> int | None:
    """How long a TCP connection to port 443 takes to open, in ms: one
    packet there and one back, as an echo is. For the servers that
    answer no echo (the virtual ones did not, 2026-11-30)."""
    if not ADDRESS.match(address):
        return None
    started = time.monotonic()
    try:
        socket.create_connection((address, 443), timeout=3).close()
    except OSError:
        return None
    return round((time.monotonic() - started) * 1000)


def km(a: tuple[float, float], b: tuple[float, float]) -> float:
    """Distance over the globe between two (latitude, longitude)."""
    (lat1, lon1), (lat2, lon2) = (tuple(map(math.radians, p)) for p in (a, b))
    h = math.sin((lat2 - lat1) / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin((lon2 - lon1) / 2) ** 2
    return 2 * 6371 * math.asin(math.sqrt(h))


def city_of(server: dict) -> dict | None:
    """What is needed of a server, or None if it is of no use here."""
    try:
        place = server["locations"][0]
        city = place["country"]["city"]
        groups = {g["identifier"] for g in server.get("groups", [])}
        if "legacy_standard" not in groups:
            return None
        return {
            "station": server["station"],
            "load": server.get("load", 100),
            "city": city["id"],
            "name": f'{city["name"]}, {place["country"]["code"]}',
            "at": (place["latitude"], place["longitude"]),
            "virtual": any(s["identifier"] == "virtual_location" for s in server.get("specifications", [])),
        }
    except (KeyError, IndexError, TypeError):
        return None


def spread(cities: list[dict], count: int) -> list[dict]:
    """`count` cities far from one another: the first in the list, then
    each time the one farthest from all chosen so far."""
    chosen = [cities[0]]
    while len(chosen) < min(count, len(cities)):
        chosen.append(max(cities, key=lambda c: min(km(c["at"], o["at"]) for o in chosen)))
    return chosen


def main() -> None:
    folder = Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    folder.mkdir(parents=True, exist_ok=True)
    recommended = fetch(f"{API}/recommendations?limit=1&filters[servers_technologies][id]={WIREGUARD}", folder / "recommended.json")
    home = city_of(recommended[0]) or {}
    fields = "".join(f"&fields[{f}]" for f in FIELDS)
    listed = fetch(
        f"{API}?limit=16384&filters[servers_technologies][id]={WIREGUARD}&filters[servers_technologies][pivot][status]=online{fields}",
        folder / "servers.json",
    )
    servers = [s for s in map(city_of, listed) if s]
    real, virtual = {}, {}
    for s in sorted(servers, key=lambda s: s["load"]):
        (virtual if s["virtual"] else real).setdefault(s["city"], s)
    only_virtual = [v for city, v in virtual.items() if city not in real]
    print(f"{len(listed)} servers listed, {len(servers)} standard ones, in {len(real)} cities where Nord has machines and {len(only_virtual)} it serves only from elsewhere")

    started = time.monotonic()
    asked = list(real.values()) + only_virtual
    with concurrent.futures.ThreadPoolExecutor(max_workers=32) as pool:
        for s, ms in zip(asked, pool.map(lambda s: ping(s["station"]), asked)):
            s["ms"] = ms
        for s, ms in zip(only_virtual, pool.map(lambda s: connect(s["station"]), only_virtual)):
            s["tcp"] = ms
    took = time.monotonic() - started
    answered = sorted((s for s in real.values() if s["ms"] is not None), key=lambda s: s["ms"])
    print(f"pinged {len(asked)} servers in {took:.0f} s; {len(answered)} of the {len(real)} real ones answered")
    if not answered:
        return

    here = answered[0]["at"]
    print("\nsoonest to answer (ms, km from the soonest, city):")
    for s in answered[:12]:
        mark = "  <- Nord's recommendation" if s["city"] == home.get("city") else ""
        print(f'  {s["ms"]:4d} ms  {km(here, s["at"]):6.0f} km  {s["name"]}{mark}')
    place = next((i for i, s in enumerate(answered) if s["city"] == home.get("city")), None)
    print(f'Nord recommends {home.get("name")}: number {None if place is None else place + 1} by delay')

    # How well does the map foretell the delay? Light in fibre does about
    # 100 km a millisecond there and back; real paths are longer.
    print("\ndelay against distance from the soonest city (real servers):")
    for low, high in [(0, 500), (500, 1500), (1500, 4000), (4000, 8000), (8000, 20100)]:
        band = [s for s in answered if low <= km(here, s["at"]) < high]
        if band:
            per = sorted(s["ms"] / max(km(here, s["at"]), 50) * 100 for s in band)
            print(f'  {low:5d}-{high:5d} km: {len(band):3d} cities, {min(s["ms"] for s in band):3d}-{max(s["ms"] for s in band):3d} ms, middle {per[len(per) // 2]:.1f} ms per 100 km')

    # Nothing travels faster than light in fibre: 100 km a millisecond,
    # there and back. A server that answers sooner than its place on the
    # map allows is not at that place.
    echoed = sum(v["ms"] is not None for v in only_virtual)
    opened = [v for v in only_virtual if v["tcp"] is not None]
    too_soon = [v for v in opened if v["tcp"] < km(here, v["at"]) / 100]
    print(f"\nvirtual locations: {echoed} of {len(only_virtual)} answered an echo, {len(opened)} opened a TCP connection,")
    print(f"  {len(too_soon)} of those sooner than light could reach where the map puts them. The soonest:")
    for s in sorted(opened, key=lambda s: s["tcp"])[:8]:
        print(f'  {s["tcp"]:4d} ms  {km(here, s["at"]):6.0f} km on the map  {s["name"]}')

    # A search in two rounds, played back from the delays just measured.
    print("\ntwo rounds, from what was measured:")
    cities = sorted(real.values(), key=lambda s: s["city"])
    for first, second in [(8, 6), (12, 8), (16, 10)]:
        hubs = [s for s in spread(cities, first) if s["ms"] is not None]
        if not hubs:
            continue
        best = min(hubs, key=lambda s: s["ms"])
        around = sorted((s for s in cities if s["ms"] is not None), key=lambda s: km(best["at"], s["at"]))[:second]
        found = min(around + [best], key=lambda s: s["ms"])
        verdict = "the soonest of all" if found["city"] == answered[0]["city"] else f'not the soonest ({answered[0]["ms"]} ms)'
        print(f'  {first} far apart, then the {second} nearest the best of them: {found["name"]} at {found["ms"]} ms, {verdict}; {first + second} pings')


if __name__ == "__main__":
    main()

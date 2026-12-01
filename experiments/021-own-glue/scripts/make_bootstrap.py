"""Make the short list of Nord's servers that is built into the service.

    python -I -B scripts/make_bootstrap.py [folder for the download]

Writes `harness/service/bootstrap.bin` (what the service compiles in, in
the form `store.rs` reads: its test checks it) and
`harness/service/bootstrap.txt` (the same servers in words, for whoever
reviews the change). Both are committed: the build fetches nothing.

What it is for (owner, 2026-11-30): a service that has never connected
has no copy of Nord's list, and must ask Nord's API from its own
address for its first server. With a few servers built in, it need
not: it can connect to one, and fetch the list through the tunnel.

What is kept of each server: its address, its public key, Nord's
number for it, its name, and its city (Nord's numbers for country and
city, the place on the map, the name). The key is what makes this safe
and not merely convenient: the tunnel comes up only with the holder of
that key, so a built-in server is vouched for by the program itself,
as far as the program is what we built.

Which servers. One in every city where Nord has machines, so that a
search by timing made before any connection can find the city that is
really nearest, and not the nearest of a few (owner, 2026-11-30: the
first list had 24 cities, Los Angeles among them and San Francisco
not, and a search from beside San Francisco found Los Angeles). A
second in each of 24 cities far from one another, for the first
connection: some city is then near with a server to spare. In a city,
servers made
between three months and a year ago come first: comparing Nord's list
of 2026-11-22 with that of 2026-11-30, 2.3% of those had gone, against
4.4% of older ones (the README has the table). Older is not safer
here: the old ones are what Nord is retiring. The two are taken from
different networks where the city has more than one, and otherwise by
Nord's number, lowest first, so that the same list of Nord's gives the
same file.

One anonymous request to api.nordvpn.com. Run it when a release is
made; a list a year old is mostly dead servers, which costs a wait
and then a question to Nord, as before there was any list.
"""

import base64
import datetime
import json
import math
import pathlib
import struct
import subprocess
import sys
import time

API = "https://api.nordvpn.com/v1/servers"
WIREGUARD = 35
CITIES = 24
PER_CITY = 2
FIELDS = [
    "servers.id",
    "servers.created_at",
    "servers.station",
    "servers.hostname",
    "servers.technologies.id",
    "servers.technologies.metadata",
    "servers.locations.latitude",
    "servers.locations.longitude",
    "servers.locations.country.id",
    "servers.locations.country.name",
    "servers.locations.country.city.id",
    "servers.locations.country.city.name",
    "servers.locations.country.subdivision.code",
    "servers.specifications.identifier",
    "servers.groups.identifier",
]
# Standard and peer-to-peer, and Nord's four regions: an ordinary server.
ORDINARY = {"legacy_standard", "legacy_p2p", "the_americas", "europe", "asia_pacific", "africa_the_middle_east_and_india"}
SUFFIX = ".nordvpn.com"


def km(a: tuple[float, float], b: tuple[float, float]) -> float:
    (lat1, lon1), (lat2, lon2) = (tuple(map(math.radians, p)) for p in (a, b))
    h = math.sin((lat2 - lat1) / 2) ** 2 + math.cos(lat1) * math.cos(lat2) * math.sin((lon2 - lon1) / 2) ** 2
    return 2 * 6371 * math.asin(math.sqrt(h))


def usable(server: dict, today: datetime.date) -> dict | None:
    """What is kept of a server, or None for one that is not ordinary,
    not where it says, or not whole."""
    try:
        groups = {g["identifier"] for g in server.get("groups", [])}
        if "legacy_standard" not in groups or not groups <= ORDINARY:
            return None
        if any(s["identifier"] == "virtual_location" for s in server.get("specifications", [])):
            return None
        key = next(m["value"] for t in server["technologies"] if t["id"] == WIREGUARD for m in t["metadata"] if m["name"] == "public_key")
        key = base64.b64decode(key, validate=True)
        place = server["locations"][0]
        country, city = place["country"], place["country"]["city"]
        code = (country.get("subdivision") or {}).get("code") or ""
        address = bytes(int(part) for part in server["station"].split("."))
        name = server["hostname"]
        if len(key) != 32 or len(address) != 4 or not name.endswith(SUFFIX) or not name.isascii():
            return None
        made = datetime.date.fromisoformat(server["created_at"][:10])
        return {
            "id": int(server["id"]),
            "address": address,
            "key": key,
            "name": name,
            "country": int(country["id"]),
            "city": int(city["id"]),
            "at": (float(place["latitude"]), float(place["longitude"])),
            "place": f'{country["name"]}, {city["name"]}' + (f", {code}" if code else ""),
            "made": made,
            "age": (today - made).days,
        }
    except (KeyError, IndexError, StopIteration, TypeError, ValueError):
        return None


def choose(servers: list[dict]) -> list[dict]:
    by_city: dict[int, list[dict]] = {}
    for s in servers:
        by_city.setdefault(s["city"], []).append(s)
    # Cities far from one another: the one with most servers, then each
    # time the one farthest from all chosen so far.
    spread = [max(by_city, key=lambda c: (len(by_city[c]), -c))]
    while len(spread) < min(CITIES, len(by_city)):
        spread.append(max((c for c in by_city if c not in spread), key=lambda c: (min(km(by_city[c][0]["at"], by_city[o][0]["at"]) for o in spread), -c)))
    out = []
    # Those first, then every other city, by Nord's number.
    for city in spread + sorted(c for c in by_city if c not in spread):
        # Three months to a year old first; then by Nord's number.
        # Age counts before network: a server of the right age on the
        # same network as the first is taken before an old one on another.
        picked: list[dict] = []
        while len(picked) < min(PER_CITY if city in spread else 1, len(by_city[city])):
            rest = [s for s in by_city[city] if s not in picked]
            picked.append(min(rest, key=lambda s: (not 90 <= s["age"] <= 365, any(p["address"][:2] == s["address"][:2] for p in picked), s["id"])))
        out += picked
    return out


def pack(servers: list[dict], made: int) -> bytes:
    """As `store.rs` packs: see the layout at its top."""
    places: list[tuple] = []
    body = b""
    for s in servers:
        place = (s["country"], s["city"], s["at"], s["place"])
        if place not in places:
            places.append(place)
        short = s["name"][: -len(SUFFIX)].encode("ascii")
        # Load unknown: 50. Kind: an ordinary server whose name is cut short (16).
        body += s["address"] + s["key"] + struct.pack("<IHBBB", s["id"], places.index(place), 50, 16, len(short)) + short
    out = b"smugaSL1" + struct.pack("<IHI", made, len(places), len(servers))
    for country, city, (lat, lon), name in places:
        text = name.encode("utf-8")[:255]
        out += struct.pack("<HIhhB", country, city, int(lat * 100), int(lon * 100), len(text)) + text
    return out + body


def main() -> None:
    here = pathlib.Path(__file__).resolve().parent.parent
    folder = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    folder.mkdir(parents=True, exist_ok=True)
    fields = "".join(f"&fields[{f}]" for f in FIELDS)
    url = f"{API}?limit=16384&filters[servers_technologies][id]={WIREGUARD}&filters[servers_technologies][pivot][status]=online{fields}"
    got = folder / "bootstrap-source.json"
    subprocess.run(["curl", "-s", "-g", "--fail", "--compressed", "--max-time", "180", "-o", str(got), url], check=True)
    today = datetime.datetime.now(datetime.timezone.utc).date()
    listed = json.loads(got.read_text(encoding="utf-8"))
    servers = [s for s in (usable(d, today) for d in listed) if s]
    chosen = choose(servers)
    target = here / "harness" / "service"
    (target / "bootstrap.bin").write_bytes(pack(chosen, int(time.time())))
    lines = [f"# Made {today} by scripts/make_bootstrap.py from {len(listed)} servers Nord listed, {len(servers)} of them ordinary and where they say.", "# name, address, place, made"]
    lines += [f'{s["name"]}\t{".".join(map(str, s["address"]))}\t{s["place"]}\t{s["made"]}' for s in chosen]
    (target / "bootstrap.txt").write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    ages = sorted(s["age"] for s in chosen)
    print(f"{len(chosen)} servers in {len({s['city'] for s in chosen})} cities, {len((target / 'bootstrap.bin').read_bytes())} bytes; made {ages[0]} to {ages[-1]} days ago, middle {ages[len(ages) // 2]}")


if __name__ == "__main__":
    main()

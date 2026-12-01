"""Who can tell this computer the address the internet sees it by, how
fast, and do they agree?

    python -I -B scripts/wan_address.py

A measurement, not part of any program (owner, 2026-11-30: "WAN address
signal is good ... which STUN servers should we trust for this? For
speed and privacy and reliability"). Two kinds of source:

  STUN   one small UDP packet out, one back, saying the address it came
         from. Nothing vouches for the answer: whoever carries the
         packets can write another.
  HTTPS  a page of Cloudflare's that says the same, at addresses the
         service already asks its DNS questions of. The answer is
         vouched for as any web page is.

Each is asked five times. THE ADDRESS IS NEVER PRINTED: sources are
compared with one another, and what is shown is whether they agree.
"""

import hashlib
import os
import socket
import struct
import subprocess
import time

STUN = [
    ("stun.cloudflare.com", 3478),
    ("stun.l.google.com", 19302),
    ("stun1.l.google.com", 19302),
    ("stun2.l.google.com", 19302),
    ("global.stun.twilio.com", 3478),
    ("stun.nextcloud.com", 3478),
    ("stun.sipgate.net", 3478),
    ("stun.syncthing.net", 3478),
    ("stun.voip.blackberry.com", 3478),
    ("stun.zoom.us", 3478),
    ("stun.framasoft.org", 3478),
    ("stun.1und1.de", 3478),
    ("stun.t-online.de", 3478),
    ("stun.stunprotocol.org", 3478),
    ("stun.ekiga.net", 3478),
]
HTTPS = ["https://1.1.1.1/cdn-cgi/trace", "https://1.0.0.1/cdn-cgi/trace", "https://cloudflare-dns.com/cdn-cgi/trace"]
COOKIE = 0x2112A442


def stun(address: str, port: int) -> tuple[str | None, float | None]:
    """The address a STUN server says we come from, and how long it took."""
    asked = struct.pack(">HHI", 1, 0, COOKIE) + os.urandom(12)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(1.5)
        started = time.monotonic()
        try:
            s.sendto(asked, (address, port))
            reply, _ = s.recvfrom(600)
        except OSError:
            return None, None
        took = (time.monotonic() - started) * 1000
    if len(reply) < 20 or reply[4:20] != asked[4:20] or reply[:2] != b"\x01\x01":
        return None, None
    at = 20
    while at + 4 <= len(reply):
        kind, length = struct.unpack(">HH", reply[at : at + 4])
        value = reply[at + 4 : at + 4 + length]
        # XOR-MAPPED-ADDRESS (0x0020), IPv4: the address under the cookie.
        if kind == 0x0020 and length >= 8 and value[1] == 1:
            number = struct.unpack(">I", value[4:8])[0] ^ COOKIE
            return socket.inet_ntoa(struct.pack(">I", number)), took
        # MAPPED-ADDRESS (0x0001), as older servers give it.
        if kind == 0x0001 and length >= 8 and value[1] == 1:
            return socket.inet_ntoa(value[4:8]), took
        at += 4 + length + (-length % 4)
    return None, None


def page(url: str) -> tuple[str | None, float | None]:
    started = time.monotonic()
    done = subprocess.run(["curl", "-s", "--max-time", "5", url], capture_output=True, text=True)
    took = (time.monotonic() - started) * 1000
    for line in done.stdout.splitlines():
        if line.startswith("ip="):
            return line[3:].strip(), took
    return None, None


def main() -> None:
    # What the sources are compared by: not the address, a mark of it
    # that means nothing outside this run.
    salt = os.urandom(16)
    mark = lambda address: hashlib.sha256(salt + address.encode()).hexdigest()[:6]
    seen: dict[str, list[str]] = {}
    print(f'{"":30} answered  quickest  middle   says')
    rows = []
    for name, port in STUN:
        try:
            resolved = socket.gethostbyname(name)
        except OSError:
            print(f"{name:30} name not found")
            continue
        tries = [stun(resolved, port) for _ in range(5)]
        rows.append((f"{name}:{port}", tries))
    for url in HTTPS:
        rows.append((url.replace("https://", "").replace("/cdn-cgi/trace", " (HTTPS)"), [page(url) for _ in range(5)]))
    for name, tries in rows:
        times = sorted(t for _, t in tries if t is not None)
        said = {mark(a) for a, _ in tries if a}
        for m in said:
            seen.setdefault(m, []).append(name)
        if not times:
            print(f"{name:30} 0 of 5")
            continue
        v6 = any(a and ":" in a for a, _ in tries)
        print(f"{name:30} {len(times)} of 5   {times[0]:5.0f} ms  {times[len(times) // 2]:5.0f} ms  {'an IPv6 address' if v6 else 'address ' + '/'.join(sorted(said))}")
    print(f"\ndifferent addresses said: {len(seen)}")
    for m, names in seen.items():
        print(f"  address {m}: {len(names)} sources")


if __name__ == "__main__":
    main()

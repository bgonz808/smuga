"""What public resolvers say of themselves in DNS: for each name, the SVCB
record at _dns.<name> (RFC 9461; RFC 9462 section 5, "Discovery Using
Resolver Names"), the HTTPS record at <name> (RFC 9460), and its IPv4
addresses. Asked of a `resolvelab serve` on loopback, which asks its own
encrypted resolvers. Standard library only.

python -I -B scripts/svcb_probe.py <port> [--json out.json] [name ...]
"""

import json
import random
import socket
import struct
import sys

CANDIDATES = [
    "dns.quad9.net", "dns11.quad9.net", "cloudflare-dns.com", "one.one.one.one", "dns.google",
    "dns.adguard-dns.com", "unfiltered.adguard-dns.com", "dns.nextdns.io", "dns.mullvad.net",
    "base.dns.mullvad.net", "dns.controld.com", "freedns.controld.com", "doh.dns.sb", "dot.sb",
    "unfiltered.joindns4.eu", "protective.joindns4.eu", "dns.digitale-gesellschaft.ch",
    "doh.libredns.gr", "dns.switch.ch", "private.canadianshield.cira.ca", "doh.opendns.com",
    "dns.alidns.com", "doh.pub", "dns0.eu", "dns.njal.la", "doh.applied-privacy.net",
]
ALPN, NO_DEFAULT_ALPN, PORT, IPV4HINT, ECH, IPV6HINT, DOHPATH = 1, 2, 3, 4, 5, 6, 7


def question(name: str, kind: int) -> bytes:
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.rstrip(".").split("."))
    return struct.pack(">HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">HH", kind, 1)


def read_name(m: bytes, i: int) -> tuple:
    labels, jumped, end = [], False, i
    while True:
        n = m[i]
        if n == 0:
            i += 1
            break
        if n & 0xC0 == 0xC0:
            if not jumped:
                end = i + 2
            i, jumped = struct.unpack_from(">H", m, i)[0] & 0x3FFF, True
            continue
        labels.append(m[i + 1:i + 1 + n].decode(errors="replace"))
        i += 1 + n
    return ".".join(labels) or ".", (end if jumped else i)


def svcb(m: bytes, i: int, end: int) -> dict:
    priority = struct.unpack_from(">H", m, i)[0]
    target, i = read_name(m, i + 2)
    out = {"priority": priority, "target": target}
    while i < end:
        key, length = struct.unpack_from(">HH", m, i)
        v = m[i + 4:i + 4 + length]
        i += 4 + length
        if key == ALPN:
            ids, j = [], 0
            while j < len(v):
                ids.append(v[j + 1:j + 1 + v[j]].decode(errors="replace"))
                j += 1 + v[j]
            out["alpn"] = ids
        elif key == NO_DEFAULT_ALPN:
            out["no-default-alpn"] = True
        elif key == PORT:
            out["port"] = struct.unpack(">H", v)[0]
        elif key == IPV4HINT:
            out["ipv4hint"] = [socket.inet_ntoa(v[j:j + 4]) for j in range(0, len(v), 4)]
        elif key == IPV6HINT:
            out["ipv6hint"] = len(v) // 16
        elif key == DOHPATH:
            out["dohpath"] = v.decode(errors="replace")
        elif key == ECH:
            out["ech"] = len(v)
        else:
            out[f"key{key}"] = len(v)
    return out


def ask(port: int, name: str, kind: int) -> tuple:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(6)
        s.sendto(question(name, kind), ("127.0.0.1", port))
        try:
            m, _ = s.recvfrom(65535)
        except TimeoutError:
            return "no reply", []
    code = m[3] & 15
    qd, an = struct.unpack_from(">HH", m, 4)
    i = 12
    for _ in range(qd):
        _, i = read_name(m, i)
        i += 4
    records = []
    for _ in range(an):
        _, i = read_name(m, i)
        t, _, _, length = struct.unpack_from(">HHIH", m, i)
        i += 10
        if t in (64, 65):
            records.append(svcb(m, i, i + length))
        elif t == 1:
            records.append({"a": socket.inet_ntoa(m[i:i + 4])})
        elif t == 5:
            records.append({"cname": read_name(m, i)[0]})
        i += length
    return {0: "ok", 2: "SERVFAIL", 3: "no such name"}.get(code, f"rcode {code}"), records


def main() -> None:
    port = int(sys.argv[1])
    rest = sys.argv[2:]
    out_path = None
    if rest[:1] == ["--json"]:
        out_path, rest = rest[1], rest[2:]
    names = rest or CANDIDATES
    found = {}
    for name in names:
        dns_code, dns = ask(port, "_dns." + name, 64)
        https_code, https = ask(port, name, 65)
        a_code, a = ask(port, name, 1)
        found[name] = {"_dns SVCB": [dns_code, dns], "HTTPS": [https_code, https], "A": [a_code, a]}
        svcb_alpn = sorted({x for r in dns for x in r.get("alpn", [])})
        paths = sorted({r["dohpath"] for r in dns if "dohpath" in r})
        https_alpn = sorted({x for r in https for x in r.get("alpn", [])})
        addresses = [r["a"] for r in a if "a" in r]
        print(f"{name:32} _dns SVCB: {dns_code if not dns else ','.join(svcb_alpn) or '(no alpn)'}{' ' + ' '.join(paths) if paths else ''}"
              f" | HTTPS: {https_code if not https else ','.join(https_alpn) or '(no alpn)'}"
              f" | A: {' '.join(addresses[:2]) if addresses else a_code}", flush=True)
    if out_path:
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(found, f, indent=1)


if __name__ == "__main__":
    main()

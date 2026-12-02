"""What left the virtual machine: read the recording that vm-leak-lab.ps1 made.

    python -I -B scripts/wire_check.py <leak-wire.pcapng> <the run's log> [<leak-resolver.txt>]

The recording is every packet on the guest's network adapter while
Windows was asked for names that must stay on the computer, each
carrying the word `zzleak7q`, and then for public names. The log has
the moment each part began and ended (lines starting MARK), by the
guest's own clock, which is also the recording's.

It says, for each part of the run:

  - where packets went, by kind of destination (a resolver of ours, the
    local network's own name services, port 53 anywhere, the rest);
  - every packet in which the word can be read, as it stands or in the
    spelling NetBIOS gives names: a name that left the machine in the
    clear, and by which door.

What it cannot say: what is inside the HTTPS to the resolvers. For that
the resolver's own list is read, if given: which of its questions it
answered here and which it asked about.

Addresses are not printed, but for the three resolvers and the
well-known multicast groups. A recording is not for the repository.
"""

import ipaddress
import re
import struct
import sys

WORD = b"zzleak7q"
RESOLVERS = {"1.1.1.1": "cloudflare", "9.9.9.9": "quad9", "185.222.222.222": "dnssb"}


def netbios(text: bytes) -> bytes:
    """A name as NetBIOS writes it on the wire: each half of each byte as a letter from A."""
    return bytes(b for c in text.upper() for b in (0x41 + (c >> 4), 0x41 + (c & 15)))


def packets(data: bytes):
    """Each packet of a pcapng file: its time in seconds and its bytes."""
    at, little, resolution = 0, True, {}
    interfaces = 0
    while at + 12 <= len(data):
        kind = data[at : at + 4]
        if kind == b"\x0a\x0d\x0d\x0a":
            little = data[at + 8 : at + 12] == b"\x4d\x3c\x2b\x1a"
            interfaces = 0
        order = "<" if little else ">"
        (length,) = struct.unpack(order + "I", data[at + 4 : at + 8])
        if length < 12 or at + length > len(data):
            break
        body = data[at + 8 : at + length - 4]
        (number,) = struct.unpack(order + "I", kind) if kind != b"\x0a\x0d\x0d\x0a" else (0x0A0D0D0A,)
        if number == 1:
            # An interface: its clock's step is among its options (9), a millionth of a second if unsaid.
            step, option = 1e-6, 8
            while option + 4 <= len(body):
                code, size = struct.unpack(order + "HH", body[option : option + 4])
                if code == 0:
                    break
                if code == 9 and size >= 1:
                    raw = body[option + 4]
                    step = 2.0 ** -(raw & 0x7F) if raw & 0x80 else 10.0 ** -raw
                option += 4 + (size + 3) // 4 * 4
            resolution[interfaces] = step
            interfaces += 1
        elif number == 6 and len(body) >= 20:
            interface, high, low, captured, _ = struct.unpack(order + "IIIII", body[:20])
            yield ((high << 32) | low) * resolution.get(interface, 1e-6), body[20 : 20 + captured]
        at += length


def read(frame: bytes):
    """(protocol, source, destination, destination port) of an Ethernet frame, as far as it can be told."""
    if len(frame) < 14:
        return ("short", None, None, 0)
    kind, at = struct.unpack(">H", frame[12:14])[0], 14
    if kind == 0x8100 and len(frame) >= 18:
        kind, at = struct.unpack(">H", frame[16:18])[0], 18
    if kind == 0x0800 and len(frame) >= at + 20:
        header = (frame[at] & 15) * 4
        protocol, source, destination = frame[at + 9], frame[at + 12 : at + 16], frame[at + 16 : at + 20]
        rest = at + header
    elif kind == 0x86DD and len(frame) >= at + 40:
        protocol, source, destination = frame[at + 6], frame[at + 8 : at + 24], frame[at + 24 : at + 40]
        rest = at + 40
    else:
        return ({0x0806: "ARP"}.get(kind, f"ethertype {kind:04x}"), None, None, 0)
    name = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6", 2: "IGMP"}.get(protocol, f"protocol {protocol}")
    port = struct.unpack(">H", frame[rest + 2 : rest + 4])[0] if protocol in (6, 17) and len(frame) >= rest + 4 else 0
    return (name, ipaddress.ip_address(source), ipaddress.ip_address(destination), port)


def door(protocol, source, destination, port) -> str:
    """Where a packet was going, in words."""
    if destination is None:
        return protocol
    text = str(destination)
    services = {5355: "LLMNR (the local network asked for a name)", 5353: "mDNS (the local network asked for a name)", 137: "NetBIOS names (the local network asked for a name)", 1900: "SSDP", 67: "DHCP", 68: "DHCP", 547: "DHCPv6", 546: "DHCPv6", 123: "NTP"}
    if text in RESOLVERS:
        return f"{protocol} {port} to {RESOLVERS[text]}, a resolver of ours"
    if str(source) in RESOLVERS:
        return f"{protocol} back from {RESOLVERS[str(source)]}, a resolver of ours"
    if port == 53:
        where = "a private address" if destination.is_private else "a public address"
        return f"{protocol} 53, plain DNS, to {where}"
    if protocol in ("UDP", "TCP") and port in services and (destination.is_multicast or destination.is_private or text == "255.255.255.255"):
        return f"{protocol} {port}: {services[port]}"
    if destination.is_multicast or text == "255.255.255.255":
        return f"{protocol} to everybody on the local network"
    if destination.is_private or destination.is_link_local:
        return f"{protocol} to a private address"
    return f"{protocol} {port or ''} to a public address that is not a resolver of ours".replace("  ", " ")


def main() -> None:
    if len(sys.argv) < 3:
        sys.exit(__doc__)
    data = open(sys.argv[1], "rb").read()
    marks = [(m.group(1), float(m.group(2))) for m in re.finditer(r"MARK (.+?) (\d+\.\d+)", open(sys.argv[2], encoding="utf-8", errors="replace").read())]
    parts = []
    for (what, when), (_, until) in zip(marks[::2], marks[1::2]):
        parts.append((what.replace(" begins", ""), when, until))
    if not parts:
        sys.exit("no MARK lines in the log: the run did not get as far as asking")

    def part_of(when: float) -> str:
        return next((name for name, start, end in parts if start <= when <= end), "between the parts")

    words = [WORD, netbios(WORD)]
    doors: dict = {}
    seen: dict = {}
    last = (None, 0.0)
    total = 0
    for when, frame in packets(data):
        # The monitor can record one packet at more than one point on its way: once is enough.
        if last[0] == frame and when - last[1] < 0.002:
            continue
        last = (frame, when)
        total += 1
        part = part_of(when)
        to = door(*read(frame))
        doors.setdefault(part, {}).setdefault(to, 0)
        doors[part][to] += 1
        lowered = frame.lower()
        for word in words:
            where = lowered.find(word.lower())
            if where >= 0:
                # The name as it can be read, around the word.
                around = frame[max(0, where - 2) : where + 40]
                readable = re.sub(rb"[^ -~]", b".", around).decode()
                seen.setdefault(part, {}).setdefault(to, [])
                if readable not in seen[part][to]:
                    seen[part][to].append(readable)

    print(f"{total} packets in the recording; {len(parts)} parts marked")
    for name, start, end in parts:
        print(f"\n== {name} ({end - start:.1f} s)")
        for to, count in sorted(doors.get(name, {}).items(), key=lambda item: -item[1]):
            print(f"  {count:5}  {to}")
        if name in seen:
            print("  THE WORD CAN BE READ on the wire:")
            for to, names in seen[name].items():
                print(f"    by {to}: {len(names)} different packets' worth; the first: {names[:4]}")
        else:
            print("  the word cannot be read in any packet")
    other = {k: v for k, v in doors.items() if k == "between the parts"}
    if other:
        print(f"\n== between the parts: {sum(other['between the parts'].values())} packets (not listed)")

    plain = sum(count for part in doors.values() for to, count in part.items() if "plain DNS" in to)
    print(f"\nplain DNS (port 53) on the adapter, in the whole recording: {plain} packets")
    leaked = sorted({to for part in seen.values() for to in part})
    print("the word left the machine by: " + ("; ".join(leaked) if leaked else "no door at all"))

    if len(sys.argv) > 3:
        asked = [line.strip() for line in open(sys.argv[3], encoding="utf-8", errors="replace") if "zzleak7q" in line.lower()]
        here = sum(1 for line in asked if ": Here," in line)
        print(f"\nthe resolver's own list: {len(asked)} questions with the word in them, {here} answered here, {len(asked) - here} otherwise")
        for line in [line for line in asked if ": Here," not in line][:10]:
            print("   NOT answered here: " + line[:140])


if __name__ == "__main__":
    main()

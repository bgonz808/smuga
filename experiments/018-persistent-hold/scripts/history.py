"""Print the service's measurement history.

The file is `data\secret\history` in the install folder, readable only
by administrators: run this from an elevated prompt, or on a copy.
Format: the four bytes "SMH2", then 12-byte records, little-endian:
time (u32, Unix seconds), kind in the low four bits and flags in the high
four (u8), value (u16), server (5 bytes: two letters and a 24-bit number,
or a zero byte and a 32-bit hash for names of another shape).
"""
import struct
import sys
import time

KINDS = {1: "load_%", 2: "tunnel_ping_ms", 3: "resolver_connect_ms", 4: "gateway_ping_ms",
         5: "handshake_ms", 6: "api_request_ms", 7: "connect_ms", 8: "switch_ms"}

path = sys.argv[1] if len(sys.argv) > 1 else r"C:\Program Files\smuga-poc\data\secret\history"
data = open(path, "rb").read()
if data[:4] != b"SMH2":
    sys.exit("not a history file in the current format")
data = data[4:]
for at, tag, value, name in struct.iter_unpack("<IBH5s", data[: len(data) // 12 * 12]):
    kind, flags = tag & 15, tag >> 4
    if name[0]:
        server = name[:2].decode("ascii") + str(int.from_bytes(name[2:], "little"))
    else:
        server = "#" + name[1:].hex()
    when = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(at))
    note = " local-link-suspect" if flags & 1 else ""
    print(f"{when}Z {server:12} {KINDS.get(kind, kind):20} {value}{note}")

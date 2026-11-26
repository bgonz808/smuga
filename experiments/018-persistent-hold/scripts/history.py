"""Print the service's measurement history.

The file is `data\secret\history` in the install folder, readable only
by administrators: run this from an elevated prompt, or on a copy.
Format: 20-byte records, little-endian: time (u32, Unix seconds),
kind (u8), flags (u8), value (u16), server name (12 bytes, NUL padded).
"""
import struct
import sys
import time

KINDS = {1: "load_%", 2: "tunnel_ping_ms", 3: "resolver_connect_ms", 4: "gateway_ping_ms",
         5: "handshake_ms", 6: "api_request_ms", 7: "connect_ms", 8: "switch_ms"}

path = sys.argv[1] if len(sys.argv) > 1 else r"C:\Program Files\smuga-poc\data\secret\history"
data = open(path, "rb").read()
for at, kind, flags, value, name in struct.iter_unpack("<IBBH12s", data[: len(data) // 20 * 20]):
    when = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(at))
    note = " local-link-suspect" if flags & 1 else ""
    print(f"{when}Z {name.rstrip(bytes(1)).decode('ascii', 'replace'):12} {KINDS.get(kind, kind):20} {value}{note}")

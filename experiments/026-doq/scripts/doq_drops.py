"""Ask a local `resolvelab serve` N new names, one at a time or all at once.

python -I -B scripts/doq_drops.py <port> <seq|burst> <n>
(with `resolvelab.exe serve 127.0.0.1:<port> <seconds> <word>` running;
RESOLVELAB_TRACE=1 on the program says, on its standard error, which
streams were asked again and which answered)
Prints how many came back without an answer (SERVFAIL or nothing within 4 s).
Names are new random labels under a few signed zones, so none is in memory.
"""

import random
import socket
import string
import struct
import sys
import threading
import time

PORT, MODE, N = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
ZONES = ["example.com", "example.org", "example.net", "ietf.org", "iana.org", "isc.org", "nlnetlabs.nl"]


def question(name: str) -> bytes:
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return struct.pack(">HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">HH", 1, 1)


def ask(name: str, out: list) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(4)
        began = time.perf_counter()
        s.sendto(question(name), ("127.0.0.1", PORT))
        try:
            m, _ = s.recvfrom(65535)
            out.append((m[3] & 15, time.perf_counter() - began))
        except TimeoutError:
            out.append((-1, 4.0))


names = ["q" + "".join(random.choices(string.ascii_lowercase, k=10)) + "." + random.choice(ZONES) for _ in range(N)]
out: list = []
began = time.perf_counter()
if MODE == "seq":
    for n in names:
        ask(n, out)
else:
    threads = [threading.Thread(target=ask, args=(n, out)) for n in names]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
lost = sum(1 for code, _ in out if code in (-1, 2))
slow = sorted(t for _, t in out)
print(f"{MODE} {N}: {lost} without an answer; middle {slow[len(slow) // 2] * 1000:.0f} ms; whole run {time.perf_counter() - began:.1f} s")

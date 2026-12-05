"""Which TLS key-exchange groups each connection in a packet capture
offered and agreed: from the ClientHello (supported_groups, key_share)
and the ServerHello (key_share), both sent in the clear in TLS 1.3. For
the Schannel post-quantum test (vm-schannel-pq-lab.ps1). Reads pcapng
(as `pktmon etl2pcap` writes it), Ethernet and IPv4, TCP to port 443;
puts each direction's first bytes back together, so that a ClientHello
longer than one segment (a post-quantum key share is 1,216 bytes) is
read whole. Standard library only.

python -I -B tls_groups.py <capture.pcapng>...
"""

import struct
import sys

GROUPS = {
    0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1", 0x001D: "x25519", 0x001E: "x448",
    0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
}
# A HelloRetryRequest is a ServerHello with this random (RFC 8446, 4.1.3).
HRR = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")


def name(g: int) -> str:
    return GROUPS.get(g, f"0x{g:04X}")


def packets(path: str):
    data = open(path, "rb").read()
    i, end, linktypes = 0, "<", []
    while i + 12 <= len(data):
        btype = struct.unpack_from(end + "I", data, i)[0]
        if btype == 0x0A0D0D0A:
            end = "<" if struct.unpack_from("<I", data, i + 8)[0] == 0x1A2B3C4D else ">"
            linktypes = []
        blen = struct.unpack_from(end + "I", data, i + 4)[0]
        if blen < 12:
            break
        if btype == 1:
            linktypes.append(struct.unpack_from(end + "H", data, i + 8)[0])
        elif btype == 6:
            iface, _, _, caplen = struct.unpack_from(end + "IIII", data, i + 8)
            if iface < len(linktypes) and linktypes[iface] == 1:
                yield data[i + 28:i + 28 + caplen]
        i += blen


def tcp_segments(path: str):
    for frame in packets(path):
        off, etype = 14, struct.unpack_from(">H", frame, 12)[0]
        while etype == 0x8100:
            etype = struct.unpack_from(">H", frame, off + 2)[0]
            off += 4
        if etype != 0x0800 or len(frame) < off + 20:
            continue
        ihl = (frame[off] & 15) * 4
        if frame[off + 9] != 6:
            continue
        total = struct.unpack_from(">H", frame, off + 2)[0]
        src, dst = ".".join(map(str, frame[off + 12:off + 16])), ".".join(map(str, frame[off + 16:off + 20]))
        t = off + ihl
        sport, dport, seq = struct.unpack_from(">HHI", frame, t)
        doff = (frame[t + 12] >> 4) * 4
        payload = frame[t + doff:off + total]
        if payload and 443 in (sport, dport):
            yield (src, sport, dst, dport), seq, payload


def streams(path: str) -> dict:
    by: dict = {}
    for key, seq, payload in tcp_segments(path):
        by.setdefault(key, {})[seq] = payload
    out = {}
    for key, segs in by.items():
        seqs = sorted(segs)
        data, nxt = bytearray(), seqs[0]
        for s in seqs:
            if s == nxt:
                data += segs[s]
                nxt = (s + len(segs[s])) & 0xFFFFFFFF
            elif s > nxt:
                break
        out[key] = bytes(data)
    return out


def handshake(stream: bytes) -> bytes:
    """The handshake bytes of the first records (type 22)."""
    out, i = bytearray(), 0
    while i + 5 <= len(stream) and stream[i] == 22:
        n = struct.unpack_from(">H", stream, i + 3)[0]
        out += stream[i + 5:i + 5 + n]
        i += 5 + n
    return bytes(out)


def extensions(msg: bytes, client: bool) -> dict:
    i = 4 + 2 + 32
    i += 1 + msg[i]
    if client:
        i += 2 + struct.unpack_from(">H", msg, i)[0]
        i += 1 + msg[i]
    else:
        i += 2 + 1
    end = i + 2 + struct.unpack_from(">H", msg, i)[0]
    i += 2
    ext = {}
    while i + 4 <= end:
        t, n = struct.unpack_from(">HH", msg, i)
        ext[t] = msg[i + 4:i + 4 + n]
        i += 4 + n
    return ext


def client_groups(msg: bytes) -> tuple:
    ext = extensions(msg, True)
    supported, shares = [], []
    if 0x000A in ext:
        v = ext[0x000A]
        supported = [struct.unpack_from(">H", v, 2 + 2 * k)[0] for k in range(struct.unpack_from(">H", v, 0)[0] // 2)]
    if 0x0033 in ext:
        v, j = ext[0x0033], 2
        while j + 4 <= len(v):
            g, n = struct.unpack_from(">HH", v, j)
            shares.append((g, n))
            j += 4 + n
    return supported, shares


def server_group(msg: bytes) -> str:
    random = msg[6:38]
    ext = extensions(msg, False)
    if 0x0033 not in ext:
        return "(no key_share: not TLS 1.3?)"
    g = struct.unpack_from(">H", ext[0x0033], 0)[0]
    return f"{name(g)} (a HelloRetryRequest: asks for this one)" if random == HRR else name(g)


def main() -> None:
    for path in sys.argv[1:]:
        print(f"== {path}")
        all_streams = streams(path)
        # Each server's reply, the ClientHello beside it if it was caught
        # (a capture at the network card can miss a large one, which the
        # card cuts into packets itself: the post-quantum run did).
        for (src, sport, dst, dport), data in sorted(all_streams.items()):
            if sport != 443:
                continue
            reply = handshake(data)
            if len(reply) < 4 or reply[0] != 2:
                continue
            agreed = server_group(reply)
            hello = handshake(all_streams.get((dst, dport, src, sport), b""))
            if len(hello) >= 4 and hello[0] == 1:
                supported, shares = client_groups(hello)
                offered = (f"offered key shares {', '.join(f'{name(g)} ({n} bytes)' for g, n in shares) or '-'}; "
                           f"supported groups {', '.join(map(name, supported)) or '-'}")
            else:
                offered = "ClientHello not in the capture"
            print(f"  {src}: server took {agreed} (ServerHello {len(reply)} bytes); {offered}")


if __name__ == "__main__":
    main()

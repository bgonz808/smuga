"""A DNS-over-HTTPS server that misbehaves on purpose, one way at a time.

    python -I -B hostile_doh.py MODE CERT KEY [--port 443] [--http1] [--log FILE]

For experiment 023's test of a hostile resolver (scripts/vm-hostile-lab.ps1),
run inside the virtual machine only, on its own loopback address, under a
certificate for `hostile.test` from a test authority installed in that
machine alone. The resolver under test is the lab build made for it
(`./build.sh hostile`); every other build refuses this server's
certificate as interception, and the first mode shows that.

Python's standard library, and `h2` (with `hpack`, `hyperframe`) for
HTTP/2. With `--http1` only HTTP/1.1 is offered.

Modes (what is done with each question; an `A` answer, where one is
given, is 192.0.2.10, an address set aside for documentation):

    good        a proper answer
    silent      the request is taken and nothing is ever sent back
    slow        the headers at once, then the body one byte a second
    endless     a body that never ends (said to be a gigabyte long)
    bomb        gzip, 100 MB of zeros packed into about 100 kB
    redirect    301 to another resolver
    html        200, a web page instead of a DNS message
    other       a well-formed answer, about another name
    private     the asked-for name given 192.168.1.10
    hugettl     a TTL with its highest bit set (68 years)
    truncated   "ask again by TCP" (TC), nothing in it
    many        2,000 addresses in one answer
    toobig      an answer longer than a DNS message may be (70,000 bytes)
    nxdomain    "no such name" for everything
"""

import argparse
import gzip
import socket
import ssl
import struct
import sys
import threading
import time

MODES = ("good", "silent", "slow", "endless", "bomb", "redirect", "html", "other", "private", "hugettl", "truncated", "many", "toobig", "nxdomain")
KIND = "application/dns-message"


def log(text: str) -> None:
    print(f"{time.strftime('%H:%M:%S')} {text}", flush=True)


def question(query: bytes) -> tuple[bytes, int, int]:
    """The question section's bytes, its kind, and where it ends."""
    at = 12
    while query[at] != 0:
        at += 1 + query[at]
    end = at + 5
    kind = struct.unpack(">H", query[at + 1 : at + 3])[0]
    return query[12:end], kind, end


def name_bytes(name: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".") if p) + b"\0"


def answer(query: bytes, mode: str) -> bytes:
    """The DNS message this mode answers `query` with."""
    asked, kind, end = question(query)
    flags = 0x8180  # a response, recursion asked and given, no error
    records = b""
    count = 0
    q = asked
    address = bytes([192, 0, 2, 10])
    ttl = 300
    if mode == "other":
        q = name_bytes("someone-else.example") + asked[-4:]
    if mode == "private":
        address = bytes([192, 168, 1, 10])
    if mode == "hugettl":
        ttl = 0xFFFFFFFF
    if mode == "truncated":
        flags |= 0x0200
    if mode == "nxdomain":
        flags = (flags & ~0xF) | 3
    if kind == 1 and mode not in ("truncated", "nxdomain"):
        n = {"many": 2000, "toobig": 4400}.get(mode, 1)
        one = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, ttl, 4) + address
        records = one * n
        count = n
    header = query[:2] + struct.pack(">HHHHH", flags, 1, count, 0, 0)
    return header + q + records


class Request:
    """What a connection's request asked, and how to reply."""

    def __init__(self, mode: str, body: bytes):
        self.mode, self.body = mode, body

    def head_and_body(self):
        """(status, headers, body bytes or a generator of chunks, or None for never)."""
        m = self.mode
        if m == "silent":
            return None
        if m == "redirect":
            return 301, [("location", "https://cloudflare-dns.com/dns-query"), ("content-length", "0")], b""
        if m == "html":
            page = b"<html><body>not DNS</body></html>"
            return 200, [("content-type", "text/html"), ("content-length", str(len(page)))], page
        if m == "bomb":
            return 200, [("content-type", KIND), ("content-encoding", "gzip"), ("content-length", str(len(BOMB)))], BOMB
        if m == "endless":
            def endless():
                while True:
                    yield b"\0" * 16384
            return 200, [("content-type", KIND), ("content-length", str(10**9))], endless()
        reply = answer(self.body, m)
        if m == "slow":
            def slow():
                for b in reply:
                    yield bytes([b])
                    time.sleep(1)
            return 200, [("content-type", KIND), ("content-length", str(len(reply)))], slow()
        return 200, [("content-type", KIND), ("content-length", str(len(reply)))], reply


BOMB = b""


def serve_http1(tls: ssl.SSLSocket, mode: str) -> None:
    data = b""
    while True:
        while b"\r\n\r\n" not in data:
            chunk = tls.recv(65536)
            if not chunk:
                return
            data += chunk
        head, data = data.split(b"\r\n\r\n", 1)
        lines = head.decode("latin-1").split("\r\n")
        length = 0
        for line in lines[1:]:
            k, _, v = line.partition(":")
            if k.strip().lower() == "content-length":
                length = int(v.strip())
        while len(data) < length:
            chunk = tls.recv(65536)
            if not chunk:
                return
            data += chunk
        body, data = data[:length], data[length:]
        log(f"http/1.1 {lines[0]} {len(body)} bytes")
        said = Request(mode, body).head_and_body()
        if said is None:
            time.sleep(3600)
            return
        status, headers, out = said
        reason = {200: "OK", 301: "Moved Permanently"}.get(status, "X")
        tls.sendall((f"HTTP/1.1 {status} {reason}\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers) + "\r\n").encode())
        if isinstance(out, (bytes, bytearray)):
            tls.sendall(out)
        else:
            for chunk in out:
                tls.sendall(chunk)


def serve_h2(tls: ssl.SSLSocket, mode: str) -> None:
    """One thread for the connection: reading and sending interleaved
    (an OpenSSL connection must not be read and written from two
    threads at once; the first form of this did, and answered in
    seconds what HTTP/1.1 answered in milliseconds)."""
    import h2.config
    import h2.connection
    import h2.events

    conn = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=False, header_encoding="utf-8"))
    conn.initiate_connection()
    tls.sendall(conn.data_to_send())
    tls.settimeout(0.02)
    bodies: dict[int, bytes] = {}
    # Replies being sent: [stream, the chunks still to come, what is left of the current one].
    sending: list[list] = []
    while True:
        try:
            data = tls.recv(65536)
            if not data:
                return
            for event in conn.receive_data(data):
                if isinstance(event, h2.events.RequestReceived):
                    bodies[event.stream_id] = b""
                    log(f"h2 headers, stream {event.stream_id}")
                elif isinstance(event, h2.events.DataReceived):
                    bodies[event.stream_id] = bodies.get(event.stream_id, b"") + event.data
                    conn.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, h2.events.StreamEnded):
                    body = bodies.pop(event.stream_id, b"")
                    log(f"h2 stream {event.stream_id} {len(body)} bytes")
                    said = Request(mode, body).head_and_body()
                    if said is None:
                        continue
                    status, headers, out = said
                    conn.send_headers(event.stream_id, [(":status", str(status))] + headers, end_stream=(out == b""))
                    if out != b"":
                        sending.append([event.stream_id, iter([out]) if isinstance(out, (bytes, bytearray)) else out, b""])
                elif isinstance(event, h2.events.ConnectionTerminated):
                    return
        except TimeoutError:
            pass
        for item in list(sending):
            stream, chunks, pending = item
            if not pending:
                try:
                    pending = next(chunks)
                except StopIteration:
                    conn.end_stream(stream)
                    sending.remove(item)
                    continue
            window = min(conn.local_flow_control_window(stream), conn.max_outbound_frame_size)
            if window > 0:
                conn.send_data(stream, pending[:window])
                pending = pending[window:]
            item[2] = pending
        out = conn.data_to_send()
        if out:
            tls.settimeout(None)
            tls.sendall(out)
            tls.settimeout(0.02)


def main() -> None:
    global BOMB
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=MODES)
    parser.add_argument("cert")
    parser.add_argument("key")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--http1", action="store_true")
    args = parser.parse_args()
    if args.mode == "bomb":
        BOMB = gzip.compress(b"\0" * (100 * 1024 * 1024), 9)
        log(f"bomb: {len(BOMB)} bytes packed")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(args.cert, args.key)
    context.set_alpn_protocols(["http/1.1"] if args.http1 else ["h2", "http/1.1"])
    listener = socket.create_server(("127.0.0.1", args.port))
    log(f"{args.mode} on 127.0.0.1:{args.port}, {'HTTP/1.1' if args.http1 else 'HTTP/2 or 1.1'}")

    def one(raw: socket.socket) -> None:
        try:
            tls = context.wrap_socket(raw, server_side=True)
            proto = tls.selected_alpn_protocol() or "http/1.1"
            log(f"connection, {proto}")
            (serve_h2 if proto == "h2" else serve_http1)(tls, args.mode)
        except (ssl.SSLError, OSError, ConnectionError) as e:
            log(f"connection ended: {e.__class__.__name__}: {e}")
        except Exception as e:  # a test server: say it and go on
            log(f"connection failed: {e.__class__.__name__}: {e}")
        finally:
            raw.close()

    while True:
        raw, _ = listener.accept()
        threading.Thread(target=one, args=(raw,), daemon=True).start()


if __name__ == "__main__":
    sys.exit(main())

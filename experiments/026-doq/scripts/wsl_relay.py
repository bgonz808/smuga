#!/usr/bin/env python3
"""Relays for the DoQ lab's loss test, run inside WSL (as root, for ports
443 and 853). Each listens on 127.0.0.1, which Windows reaches through
WSL's mirrored localhost, and passes everything on to one resolver:
TCP byte for byte (DoH over HTTP/2), UDP datagram for datagram, one
upstream socket per client port (DoH over HTTP/3, DoQ). netem
(wsl_netem.sh) delays and drops packets on the far side, between the
relays and the resolver. Standard library only.

python3 wsl_relay.py <resolver address> <tcp ports> <udp ports> [drop file]
e.g.    python3 wsl_relay.py 9.9.9.9 443 443,853

It also runs on Windows itself (no administrator needed for port 443
there), as the HTTP/3 promotion test does. While the drop file exists,
every UDP datagram is dropped, both ways, without a word: a network
that blocks QUIC.
"""

import os

import selectors
import socket
import sys
import threading

TARGET = sys.argv[1]
TCP_PORTS = [int(p) for p in sys.argv[2].split(",") if p]
UDP_PORTS = [int(p) for p in sys.argv[3].split(",") if p]
DROP = sys.argv[4] if len(sys.argv) > 4 else None


def dropping() -> bool:
    return DROP is not None and os.path.exists(DROP)


def pipe(source: socket.socket, sink: socket.socket) -> None:
    try:
        while data := source.recv(65536):
            sink.sendall(data)
    except OSError:
        pass
    finally:
        for s in (source, sink):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def tcp(port: int) -> None:
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", port))
    listener.listen(128)
    while True:
        client, _ = listener.accept()
        try:
            upstream = socket.create_connection((TARGET, port), timeout=10)
        except OSError:
            client.close()
            continue
        upstream.settimeout(None)
        print(f"tcp {port} connection", flush=True)
        for s in (client, upstream):
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        threading.Thread(target=pipe, args=(client, upstream), daemon=True).start()
        threading.Thread(target=pipe, args=(upstream, client), daemon=True).start()


def udp(port: int) -> None:
    listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    listener.bind(("127.0.0.1", port))
    flows: dict = {}
    sel = selectors.DefaultSelector()
    sel.register(listener, selectors.EVENT_READ, None)
    while True:
        for key, _ in sel.select():
            if key.data is None:
                data, client = listener.recvfrom(65535)
                if dropping():
                    continue
                upstream = flows.get(client)
                if upstream is None:
                    upstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    upstream.connect((TARGET, port))
                    flows[client] = upstream
                    sel.register(upstream, selectors.EVENT_READ, client)
                    print(f"udp {port} flow", flush=True)
                try:
                    upstream.send(data)
                except OSError:
                    pass
            else:
                try:
                    data = key.fileobj.recv(65535)
                    if not dropping():
                        listener.sendto(data, key.data)
                except OSError:
                    pass


for p in TCP_PORTS:
    threading.Thread(target=tcp, args=(p,), daemon=True).start()
for p in UDP_PORTS:
    threading.Thread(target=udp, args=(p,), daemon=True).start()
print(f"relaying 127.0.0.1 to {TARGET}: tcp {TCP_PORTS}, udp {UDP_PORTS}", flush=True)
threading.Event().wait()

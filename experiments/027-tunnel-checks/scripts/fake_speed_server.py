"""Experiment 027: a stand-in for Cloudflare's speed endpoints, on 127.0.0.1
only, so that speed_lib.ps1's arithmetic is tested without the internet.

    GET  /__down?bytes=N   N zero bytes (with &cap=K, at most K)
    POST /__up             reads the body; answers with how many bytes came

Prints the port it took, then serves until killed. It counts what it
received per request in its answer, so the test can check that curl sent
the body to every URL of a --parallel run.
"""

import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

CHUNK = 1 << 16


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        pass

    def do_GET(self) -> None:  # noqa: N802
        url = urlparse(self.path)
        if url.path != "/__down":
            self.send_error(404)
            return
        query = parse_qs(url.query)
        n = int(query.get("bytes", ["0"])[0])
        # cap=K: answer with at most K bytes, cleanly (200, a true
        # Content-Length), as a server that limits `bytes` would.
        if "cap" in query:
            n = min(n, int(query["cap"][0]))
        self.send_response(200)
        self.send_header("Content-Length", str(n))
        self.end_headers()
        zeros = bytes(CHUNK)
        while n:
            k = min(n, CHUNK)
            self.wfile.write(zeros[:k])
            n -= k

    def do_POST(self) -> None:  # noqa: N802
        if urlparse(self.path).path != "/__up":
            self.send_error(404)
            return
        n = int(self.headers.get("Content-Length", "0"))
        got = 0
        while got < n:
            part = self.rfile.read(min(CHUNK, n - got))
            if not part:
                break
            got += len(part)
        body = str(got).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    print(server.server_address[1], flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    sys.exit(0)


if __name__ == "__main__":
    main()

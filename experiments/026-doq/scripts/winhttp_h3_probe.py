"""What WinHTTP's HTTP/3 settings do, called directly (ctypes; standard
library only). For each setting, one session, three DoH GET requests
(RFC 8484) for www.ietf.org A, each timed, with the HTTP version
WinHTTP says it used. WinHTTP itself is let take up to 20 s.

python -I -B scripts/winhttp_h3_probe.py <host> <IPv4 address> [path]

Settings tried: HTTP/2 alone; HTTP/2 and 3; HTTP/2 and 3 with
WINHTTP_OPTION_HTTP3_HANDSHAKE_TIMEOUT (189) at 300 ms on the session,
or on each request; HTTP/3 alone, required, with that timeout.
"""

import base64
import ctypes
import struct
import sys
import time
from ctypes import wintypes

w = ctypes.WinDLL("winhttp", use_last_error=True)
H = ctypes.c_void_p
w.WinHttpOpen.restype = H
w.WinHttpOpen.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
w.WinHttpConnect.restype = H
w.WinHttpConnect.argtypes = [H, wintypes.LPCWSTR, wintypes.WORD, wintypes.DWORD]
w.WinHttpOpenRequest.restype = H
w.WinHttpOpenRequest.argtypes = [H, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p, wintypes.DWORD]
w.WinHttpSetOption.argtypes = [H, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD]
w.WinHttpSetTimeouts.argtypes = [H, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int]
w.WinHttpAddRequestHeaders.argtypes = [H, wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
w.WinHttpSendRequest.argtypes = [H, wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_size_t]
w.WinHttpReceiveResponse.argtypes = [H, ctypes.c_void_p]
w.WinHttpQueryOption.argtypes = [H, wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]
w.WinHttpQueryHeaders.argtypes = [H, wintypes.DWORD, wintypes.LPCWSTR, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD)]
w.WinHttpReadData.argtypes = [H, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
w.WinHttpCloseHandle.argtypes = [H]

SECURE_PROTOCOLS, TLS1_3 = 84, 0x2000
ENABLE_HTTP_PROTOCOL, HTTP_PROTOCOL_USED, HTTP_PROTOCOL_REQUIRED = 133, 134, 145
HTTP3_HANDSHAKE_TIMEOUT = 189
RESOLUTION_HOSTNAME = 165
FLAG_SECURE = 0x00800000
QUERY_STATUS_CODE, QUERY_FLAG_NUMBER = 19, 0x20000000


def dword(h, option: int, value: int) -> bool:
    v = wintypes.DWORD(value)
    return bool(w.WinHttpSetOption(h, option, ctypes.byref(v), 4))


def question() -> str:
    labels = b"".join(bytes([len(p)]) + p.encode() for p in "www.ietf.org".split("."))
    q = struct.pack(">HHHHHH", 0, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack(">HH", 1, 1)
    return base64.urlsafe_b64encode(q).rstrip(b"=").decode()


def one(connection, address: str, path: str, on_request: dict) -> str:
    began = time.perf_counter()
    r = w.WinHttpOpenRequest(connection, "GET", f"{path}?dns={question()}", None, None, None, FLAG_SECURE)
    try:
        text = ctypes.create_unicode_buffer(address)
        w.WinHttpSetOption(r, RESOLUTION_HOSTNAME, text, len(address))
        for option, value in on_request.items():
            if not dword(r, option, value):
                return f"option {option} refused on the request ({ctypes.get_last_error()})"
        w.WinHttpAddRequestHeaders(r, "Accept: application/dns-message", 0xFFFFFFFF, 0x20000000)
        if not (w.WinHttpSendRequest(r, None, 0, None, 0, 0, 0) and w.WinHttpReceiveResponse(r, None)):
            return f"failed after {(time.perf_counter() - began) * 1000:.0f} ms (error {ctypes.get_last_error()})"
        status, size = wintypes.DWORD(), wintypes.DWORD(4)
        w.WinHttpQueryHeaders(r, QUERY_STATUS_CODE | QUERY_FLAG_NUMBER, None, ctypes.byref(status), ctypes.byref(size), None)
        used, size = wintypes.DWORD(), wintypes.DWORD(4)
        w.WinHttpQueryOption(r, HTTP_PROTOCOL_USED, ctypes.byref(used), ctypes.byref(size))
        buf, got = ctypes.create_string_buffer(4096), wintypes.DWORD()
        while w.WinHttpReadData(r, buf, 4096, ctypes.byref(got)) and got.value:
            pass
        version = {0: "1.1", 1: "2", 2: "3"}.get(used.value, str(used.value))
        return f"HTTP/{version} {status.value} in {(time.perf_counter() - began) * 1000:.0f} ms"
    finally:
        w.WinHttpCloseHandle(r)


def run(label: str, host: str, address: str, path: str, protocols: int, on_session: dict, on_request: dict) -> None:
    s = w.WinHttpOpen(None, 1, None, None, 0)
    try:
        w.WinHttpSetTimeouts(s, 20000, 20000, 20000, 20000)
        dword(s, SECURE_PROTOCOLS, TLS1_3)
        dword(s, ENABLE_HTTP_PROTOCOL, protocols)
        for option, value in on_session.items():
            if not dword(s, option, value):
                print(f"  {label:46} option {option} refused on the session (error {ctypes.get_last_error()})")
                return
        c = w.WinHttpConnect(s, host, 443, 0)
        try:
            print(f"  {label:46} " + " | ".join(one(c, address, path, on_request) for _ in range(3)), flush=True)
        finally:
            w.WinHttpCloseHandle(c)
    finally:
        w.WinHttpCloseHandle(s)


def main() -> None:
    host, address = sys.argv[1], sys.argv[2]
    path = sys.argv[3] if len(sys.argv) > 3 else "/dns-query"
    print(f"{host} at {address}:")
    run("HTTP/2 alone", host, address, path, 1, {}, {})
    run("HTTP/2 and 3", host, address, path, 3, {}, {})
    run("HTTP/2 and 3, handshake 300 ms (session)", host, address, path, 3, {HTTP3_HANDSHAKE_TIMEOUT: 300}, {})
    run("HTTP/2 and 3, handshake 300 ms (request)", host, address, path, 3, {}, {HTTP3_HANDSHAKE_TIMEOUT: 300})
    run("HTTP/3 alone, required, handshake 300 ms", host, address, path, 2, {HTTP_PROTOCOL_REQUIRED: 1, HTTP3_HANDSHAKE_TIMEOUT: 300}, {})


if __name__ == "__main__":
    main()

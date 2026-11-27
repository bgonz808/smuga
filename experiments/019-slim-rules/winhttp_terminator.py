import ctypes, socket, time
from ctypes import wintypes as w
h = ctypes.WinDLL("winhttp", use_last_error=True)
P = ctypes.c_void_p
h.WinHttpOpen.restype = P; h.WinHttpOpen.argtypes = [w.LPCWSTR, w.DWORD, w.LPCWSTR, w.LPCWSTR, w.DWORD]
h.WinHttpConnect.restype = P; h.WinHttpConnect.argtypes = [P, w.LPCWSTR, w.WORD, w.DWORD]
h.WinHttpOpenRequest.restype = P; h.WinHttpOpenRequest.argtypes = [P, w.LPCWSTR, w.LPCWSTR, w.LPCWSTR, w.LPCWSTR, P, w.DWORD]
h.WinHttpSetOption.argtypes = [P, w.DWORD, P, w.DWORD]
h.WinHttpSendRequest.argtypes = [P, w.LPCWSTR, w.DWORD, P, w.DWORD, w.DWORD, ctypes.c_size_t]
h.WinHttpReceiveResponse.argtypes = [P, P]
h.WinHttpQueryHeaders.argtypes = [P, w.DWORD, w.LPCWSTR, P, ctypes.POINTER(w.DWORD), P]
h.WinHttpSetTimeouts.argtypes = [P] + [ctypes.c_int]*4
h.WinHttpCloseHandle.argtypes = [P]

def get(host, path, address, after):
    """`after`: the characters that follow the address in memory."""
    s = h.WinHttpOpen("pin-test", 1, None, None, 0)
    h.WinHttpSetTimeouts(s, 5000, 5000, 5000, 5000)
    c = h.WinHttpConnect(s, host, 443, 0)
    r = h.WinHttpOpenRequest(c, "GET", path, None, None, None, 0x00800000)
    t = time.time()
    try:
        buf = ctypes.create_unicode_buffer(address + after + "\0")
        if not h.WinHttpSetOption(r, 165, buf, len(address)):
            return f"option refused: error {ctypes.get_last_error()}"
        if not h.WinHttpSendRequest(r, None, 0, None, 0, 0, 0):
            return f"send failed: error {ctypes.get_last_error()} after {int((time.time()-t)*1000)} ms"
        if not h.WinHttpReceiveResponse(r, None):
            return f"receive failed: error {ctypes.get_last_error()}"
        status = w.DWORD(0); size = w.DWORD(4)
        h.WinHttpQueryHeaders(r, 19 | 0x20000000, None, ctypes.byref(status), ctypes.byref(size), None)
        return f"HTTP {status.value}"
    finally:
        for x in (r, c, s): h.WinHttpCloseHandle(x)

api = "api.nordvpn.com"; path = "/v1/servers/countries?limit=1"
real = socket.gethostbyname(api)
print("address, then the end of the text      :", get(api, path, real, ""))
print("address, then other letters, same length:", get(api, path, real, "xyz"))
print("address, then '.junk.example'           :", get(api, path, real, ".junk.example"))

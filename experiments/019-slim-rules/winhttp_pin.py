import ctypes, socket, sys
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
RESOLUTION_HOSTNAME = 165

def get(host, path, resolve_as=None):
    s = h.WinHttpOpen("pin-test", 1, None, None, 0)  # 1 = no proxy
    h.WinHttpSetTimeouts(s, 5000, 5000, 5000, 5000)
    c = h.WinHttpConnect(s, host, 443, 0)
    r = h.WinHttpOpenRequest(c, "GET", path, None, None, None, 0x00800000)
    try:
        if resolve_as is not None:
            buf = ctypes.create_unicode_buffer(resolve_as)
            if not h.WinHttpSetOption(r, RESOLUTION_HOSTNAME, buf, len(resolve_as)):
                return f"option refused: error {ctypes.get_last_error()}"
        if not h.WinHttpSendRequest(r, None, 0, None, 0, 0, 0):
            return f"send failed: error {ctypes.get_last_error()}"
        if not h.WinHttpReceiveResponse(r, None):
            return f"receive failed: error {ctypes.get_last_error()}"
        status = w.DWORD(0); size = w.DWORD(4)
        h.WinHttpQueryHeaders(r, 19 | 0x20000000, None, ctypes.byref(status), ctypes.byref(size), None)
        return f"HTTP {status.value}"
    finally:
        for x in (r, c, s): h.WinHttpCloseHandle(x)

api = "api.nordvpn.com"; path = "/v1/servers/countries?limit=1"
real = socket.gethostbyname(api)
other = socket.gethostbyname("github.com")
print("1 no override                         :", get(api, path))
print("2 resolve as the API's real address   :", get(api, path, real))
print("3 resolve as an address nobody answers:", get(api, path, "192.0.2.1"))
print("4 resolve as another site's address   :", get(api, path, other))
print("5 a name that does not exist, resolved as the real address:", get("no-such-name-smuga-test.nordvpn.com", path, real))

"""Is a name in Windows' resolver cache? Asks the cache only (no query
is sent), which needs no elevation. Usage: python cached.py name..."""
import ctypes, sys
from ctypes import wintypes as w
dns = ctypes.WinDLL("dnsapi")
dns.DnsQuery_W.argtypes = [w.LPCWSTR, w.WORD, w.DWORD, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
NO_WIRE_QUERY = 0x10
for name in sys.argv[1:]:
    for kind, label in ((1, "A"), (28, "AAAA"), (65, "HTTPS")):
        records = ctypes.c_void_p()
        status = dns.DnsQuery_W(name, kind, NO_WIRE_QUERY, None, ctypes.byref(records), None)
        print(f"{name} {label}: {'cached' if status == 0 else f'not cached (status {status})'}")
        if records: dns.DnsRecordListFree(records, 1)

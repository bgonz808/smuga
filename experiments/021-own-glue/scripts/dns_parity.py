"""Does a native call leave the adapter as libtelio's netsh command does?

    sudo python -I dns_parity.py <out-file>      (elevated; VPN connected)

libtelio clears an adapter's DNS servers at disconnect by running

    netsh.exe interface ipv4|ipv6 set dnsservers name=<index>
        source=static address=none validate=no register=both

This puts the tunnel adapter into a known, different state, runs that
command, and records every registry value under the adapter's two keys
(Tcpip and Tcpip6). Then the same again with one call to
SetInterfaceDnsSettings in place of netsh. The two records should match.

It changes the live tunnel adapter's DNS settings for a few seconds and
puts back what it found. The service notices the IPv4 changes and sets
Nord's resolvers again; each record is taken straight after the change,
and a record that shows the service got there first says so.
"""
import ctypes, os, subprocess, sys, uuid, winreg
from ctypes import wintypes

ADAPTER = "smuga"
BS = chr(92)
NAMESERVER, REGISTRATION, REGISTER_NAME, IPV6 = 2, 8, 16, 1
KNOWN = {4: "192.0.2.53", 6: "2001:db8::53"}  # documentation addresses


class GUID(ctypes.Structure):
    _fields_ = [("d1", ctypes.c_uint32), ("d2", ctypes.c_uint16), ("d3", ctypes.c_uint16), ("d4", ctypes.c_ubyte * 8)]


class Settings(ctypes.Structure):
    _fields_ = [("Version", ctypes.c_uint32), ("Flags", ctypes.c_uint64), ("Domain", ctypes.c_wchar_p), ("NameServer", ctypes.c_wchar_p),
                ("SearchList", ctypes.c_wchar_p), ("RegistrationEnabled", ctypes.c_uint32), ("RegisterAdapterName", ctypes.c_uint32),
                ("EnableLLMNR", ctypes.c_uint32), ("QueryAdapterName", ctypes.c_uint32), ("ProfileNameServer", ctypes.c_wchar_p)]


ip = ctypes.WinDLL("iphlpapi")
ip.SetInterfaceDnsSettings.argtypes = [GUID, ctypes.POINTER(Settings)]


def adapter():
    luid = ctypes.c_uint64()
    if ip.ConvertInterfaceAliasToLuid(ADAPTER, ctypes.byref(luid)):
        sys.exit(f"no adapter named {ADAPTER}: connect first")
    guid, index = GUID(), wintypes.ULONG()
    ip.ConvertInterfaceLuidToGuid(ctypes.byref(luid), ctypes.byref(guid))
    ip.ConvertInterfaceLuidToIndex(ctypes.byref(luid), ctypes.byref(index))
    return guid, index.value


def native(guid, family, servers, register):
    s = Settings(Version=1, Flags=NAMESERVER | REGISTRATION | REGISTER_NAME | (IPV6 if family == 6 else 0),
                 NameServer=servers, RegistrationEnabled=register, RegisterAdapterName=register)
    return ip.SetInterfaceDnsSettings(guid, ctypes.byref(s))


def netsh(family, index):
    exe = os.path.join(os.environ["SystemRoot"], "System32", "netsh.exe")
    r = subprocess.run([exe, "interface", f"ipv{family}", "set", "dnsservers", f"name={index}", "source=static", "address=none",
                        "validate=no", "register=both"], capture_output=True, text=True)
    return r.stdout.strip()


def record(guid):
    """Every value under the adapter's key in Tcpip and in Tcpip6."""
    name = "{" + str(uuid.UUID(bytes_le=bytes(guid))) + "}"
    out = {}
    for stack in ("Tcpip", "Tcpip6"):
        path = BS.join(["SYSTEM", "CurrentControlSet", "Services", stack, "Parameters", "Interfaces", name])
        try:
            key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path)
        except OSError:
            out[stack] = None
            continue
        i = 0
        while True:
            try:
                value, data, _ = winreg.EnumValue(key, i)
            except OSError:
                break
            out[f"{stack}/{value}"] = data
            i += 1
    return out


def main():
    out = open(sys.argv[1], "w", encoding="utf-8")
    say = lambda *a: print(*a, file=out, flush=True)
    guid, index = adapter()
    before = record(guid)
    say("found at the start:", {k: v for k, v in before.items() if "NameServer" in k or "Regist" in k})
    same = True
    for family in (4, 6):
        results = {}
        for way in ("netsh", "native"):
            status = native(guid, family, KNOWN[family], 0)
            known = record(guid)
            said = netsh(family, index) if way == "netsh" else f"status {native(guid, family, '', 1)}"
            results[way] = (record(guid), known, status, said)
        (n, nk, _, nsaid), (m, mk, _, msaid) = results["netsh"], results["native"]
        say(f"\nIPv{family}: netsh said {nsaid!r}; the native call returned {msaid}")
        say("  the known state held before each:", {k: v for k, v in nk.items() if "NameServer" in k or "Regist" in k} ==
            {k: v for k, v in mk.items() if "NameServer" in k or "Regist" in k})
        changed = sorted(k for k in set(nk) | set(n) | set(m) if nk.get(k) != n.get(k) or mk.get(k) != m.get(k))
        for k in changed:
            say(f"  {k}: known {nk.get(k)!r} -> after netsh {n.get(k)!r} | after native {m.get(k)!r}")
        differ = sorted(k for k in set(n) | set(m) if n.get(k) != m.get(k))
        say("  values that differ between the two ways:", differ or "none")
        same = same and not differ
    # Put back what was found.
    for family, stack in ((4, "Tcpip"), (6, "Tcpip6")):
        servers = before.get(f"{stack}/NameServer") or ""
        register = before.get(f"{stack}/RegistrationEnabled")
        native(guid, family, servers, 1 if register is None else register)
    after = record(guid)
    left = sorted(k for k in set(before) | set(after) if before.get(k) != after.get(k))
    say("\nvalues not as found at the start, after putting back:", {k: (before.get(k), after.get(k)) for k in left} or "none")
    say("\nPARITY" if same else "\nDIFFERENT")


if __name__ == "__main__":
    main()

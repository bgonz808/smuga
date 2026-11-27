"""Memory and activity of the service and the tray, in several states.

    python -I audit.py [seconds-per-window]    (default 60)

Run as the signed-in user, not elevated, with the tray running and the
VPN disconnected. It drives the service through its pipe, as the tray
does: it connects ("fastest"), measures, and disconnects again.

States measured:
  idle           not connected, nothing asked for
  connected      tunnel up, nobody looking
  watched        tunnel up, and a status question and a round-trip
                 request every second: what an open menu causes
  after          not connected again (threads from the session linger)

Not measured here, because they need a person at the screen: the tray
with its menu open, and with the map open.

Figures are per window. "Context switches" are how often a thread of the
program was given the processor: each wake-up is one. Page faults are
mostly soft (memory touched for the first time, or trimmed and touched
again), not disk reads.
"""
import ctypes, json, os, subprocess, sys, time
from ctypes import wintypes

HERE = os.path.dirname(os.path.abspath(__file__))
PIPE = "\\\\.\\pipe\\smuga-poc"
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.CreateFileW.restype = wintypes.HANDLE
k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
k32.ReadFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
k32.WriteFile.argtypes = k32.ReadFile.argtypes
k32.CloseHandle.argtypes = [wintypes.HANDLE]
INVALID = wintypes.HANDLE(-1).value


def ask(request):
    """One request, one reply, as the tray sends them."""
    for _ in range(40):
        h = k32.CreateFileW(PIPE, 0x1 | 0x2 | 0x80 | 0x100000, 0, None, 3, 0x00100000 | 0x00010000, None)
        if h != INVALID:
            break
        if ctypes.get_last_error() != 231:  # 231: busy with another client
            raise OSError(f"cannot open the pipe: error {ctypes.get_last_error()}")
        time.sleep(0.05)
    else:
        raise OSError("the pipe stayed busy")
    try:
        line = (json.dumps(request) + "\n").encode()
        n = wintypes.DWORD()
        k32.WriteFile(h, line, len(line), ctypes.byref(n), None)
        buf, out = ctypes.create_string_buffer(8192), b""
        while b"\n" not in out:
            if not k32.ReadFile(h, buf, len(buf), ctypes.byref(n), None) or n.value == 0:
                break
            out += buf.raw[: n.value]
        return json.loads(out.decode())
    finally:
        k32.CloseHandle(h)


def phase():
    p = ask("Status")["Status"]["phase"]
    return p if isinstance(p, str) else next(iter(p))


def wait_for(wanted, limit=60):
    end = time.time() + limit
    while time.time() < end:
        if phase() == wanted:
            return
        time.sleep(1)
    raise TimeoutError(f"still {phase()} after {limit} s, wanted {wanted}")


def window(label, seconds, during=None):
    ps = subprocess.Popen(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", os.path.join(HERE, "sample.ps1"), "-Seconds", str(seconds)],
                          stdout=subprocess.PIPE, text=True)
    while during and ps.poll() is None:
        during()
        time.sleep(1)
    rows = json.loads(ps.communicate()[0])
    for r in rows:
        r["state"] = label
    return rows


def watched():
    ask("Status")
    ask("Probe")


def main():
    seconds = int(sys.argv[1]) if len(sys.argv) > 1 else 60
    if phase() != "Disconnected":
        sys.exit("disconnect first: this starts from the idle state")
    rows = window("idle", seconds)
    ask({"Connect": {"target": "Fastest", "label": "fastest server (audit)"}})
    try:
        wait_for("Connected")
        time.sleep(20)  # let the first sample and the connect's own work pass
        rows += window("connected", seconds)
        rows += window("watched", seconds, watched)
    finally:
        ask("Disconnect")
    wait_for("Disconnected")
    time.sleep(10)
    rows += window("after", seconds)
    cols = ["state", "name", "working_set_mb", "private_ws_mb", "private_bytes_mb", "threads", "threads_that_ran", "threads_new", "threads_gone",
            "handles", "context_switches", "page_faults", "cpu_ms", "io_operations", "seconds"]
    print("\t".join(cols))
    for r in sorted(rows, key=lambda r: r["name"]):
        print("\t".join(str(r.get(c, "")) for c in cols))


if __name__ == "__main__":
    main()

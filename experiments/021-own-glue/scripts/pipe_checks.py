"""Checks on the service's pipes, run as an ordinary (not elevated) user.

Usage: python -I pipe_checks.py
Prints one line per check: PASS or FAIL, what was expected, what happened.
"""
import ctypes
import json
import time
from ctypes import wintypes

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.CreateFileW.restype = wintypes.HANDLE
k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                            wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
k32.CreateNamedPipeW.restype = wintypes.HANDLE
k32.CreateNamedPipeW.argtypes = [wintypes.LPCWSTR] + [wintypes.DWORD] * 6 + [ctypes.c_void_p]
k32.ReadFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
k32.WriteFile.argtypes = k32.ReadFile.argtypes
k32.CloseHandle.argtypes = [wintypes.HANDLE]

PIPE = r"\\.\pipe\smuga-poc"
ADMIN = r"\\.\pipe\smuga-poc-admin"
INVALID = wintypes.HANDLE(-1).value
DATA_ONLY = 0x1 | 0x2 | 0x80 | 0x100000          # what the tray asks for
GENERIC_RW = 0x80000000 | 0x40000000
IDENTIFY = 0x00100000 | 0x00010000


def open_pipe(name=PIPE, access=DATA_ONLY):
    # The service listens on one instance at a time, so a second open in
    # quick succession can find it busy (error 231) for a moment.
    for _ in range(20):
        h = k32.CreateFileW(name, access, 0, None, 3, IDENTIFY, None)
        if h != INVALID:
            return h, 0
        err = ctypes.get_last_error()
        if err != 231:
            return None, err
        time.sleep(0.05)
    return None, 231


def send(h, data):
    n = wintypes.DWORD()
    k32.WriteFile(h, data, len(data), ctypes.byref(n), None)


def read(h):
    buf, n, out = ctypes.create_string_buffer(8192), wintypes.DWORD(), b""
    while b"\n" not in out:
        if not k32.ReadFile(h, buf, len(buf), ctypes.byref(n), None) or n.value == 0:
            break
        out += buf.raw[: n.value]
    return out.decode("utf-8", "replace").strip()


def ask(line, name=PIPE):
    h, err = open_pipe(name)
    if h is None:
        return f"open failed, error {err}"
    send(h, line if isinstance(line, bytes) else (line + "\n").encode())
    reply = read(h)
    k32.CloseHandle(h)
    return reply


def report(what, expected, got, ok):
    print(f"{'PASS' if ok else 'FAIL'}  {what}\n      expected: {expected}\n      got:      {got[:150]}")


r = ask('"Status"')
report("status request", "a Status reply", r, r.startswith('{"Status"'))

h, err = open_pipe(access=GENERIC_RW)
report("open with generic read/write", "error 5 (access denied)", f"error {err}" if h is None else "opened", h is None and err == 5)
if h: k32.CloseHandle(h)

h, err = open_pipe(ADMIN)
report("open the administrators' pipe", "error 5", f"error {err}" if h is None else "opened", h is None and err == 5)
if h: k32.CloseHandle(h)

for name in (PIPE, ADMIN):
    h = k32.CreateNamedPipeW(name, 3, 0, 255, 4096, 4096, 0, None)
    err = ctypes.get_last_error()
    report(f"create an instance of {name}", "error 5", f"error {err}" if h == INVALID else "created", h == INVALID and err == 5)
    if h != INVALID: k32.CloseHandle(h)

r = ask('{"KillSwitch":{"on":false}}')
report("kill switch off, not elevated", "Refused", r, "Refused" in r)

r = ask('{"Connect":{"target":{"Group":"anything_else"},"label":"x"}}')
report("unknown server group", "Refused", r, "Refused" in r)

r = ask('{"Connect":{"target":"Fastest","label":"x","server":"1.2.3.4"}}')
report("extra field naming a server", "Refused", r, "Refused" in r)

r = ask("not json")
report("not JSON", "Refused", r, "Refused" in r)

r = ask(b"x" * 5000)
report("5,000 bytes with no newline", "no reply", r or "(nothing)", r == "")

h, _ = open_pipe()
t = time.time()
r = read(h)
took = time.time() - t
k32.CloseHandle(h)
report("connect and send nothing", "cut after about 5 s", f"closed after {took:.1f} s", 4 <= took <= 7)

held = [open_pipe() for _ in range(2)]
print("      held:", ["open" if h else f"error {e}" for h, e in held])
time.sleep(0.3)
h3, err = open_pipe()
got = "third refused or cut"
if h3 is not None:
    send(h3, b'"Status"\n')
    r = read(h3)
    got = "third answered" if r else "third opened, then cut without a reply"
    k32.CloseHandle(h3)
report("third connection from one program", "cut without a reply", got, got != "third answered")
for h, _ in held:
    if h: k32.CloseHandle(h)

time.sleep(0.5)
status = json.loads(ask('"Status"'))["Status"]
print("status now:", status["phase"], "kill switch setting:", status["kill_switch"], "service:", status["service_version"])


# ---- Experiment 020: a kept connection that is sent the status ----

def read_within(h, seconds):
    """One line if it arrives in time, else ''. Looks before reading, so
    a silent pipe does not hang the checks."""
    k32.PeekNamedPipe.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
    end = time.time() + seconds
    while time.time() < end:
        waiting = wintypes.DWORD()
        if not k32.PeekNamedPipe(h, None, 0, None, ctypes.byref(waiting), None):
            return ""
        if waiting.value:
            return read(h)
        time.sleep(0.05)
    return ""


time.sleep(0.5)
w1, err = open_pipe()
send(w1, b'"Watch"\n')
r = read_within(w1, 3)
report("watch: the status arrives at once", "a Status line", r, r.startswith('{"Status"'))

r = read_within(w1, 3)
report("watch: nothing more while nothing changes", "silence for 3 s", r or "(nothing)", r == "")
k32.CloseHandle(w1)
time.sleep(0.5)

# A second watcher from this session takes the first one's place.
a, _ = open_pipe()
send(a, b'"Watch"\n')
first = read_within(a, 3)
b, _ = open_pipe()
send(b, b'"Watch"\n')
second = read_within(b, 3)
time.sleep(0.5)
n = wintypes.DWORD()
still = k32.WriteFile(a, b"x", 1, ctypes.byref(n), None)
report("watch: a later watcher replaces the earlier one", "both got a status; the earlier is then closed",
       f"first {'ok' if first.startswith('{') else 'none'}, second {'ok' if second.startswith('{') else 'none'}, earlier {'still open' if still else 'closed'}",
       first.startswith('{"Status"') and second.startswith('{"Status"') and not still)
k32.CloseHandle(a)
k32.CloseHandle(b)

time.sleep(0.5)
r = ask('"Status"')
report("requests still answered afterwards", "a Status reply", r, r.startswith('{"Status"'))

r = ask('"Watch"', ADMIN) if False else "skipped: needs an administrator"
print("      watch on the administrators' pipe:", r)

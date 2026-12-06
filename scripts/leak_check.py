"""Refuse what must never be in this repository: keys, tokens, our
tailnet's addresses, and the owner's own values (the home connection's
address, the gateway's name, network names and the like).

    python -I -B scripts/leak_check.py staged     what is about to be committed (hooks/pre-commit)
    python -I -B scripts/leak_check.py tree       every tracked file as it is now (CI)
    python -I -B scripts/leak_check.py history    every line ever added, in every commit
    python -I -B scripts/leak_check.py self-test  each rule still catches what it is for
    python -I -B scripts/leak_check.py remember   add one value of your own, typed hidden

Two kinds of rule:

1. Shapes, written here: private key blocks, GitHub and Anthropic
   tokens, a WireGuard configuration's private key, addresses in
   Tailscale's ranges (100.64.0.0/10 and fd7a:115c:a1e0::/48). These run
   everywhere, CI included.
2. The owner's own values, in .git/info/leak-values: never committed,
   and kept as SHA-256, so the list does not show them. Each word, and
   each run of two to five words, of a line is hashed and looked up, so a
   value is found whole (an address, a host name, a network name, a
   token), not by its first part. Local only: CI does not have them.
   Hashing hides the values from a glance at the file, not from someone
   on this computer who wants them (an IPv4 address is quickly found
   again from its hash).

A finding names the file, the line and the rule, and shows the match
only masked, so the report does not repeat the leak.

Exit status: 0 clean, 1 something found, 2 misuse.
"""

import getpass
import hashlib
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True,
                           check=True).stdout.strip())
VALUES = Path(subprocess.run(["git", "rev-parse", "--git-path", "info/leak-values"], capture_output=True,
                             text=True, check=True, cwd=ROOT).stdout.strip())
if not VALUES.is_absolute():
    VALUES = ROOT / VALUES

# Each: name, pattern, matches that are fine (well-known, not ours).
SHAPES = [
    ("private key block", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"), set()),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b"), set()),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}"), set()),
    ("WireGuard private key", re.compile(r"(?im)^\s*PrivateKey\s*=\s*[A-Za-z0-9+/]{42,43}="), set()),
    # 100.100.100.100 is Tailscale's resolver on every tailnet, and
    # 100.64.0.0 begins the range when the range itself is written down.
    ("tailnet address (IPv4)",
     re.compile(r"(?<![\d.])100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}(?![\d.])"),
     {"100.100.100.100", "100.64.0.0"}),
    ("tailnet address (IPv6)", re.compile(r"(?i)\bfd7a:115c:a1e0:[0-9a-f:]*"), {"fd7a:115c:a1e0::"}),
]

WORD = re.compile(r"[a-z0-9][a-z0-9._:%@/+=-]*[a-z0-9=]|[a-z0-9]")


def mask(s):
    # ASCII only: a Windows console may not show anything else.
    return f"{s[:2]}... ({len(s)} characters)" if len(s) > 4 else "..."


def norm(s):
    return " ".join(s.lower().split())


def digest(s):
    return hashlib.sha256(norm(s).encode("utf-8")).hexdigest()


def load_values():
    if not VALUES.exists():
        return set()
    out = set()
    for ln in VALUES.read_text(encoding="utf-8").splitlines():
        ln = ln.strip()
        if ln.startswith("sha256:"):
            out.add(ln[7:])
    return out


def candidates(line):
    low = line.lower()
    words = WORD.findall(low)
    seen = set(words)
    for w in words:
        seen.update(p for p in re.split(r"[.:@/_-]", w) if p)
    plain = [w.strip("\"'`,;()[]{}<>") for w in low.split()]
    for n in range(2, 6):
        for i in range(len(plain) - n + 1):
            seen.add(" ".join(plain[i:i + n]))
    return seen


def scan_line(line, hashes):
    found = []
    for name, rx, fine in SHAPES:
        for m in rx.finditer(line):
            if m.group(0).lower() not in fine:
                found.append((name, m.group(0)))
    if hashes:
        for c in candidates(line):
            if digest(c) in hashes:
                found.append(("a value of the owner's (.git/info/leak-values)", c))
    return found


def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, check=True).stdout.decode(
        "utf-8", errors="replace")


def added_lines(diff):
    """(file, line number, text) for each line a unified diff adds."""
    path, n = None, 0
    for ln in diff.splitlines():
        if ln.startswith("+++ "):
            path = ln[6:] if ln.startswith("+++ b/") else None
        elif ln.startswith("@@"):
            m = re.match(r"@@ -\S+ \+(\d+)", ln)
            n = int(m.group(1)) if m else 0
        elif ln.startswith("+") and path:
            yield path, n, ln[1:]
            n += 1
        elif ln.startswith("commit "):
            path = None


def report(where, found):
    for name, text in found:
        print(f"  {where}: {name}: {mask(text)}")
    return len(found)


def staged(hashes):
    diff = git("diff", "--cached", "-U0", "--no-color", "--no-ext-diff", "--diff-filter=ACMR")
    return sum(report(f"{p}:{n}", scan_line(t, hashes)) for p, n, t in added_lines(diff))


def tree(hashes):
    count = 0
    for rel in git("ls-files", "-z").split("\0"):
        if not rel:
            continue
        f = ROOT / rel
        if not f.is_file() or f.stat().st_size > 8 * 1024 * 1024:
            continue
        data = f.read_bytes()
        if b"\0" in data[:8192]:
            continue
        for n, line in enumerate(data.decode("utf-8", errors="replace").splitlines(), 1):
            count += report(f"{rel}:{n}", scan_line(line, hashes))
    return count


def history(hashes):
    count = 0
    log = git("log", "--all", "-p", "-U0", "--no-color", "--no-ext-diff", "--format=commit %h")
    for p, n, t in added_lines(log):
        count += report(f"{p}:{n}", scan_line(t, hashes))
    if count:
        print("  (git log -S'<text>' --all names the commit of each)")
    return count


def self_test():
    """Each shape built here at run time, so this file never matches itself."""
    import secrets
    b64 = "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") for _ in range(43))
    an = "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") for _ in range(40))
    must_catch = {
        "private key block": "-----BEGIN " + "OPENSSH PRIVATE " + "KEY-----",
        "GitHub token": "token: gh" + "p_" + an,
        "Anthropic API key": "key=sk-" + "ant-api03-" + an,
        "WireGuard private key": "PrivateKey = " + b64 + "=",
        "tailnet address (IPv4)": "peer at " + "100." + "101.7.9 now",
        "tailnet address (IPv6)": "addr " + "fd7a:" + "115c:a1e0:ab12::1",
    }
    must_pass = [
        "Tailscale's resolver " + "100." + "100.100.100 answers",
        "the range 100." + "64.0.0/10 is shared address space",
        "an ordinary line, with 10.5.0.2 and 1.1.1.1 in it",
        "PublicKey = " + b64 + "=",
    ]
    bad = 0
    for name, line in must_catch.items():
        got = [n for n, _ in scan_line(line, set())]
        if name not in got:
            print(f"  FAILED: {name} was not caught")
            bad += 1
    for line in must_pass:
        if scan_line(line, set()):
            print(f"  FAILED: a fine line was refused: {scan_line(line, set())[0][0]}")
            bad += 1
    mine = "Garage " + secrets.token_hex(3) + " Net"
    h = {digest(mine)}
    for line in (f"ssid = {mine}", f'"{mine.upper()}",', f"host-{mine.split()[1]}.lan"):
        want = mine if mine in line or mine.upper() in line else mine.split()[1]
        if not scan_line(line, {digest(want)} | h):
            print("  FAILED: a remembered value was not caught")
            bad += 1
    if scan_line("nothing of mine here", h):
        print("  FAILED: a remembered value matched where it is not")
        bad += 1
    print(f"self-test: {len(must_catch)} shapes caught, {len(must_pass)} fine lines passed, "
          f"remembered values found whole and in other case" if not bad else f"self-test: {bad} failed")
    return bad


def remember():
    v1 = getpass.getpass("value (not shown): ")
    v2 = getpass.getpass("again: ")
    if v1 != v2 or not norm(v1):
        print("not remembered: the two differ, or it is empty")
        return 2
    if not VALUES.exists():
        VALUES.parent.mkdir(parents=True, exist_ok=True)
        VALUES.write_text("# Values that must never be committed, as SHA-256 of their lower-case\n"
                          "# form (scripts/leak_check.py remember). Never committed itself.\n",
                          encoding="utf-8")
    with VALUES.open("a", encoding="utf-8") as f:
        f.write(f"sha256:{digest(v1)}\n")
    print(f"remembered; {len(load_values())} values in {VALUES.relative_to(ROOT).as_posix()}")
    return 0


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "self-test":
        return 1 if self_test() else 0
    if mode == "remember":
        return remember()
    run = {"staged": staged, "tree": tree, "history": history}.get(mode)
    if not run:
        print(__doc__)
        return 2
    hashes = load_values()
    n = run(hashes)
    where = {"staged": "in what is staged", "tree": "in the tracked files", "history": "in the history"}[mode]
    local = f"; {len(hashes)} values of your own looked for" if hashes else "; no values of your own on this computer"
    if n:
        print(f"leak check: {n} found {where}{local}")
        if mode == "staged":
            print("  Nothing was committed. Remove it from the staged change and commit again.")
        return 1
    print(f"leak check: nothing found {where}{local}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

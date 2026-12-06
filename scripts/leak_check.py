"""Refuse what must never be in this repository: keys, tokens, our
tailnet's addresses and names, hardware addresses, and the owner's own
values (the home connection's address, the gateway's name, network
names and the like).

    python -I -B scripts/leak_check.py staged            what is about to be committed (hooks/pre-commit)
    python -I -B scripts/leak_check.py message <file>    a commit message (hooks/commit-msg)
    python -I -B scripts/leak_check.py history [revisions...]
                                                         every version of every file, every commit
                                                         message and every author's and committer's
                                                         name and address: of the whole history, or of
                                                         the revisions named as for `git rev-list`
                                                         (hooks/pre-push: what a push would send)
    python -I -B scripts/leak_check.py tree              every tracked file as it is now (CI)
    python -I -B scripts/leak_check.py self-test         each rule, and each way in, still catches
                                                         what it is for
    python -I -B scripts/leak_check.py remember          add one value of your own, typed hidden

Whole files are read, never differences between them: the first
version read `git diff` and lost its place at any added line that began
"++ ", after which the rest of that file went unread; it also passed
over files with other than ASCII in their names, files in UTF-16, and
every commit message (2026-12-06). So a file that already holds
something refused cannot be committed again until that is gone, which
is also what the check of the whole tree in CI demands.

Two kinds of rule:

1. Shapes, written here: private key blocks, GitHub and Anthropic
   tokens, a private key written as a setting (WireGuard's "PrivateKey
   =" and the like), addresses in Tailscale's ranges (100.64.0.0/10 and
   fd7a:115c:a1e0::/48), names under ts.net, hardware (MAC) addresses.
   These run everywhere, CI included.
2. The owner's own values, in .git/info/leak-values: never committed,
   and kept as SHA-256 with the value's length, so that neither the
   list nor anything that reads it shows them. What is looked up, for
   each line: every run of letters and digits joined by . _ : % @ / + =
   or - (so a host name is found inside a longer name, an address
   inside a URL, the first groups of an IPv6 address inside a whole
   one), every run of one to five words, and a hardware address however
   its pairs are joined. Case does not matter. Local only: CI does not
   have them. Hashing hides the values from a glance and from this
   script's own output, not from someone on this computer who wants
   them (an IPv4 address is quickly found again from its hash).

A finding names where it is and which rule, and shows of the match its
first two characters and its length; of a value of the owner's, the
length only.

Exit status: 0 clean, 1 something found, 2 misuse.
"""

import getpass
import hashlib
import re
import subprocess
import sys
import tempfile
from pathlib import Path


def git(*args, cwd=None, stdin=None):
    return subprocess.run(["git", *args], cwd=cwd, input=stdin, capture_output=True, check=True).stdout


ROOT = Path(git("rev-parse", "--show-toplevel").decode().strip())
VALUES = Path(git("rev-parse", "--git-path", "info/leak-values", cwd=ROOT).decode().strip())
if not VALUES.is_absolute():
    VALUES = ROOT / VALUES

# Each: name, pattern, matches that are fine (well-known, nobody's own).
SHAPES = [
    ("private key block", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"), set()),
    ("GitHub token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b"), set()),
    ("Anthropic API key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}"), set()),
    ("private key as a setting", re.compile(r"(?i)private[_-]?key[\"']?\s*[:=]\s*[\"']?[A-Za-z0-9+/]{42,43}="), set()),
    # 100.100.100.100 is Tailscale's resolver on every tailnet, and
    # 100.64.0.0 begins the range when the range itself is written down.
    ("tailnet address (IPv4)",
     re.compile(r"(?<![\d.])100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}(?![\d.])"),
     {"100.100.100.100", "100.64.0.0"}),
    ("tailnet address (IPv6)", re.compile(r"(?i)\bfd7a:115c:a1e0:[0-9a-f:]*"), {"fd7a:115c:a1e0::"}),
    ("tailnet name", re.compile(r"(?i)(?<![a-z0-9.-])[a-z0-9-]+\.(?:[a-z0-9-]+\.)?ts\.net\b"), set()),
    ("hardware address", re.compile(r"(?i)(?<![0-9a-f:-])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![0-9a-f:-])"),
     {"00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "00-00-00-00-00-00", "ff-ff-ff-ff-ff-ff"}),
]
MINE = "a value of the owner's (.git/info/leak-values)"

# For the owner's values. A "run" is letters and digits with these
# between them; its "atoms" are the stretches of letters and digits.
RUN = re.compile(r"[a-z0-9](?:[a-z0-9._:%@/+=-]*[a-z0-9=])?")
ATOM = re.compile(r"[a-z0-9]+")
PHRASE = re.compile(r"[^\s\"'`=,;()\[\]{}<>|]+")
MAC = re.compile(r"(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}|(?:[0-9a-f]{4}\.){2}[0-9a-f]{4}")
MOST_ATOMS = 10


def norm(s):
    return " ".join(s.lower().split())


def words(s):
    return [w for w in (t.strip(".:!?") for t in PHRASE.findall(s)) if w]


def forms(value):
    """The spellings of one value that are looked up."""
    v = norm(value)
    out = {v, " ".join(words(v))}
    if MAC.fullmatch(v):
        out.add(re.sub(r"[^0-9a-f]", "", v))
    return {f for f in out if f}


def digest(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def load_values(path=None):
    """(hashes, lengths); lengths is None if some entry gives none."""
    path = path or VALUES
    hashes, lengths = set(), set()
    if path.exists():
        for ln in path.read_text(encoding="utf-8").split("\n"):
            parts = ln.split()
            if parts and parts[0].startswith("sha256:"):
                hashes.add(parts[0][7:])
                if lengths is not None:
                    lengths = lengths | {int(parts[1])} if len(parts) > 1 and parts[1].isdigit() else None
    return hashes, lengths


def store(value, path=None):
    path = path or VALUES
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("# Values that must never be committed: SHA-256 of each spelling looked\n"
                        "# up, and its length (scripts/leak_check.py remember). Never committed.\n",
                        encoding="utf-8")
    with path.open("a", encoding="utf-8") as f:
        for form in sorted(forms(value)):
            f.write(f"sha256:{digest(form)} {len(form)}\n")


def candidates(line, lengths):
    """Every stretch of the line that could be one of the owner's values."""
    low = line.lower()
    out = set()

    def add(s):
        if lengths is None or len(s) in lengths:
            out.add(s)

    for m in RUN.finditer(low):
        run = m.group(0)
        add(run)
        atoms = [a.span() for a in ATOM.finditer(run)]
        for i in range(len(atoms)):
            for j in range(i, min(i + MOST_ATOMS, len(atoms))):
                piece = run[atoms[i][0]:atoms[j][1]]
                add(piece)
                if MAC.fullmatch(piece):
                    add(re.sub(r"[^0-9a-f]", "", piece))
    ws = words(low)
    for n in range(1, 6):
        for i in range(len(ws) - n + 1):
            add(" ".join(ws[i:i + n]))
    return out


def scan_line(line, values):
    found = []
    for name, rx, fine in SHAPES:
        for m in rx.finditer(line):
            if m.group(0).lower() not in fine:
                found.append((name, m.group(0)))
    hashes, lengths = values
    if hashes:
        for c in candidates(line, lengths):
            if digest(c) in hashes:
                found.append((MINE, c))
    return found


def text_of(data):
    """A file's bytes as text, or None if it is not text."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    head = data[:400]
    if len(head) >= 8 and head[1::2].count(0) * 10 >= len(head[1::2]) * 6:
        return data.decode("utf-16-le", errors="replace")
    if len(head) >= 8 and head[0::2].count(0) * 10 >= len(head[0::2]) * 6:
        return data.decode("utf-16-be", errors="replace")
    if b"\0" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def mask(name, s):
    # ASCII only: a Windows console may not show anything else.
    if name == MINE:
        return f"({len(s)} characters)"
    return f"{s[:2]}... ({len(s)} characters)" if len(s) > 4 else "..."


def scan_text(where, text, values):
    count = 0
    for n, line in enumerate(text.splitlines(), 1):
        for name, match in scan_line(line, values):
            print(f"  {where}:{n}: {name}: {mask(name, match)}")
            count += 1
    return count


def scan_bytes(where, data, values):
    if len(data) > 8 * 1024 * 1024:
        return 0
    text = text_of(data)
    return scan_text(where, text, values) if text is not None else 0


def staged(values):
    count = 0
    raw = git("diff", "--cached", "--raw", "-z", "--no-abbrev", "--no-renames", "--diff-filter=ACMRT", cwd=ROOT)
    fields = raw.decode("utf-8", errors="surrogateescape").split("\0")
    for meta, path in zip(fields[0::2], fields[1::2]):
        mode, blob = meta.split()[1], meta.split()[3]
        if mode in ("160000", "000000"):  # another repository, or nothing
            continue
        count += scan_bytes(path, git("cat-file", "blob", blob, cwd=ROOT), values)
    return count


def message(values, path):
    lines = []
    for ln in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        if ln.startswith("# ------------------------ >8"):  # below it git shows the change itself
            break
        lines.append(ln)
    return scan_text("the commit message", "\n".join(lines), values)


def tree(values):
    count = 0
    for rel in git("ls-files", "-z", cwd=ROOT).decode("utf-8", errors="surrogateescape").split("\0"):
        f = ROOT / rel
        if rel and f.is_file():
            count += scan_bytes(rel, f.read_bytes(), values)
    return count


def history(values, revisions):
    count = 0
    revisions = revisions or ["--all"]
    # Every file version the revisions bring, each once, whatever commits hold it.
    paths = {}
    for ln in git("rev-list", "--objects", *revisions, cwd=ROOT).decode("utf-8", errors="surrogateescape").splitlines():
        sha, _, path = ln.partition(" ")
        if path:
            paths.setdefault(sha, path)
    if paths:
        with tempfile.TemporaryFile() as asked:
            asked.write("".join(f"{sha}\n" for sha in paths).encode())
            asked.seek(0)
            with subprocess.Popen(["git", "cat-file", "--batch"], cwd=ROOT, stdin=asked, stdout=subprocess.PIPE) as p:
                while header := p.stdout.readline():
                    sha, kind, *size = header.decode().split()
                    if kind == "missing":
                        continue
                    data = p.stdout.read(int(size[0]))
                    p.stdout.read(1)
                    if kind == "blob":
                        count += scan_bytes(f"{paths[sha]} (as of {sha[:9]})", data, values)
    # Every commit's message, and who it says made it.
    commits = git("rev-list", *revisions, cwd=ROOT)
    if commits.strip():
        log = git("log", "--no-walk=unsorted", "--stdin", "--format=%h%n%an <%ae>%n%cn <%ce>%n%B%x00", cwd=ROOT, stdin=commits)
        for record in log.decode("utf-8", errors="replace").split("\0"):
            sha, _, rest = record.strip("\n").partition("\n")
            if sha:
                count += scan_text(f"commit {sha}, its message or names", rest, values)
    return count


def self_test():
    """Rules, then every way in on a repository made for it. Everything
    refused is put together here at run time, so that this file never
    holds what it looks for."""
    import os
    import secrets
    bad = []
    letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    b64 = "".join(secrets.choice(letters + "+/") for _ in range(43)) + "="
    token = "gh" + "p_" + "".join(secrets.choice(letters) for _ in range(40))
    key_line = "Private" + "Key = " + b64
    tail4 = "100." + "101.7.9"
    mac = ":".join(["02", "1a", "2b", "3c", "4d", "5e"])
    none = (set(), set())

    must_catch = {
        "private key block": "-----BEGIN " + "OPENSSH PRIVATE " + "KEY-----",
        "GitHub token": "token: " + token,
        "Anthropic API key": "key=sk-" + "ant-api03-" + token[4:],
        "private key as a setting": key_line,
        "tailnet address (IPv4)": "peer at " + tail4 + " now",
        "tailnet address (IPv6)": "addr " + "fd7a:" + "115c:a1e0:ab12::1",
        "tailnet name": "ssh box." + "tail1a2b3." + "ts.net",
        "hardware address": "bssid " + mac.upper(),
    }
    for name, line in must_catch.items():
        if name not in [n for n, _ in scan_line(line, none)]:
            bad.append(f"rule: {name} was not caught")
    if "private key as a setting" not in [n for n, _ in scan_line('"private_' + 'key": "' + b64 + '"', none)]:
        bad.append("rule: a private key in JSON was not caught")
    for line in ["Tailscale's resolver " + "100." + "100.100.100 answers",
                 "the range 100." + "64.0.0/10 is shared address space",
                 "an ordinary line, with 10.5.0.2, 1.1.1.1 and 2606:4700:4700::1111 in it",
                 "Public" + "Key = " + b64,
                 "a fingerprint 0a:1b:2c:3d:4e:5f:" + "60:71:82:93:a4:b5:c6:d7:e8:f9 is not a hardware address"]:
        if scan_line(line, none):
            bad.append(f"rule: a fine line was refused ({scan_line(line, none)[0][0]})")

    # The owner's values: each remembered alone, then looked for in lines
    # as they would really be written.
    tag = secrets.token_hex(3)
    remembered = {
        f"gw-{tag}": [f"ping gw-{tag}.localdomain", f"\\\\GW-{tag.upper()}\\share", f"https://gw-{tag}:8443/x"],
        f"Garage {tag} Net": [f'ssid = "garage {tag.upper()} net";', f"joined Garage {tag} Net."],
        f"2001:db8:{tag[:4]}:77": [f"inet6 2001:db8:{tag[:4]}:77:1:2:3:4/64"],
        f"203.0.113.{int(tag[:2], 16)}": [f"curl http://203.0.113.{int(tag[:2], 16)}:8080/"],
        mac: ["BSSID " + mac.upper().replace(":", "-"), "ap " + mac.replace(":", "")],
    }
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        for value, lines in remembered.items():
            listed = Path(d) / digest(value)[:8]
            store(value, listed)
            mine = load_values(listed)
            for line in lines:
                if MINE not in [n for n, _ in scan_line(line, mine)]:
                    bad.append(f"values: a remembered value was not found in a line of {len(line)} characters")
            if scan_line(f"nothing of mine: gw-{tag[::-1]}x 203.0.114.1 other net", mine):
                bad.append("values: a remembered value matched where it is not")
            if value in listed.read_text(encoding="utf-8"):
                bad.append("values: the list holds a value itself")

    # Every way in, on a repository made here.
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        # LEAK_CHECK_UNDER_TEST=<another copy of this script> tries that copy
        # instead: how the first version was seen to miss what it missed.
        me = [sys.executable, "-I", "-B", os.environ.get("LEAK_CHECK_UNDER_TEST") or str(Path(__file__).resolve())]
        quiet = {"capture_output": True, "cwd": d}
        ident = ["-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"]

        def g(*args):
            return subprocess.run(["git", *ident, *args], check=True, **quiet).stdout.decode().strip()

        def says(*args):
            return subprocess.run([*me, *args], **quiet).returncode

        def expect(want, what, *args):
            got = says(*args)
            if got != want:
                bad.append(f"{what}: exit {got}, wanted {want}")

        def put(name, data):
            (Path(d) / name).write_bytes(data if isinstance(data, bytes) else data.encode("utf-8"))
            g("add", "-A")

        g("init", "-q", "-b", "main")
        put("plain.txt", "nothing here\n")
        expect(0, "staged: a clean file", "staged")
        g("commit", "-q", "-m", "base")
        base = g("rev-parse", "HEAD")

        put("notes.md", "++ a line that looks like the head of a difference\n" + key_line + "\n")
        expect(1, "staged: a key below a line beginning '++ '", "staged")
        g("reset", "-q", "--hard")
        put("caf" + chr(233) + " notes.txt", key_line + "\n")
        expect(1, "staged: a key in a file with other than ASCII in its name", "staged")
        g("reset", "-q", "--hard")
        put("wide.txt", b"\xff\xfe" + (key_line + "\r\n").encode("utf-16-le"))
        expect(1, "staged: a key in a UTF-16 file", "staged")
        g("reset", "-q", "--hard")

        note = Path(d) / "message.txt"
        note.write_text("Connect to " + tail4 + " first\n", encoding="utf-8")
        expect(1, "message: a tailnet address in a commit message", "message", str(note))
        note.write_text("An ordinary message\n\n# ------------------------ >8 ------------------------\n" + key_line + "\n", encoding="utf-8")
        expect(0, "message: an ordinary message, with the change shown below git's line", "message", str(note))
        note.unlink()

        put("conf.txt", key_line + "\n")
        g("commit", "-q", "-m", "a key goes in")
        os.remove(Path(d) / "conf.txt")
        g("add", "-A")
        g("commit", "-q", "-m", "and comes out")
        gone = g("rev-parse", "HEAD")
        expect(0, "tree: clean once the key is taken out", "tree")
        expect(1, "history: the key is still in an earlier version", "history")
        expect(1, "history: a range that holds that version", "history", f"{base}..{gone}")
        put("plain.txt", "more\n")
        g("commit", "-q", "-m", "ordinary")
        expect(0, "history: a range after it", "history", f"{gone}..HEAD")
        put("plain.txt", "more still\n")
        g("commit", "-q", "-m", "see " + token)
        expect(1, "history: a token in a commit message", "history", "HEAD~1..HEAD")

        host = f"desk-{tag}"
        store(host, Path(d) / ".git" / "info" / "leak-values")
        put("plain.txt", f"copied from \\\\{host.upper()}\\out\n")
        expect(1, "staged: one of the owner's values", "staged")
        g("reset", "-q", "--hard")
        put("plain.txt", "nothing new\n")
        subprocess.run(["git", *ident, "-c", f"user.email=someone@{host}.local", "commit", "-q", "-m", "from a computer not set up"], check=True, **quiet)
        expect(1, "history: the computer's name in a committer's address", "history", "HEAD~1..HEAD")

    # The hooks themselves, as git runs them: this repository's own, in a
    # repository made here, with somewhere to push to.
    hooks = Path(__file__).resolve().parent.parent / "hooks"
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        import shutil
        work, far = Path(d) / "work", Path(d) / "far.git"
        ident = ["-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"]

        def g(*args, ok=True):
            done = subprocess.run(["git", *ident, *args], capture_output=True, cwd=work)
            if ok and done.returncode:
                raise RuntimeError(f"git {args[0]} failed: {done.stderr.decode(errors='replace')[:300]}")
            return done.returncode

        def put(name, text):
            (work / name).write_text(text, encoding="utf-8")
            g("add", "-A")

        def far_main():
            return subprocess.run(["git", "-C", str(far), "rev-parse", "main"], capture_output=True).stdout.strip()

        subprocess.run(["git", "init", "-q", "-b", "main", str(work)], check=True, capture_output=True)
        subprocess.run(["git", "init", "-q", "--bare", str(far)], check=True, capture_output=True)
        shutil.copytree(hooks, work / "hooks")
        (work / "scripts").mkdir()
        shutil.copy(Path(__file__).resolve(), work / "scripts" / "leak_check.py")
        g("config", "core.hooksPath", "hooks")
        g("remote", "add", "far", str(far))
        put("plain.txt", "nothing here\n")
        if g("commit", "-q", "-m", "clean", ok=False) or g("push", "-q", "far", "main", ok=False):
            bad.append("hooks: an ordinary commit and push were refused")
        sent = far_main()
        put("conf.txt", key_line + "\n")
        if not g("commit", "-q", "-m", "a key", ok=False):
            bad.append("hooks: pre-commit let a key be committed")
        g("reset", "-q", "--hard")
        put("plain.txt", "more\n")
        if not g("commit", "-q", "-m", "see " + token, ok=False):
            bad.append("hooks: commit-msg let a token into a commit message")
        g("reset", "-q", "--hard")
        put("conf.txt", key_line + "\n")
        g("commit", "-q", "--no-verify", "-m", "the hooks passed over")
        if not g("push", "-q", "far", "main", ok=False) or far_main() != sent:
            bad.append("hooks: pre-push let a key be pushed to a branch that was there")
        g("switch", "-q", "-c", "side")
        if not g("push", "-q", "far", "side", ok=False):
            bad.append("hooks: pre-push let a key be pushed as a new branch")

    for b in bad:
        print(f"  FAILED: {b}")
    print(f"self-test: {len(bad)} failed" if bad else
          f"self-test: {len(must_catch)} rules catch what they are for and pass what is fine; the owner's values are found "
          f"inside longer names, addresses and phrases; staged, message, tree and history each refuse and pass as they "
          f"should; the three hooks, run by git itself, stop a commit, a commit message and a push")
    return len(bad)


def remember():
    print("One value: an address, a name, a network's name, a token. For an IPv6 prefix,\n"
          "its first groups as they are written (2001:db8:12:34). It is not shown.")
    v1 = getpass.getpass("value: ")
    v2 = getpass.getpass("again: ")
    if v1 != v2 or not norm(v1):
        print("not remembered: the two differ, or it is empty")
        return 2
    store(v1)
    print(f"remembered; {len(load_values()[0])} entries in {VALUES.relative_to(ROOT).as_posix()}")
    return 0


def main():
    sys.stdout.reconfigure(errors="backslashreplace")
    mode, rest = (sys.argv[1] if len(sys.argv) > 1 else ""), sys.argv[2:]
    if mode == "self-test":
        return 1 if self_test() else 0
    if mode == "remember":
        return remember()
    values = load_values()
    if mode == "staged" and not rest:
        n, where = staged(values), "in what is staged"
    elif mode == "message" and len(rest) == 1:
        n, where = message(values, rest[0]), "in the commit message"
    elif mode == "tree" and not rest:
        n, where = tree(values), "in the tracked files"
    elif mode == "history":
        n, where = history(values, rest), "in the history" if not rest else "in what was named"
    else:
        print(__doc__)
        return 2
    local = f"; {len(values[0])} entries of your own looked for" if values[0] else "; no values of your own on this computer"
    if n:
        print(f"leak check: {n} found {where}{local}")
        if mode in ("staged", "message"):
            print("  Nothing was committed. Take it out and commit again.")
        return 1
    print(f"leak check: nothing found {where}{local}")
    return 0


if __name__ == "__main__":
    sys.exit(main())

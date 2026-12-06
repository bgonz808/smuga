"""What the built programs say in plain text, looked at for what should
not be there and listed for what is.

    python -I -B scripts/strings.py check <program>... <allowed file>
    python -I -B scripts/strings.py write <program>... <allowed file>
    python -I -B scripts/strings.py list  <program>

A program carries text: messages, names of files and of servers, and
whatever its libraries carry. Anyone can read it out. Two questions:

1. Is anything there that must not be? The name of the account that
   built it, a path into that account's folders, an e-mail address, a
   key, a private or tailnet address. `check` fails on any of these,
   whatever the allowed file says.
2. Which servers does it name? Every host name, web address and IPv4
   address written out in it. `check` compares them with the allowed
   file, as `imports.py` does for Windows functions: a new one is a
   change somebody should have meant.

What this cannot see: an address kept as four bytes, not as text (ours
all are: the resolvers', Nord's two). Text that is packed or built up
at run time. It reads strings of six printable characters or more, in
the two forms Windows programs keep them (one byte a character, and
two).
"""

import pathlib
import re
import sys

# Must never appear. The account's name is taken from this computer, so
# that the rule holds whoever builds.
ACCOUNT = pathlib.Path.home().name
FORBIDDEN = {
    "the building account's name": re.compile(re.escape(ACCOUNT), re.I) if len(ACCOUNT) >= 4 else None,
    "a path into a user's folders": re.compile(r"[A-Za-z]:\\Users\\[^\\\s]+\\|/home/[^/\s]+/|/Users/[^/\s]+/"),
    "an e-mail address": re.compile(r"\b[\w.+-]+@(?:[\w-]+\.)+(?:com|net|org|io|dev|me)\b"),
    "a private key in text form": re.compile(r"BEGIN [A-Z ]*PRIVATE KEY"),
    "a private, tailnet or link-local address": re.compile(r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01])|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])|169\.254)\.\d{1,3}\.\d{1,3}\b"),
}
# Listed, and compared with the allowed file.
NAMED = {
    "url": re.compile(r"https?://[^\s\"'<>\\)]+"),
    # No word's end is asked for after the name: a program's texts lie
    # end to end, so "api.nordvpn.com" runs straight into the next one
    # ("api.nordvpn.comno address came back"). For the same reason a
    # name may have the tail of the text before it stuck on its front;
    # it is listed as found. The price is a false name now and then
    # ("x.component" as "x.com"), which a person reading the list sees.
    "host": re.compile(r"(?:[a-z0-9-]+\.)+(?:nordvpn\.com|google|com|net|org|io|sb)(?![a-z0-9]*\.[a-z])"),
    "ipv4": re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])"),
}
# Version numbers of four parts are not addresses: 0.x and 1.x.
NOT_AN_ADDRESS = re.compile(r"^[01]\.")
# An e-mail address in a library's own notice of who wrote it is that
# library's, published with it; the rule is for ours.
PUBLISHED = re.compile(r"@(?:users\.noreply\.)?github\.com$|@rust-lang\.org$")


def strings(data: bytes, least: int = 6) -> list[str]:
    plain = [m.group().decode("ascii") for m in re.finditer(rb"[\x20-\x7e]{%d,}" % least, data)]
    wide = [m.group().decode("utf-16-le") for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % least, data)]
    return plain + wide


def forbidden(found: list[str]) -> list[str]:
    out = []
    for what, rule in FORBIDDEN.items():
        if rule is None:
            continue
        for text in found:
            for hit in rule.finditer(text):
                if what == "an e-mail address" and PUBLISHED.search(hit.group()):
                    continue
                out.append(f"{what}: {hit.group()!r} in {text[:120]!r}")
    return sorted(set(out))


def named(found: list[str]) -> list[str]:
    out = set()
    for kind, rule in NAMED.items():
        for text in found:
            for hit in rule.finditer(text):
                value = hit.group().rstrip(".,;:")
                if kind == "ipv4" and NOT_AN_ADDRESS.match(value):
                    continue
                out.add(f"{kind} {value}")
    return sorted(out)


def read(programs: list[str]) -> tuple[dict[str, list[str]], list[str]]:
    lines, bad = {}, []
    for program in programs:
        name = pathlib.Path(program).name
        found = strings(pathlib.Path(program).read_bytes())
        lines[name] = named(found)
        bad += [f"{name}: {b}" for b in forbidden(found)]
    return lines, bad


def as_text(lines: dict[str, list[str]]) -> str:
    return "".join(f"{name}\t{line}\n" for name in sorted(lines) for line in lines[name])


def main() -> int:
    if len(sys.argv) < 3 or sys.argv[1] not in ("check", "write", "list"):
        print(__doc__)
        return 2
    mode = sys.argv[1]
    if mode == "list":
        found = strings(pathlib.Path(sys.argv[2]).read_bytes())
        print("\n".join(named(found)))
        print("\n".join(forbidden(found)))
        return 0
    *programs, allowed = sys.argv[2:]
    lines, bad = read(programs)
    text = as_text(lines)
    for b in bad:
        print(f"strings: MUST NOT BE THERE  {b}")
    if mode == "write":
        pathlib.Path(allowed).write_text(text, encoding="utf-8", newline="\n")
        print(f"strings: {len(text.splitlines())} names recorded in {pathlib.Path(allowed).name}")
        return 1 if bad else 0
    was = set(pathlib.Path(allowed).read_text(encoding="utf-8").splitlines())
    now = set(text.splitlines())
    for line in sorted(now - was):
        print(f"strings: NEW   {line}")
    for line in sorted(was - now):
        print(f"strings: GONE  {line}")
    if now == was and not bad:
        print(f"strings: {len(now)} names of servers in {len(programs)} programs, as recorded; nothing that must not be there")
        return 0
    if now != was:
        print("strings: the names differ from what is recorded. If the change is meant: scripts/strings.py write")
    return 1


if __name__ == "__main__":
    sys.exit(main())

"""What public resolvers do with a question, as far as it can be seen
from outside: asked over HTTPS, each the same few questions.

    python -I -B scripts/resolvers.py

A measurement, not part of any program (owner, 2026-11-30: "should we
audit which DNS are OPSEC focused?"). What an operator says of itself
is one thing; this is the other, the part that can be tested:

  answers        a plain question is answered
  checks DNSSEC  a name signed wrongly on purpose is refused, and a
                 properly signed one comes back marked as checked
  hides subnet   the servers the resolver asks are told no network the
                 question came from (a name of Google's answers with
                 what it was told). NO means some network was passed
                 on: ours, or one standing in for it, which this does
                 not tell apart (AdGuard says it sends a stand-in)
  asks little    the resolver gives each server it asks only the part
                 of the name that server needs (a name of NLnet's
                 answers with whether it did)
  pads           an answer to a padded question is padded to a whole
                 number of 468 bytes, so its size says less
  HTTP           the version the answer came by

What goes out: these questions, to each resolver, from this network.
Whatever network a resolver passed on is looked for and never
printed.
"""

import pathlib
import struct
import subprocess
import sys
import tempfile

# (name, address for the report, the address a question is sent to)
RESOLVERS = [
    ("Cloudflare", "https://cloudflare-dns.com/dns-query"),
    ("Quad9", "https://dns.quad9.net/dns-query"),
    ("Quad9, unfiltered", "https://dns10.quad9.net/dns-query"),
    ("DNS.SB", "https://doh.dns.sb/dns-query"),
    ("Mullvad", "https://dns.mullvad.net/dns-query"),
    ("AdGuard, unfiltered", "https://unfiltered.adguard-dns.com/dns-query"),
    ("ControlD, unfiltered", "https://freedns.controld.com/p0"),
    ("DNS4EU, unfiltered", "https://unfiltered.joindns4.eu/dns-query"),
    ("Digitale Gesellschaft", "https://dns.digitale-gesellschaft.ch/dns-query"),
    ("Applied Privacy", "https://doh.applied-privacy.net/query"),
    ("Google", "https://dns.google/dns-query"),
    ("OpenDNS", "https://doh.opendns.com/dns-query"),
]
A, TXT, OPT = 1, 16, 41


def question(name: str, kind: int, checked: bool = False, padded: bool = False) -> bytes:
    """A DNS question. `checked`: ask for DNSSEC's records too. `padded`:
    with padding, to a whole number of 128 bytes (RFC 8467)."""
    out = struct.pack(">HHHHHH", 0, 0x0100, 1, 0, 0, 1 if checked or padded else 0)
    for label in name.rstrip(".").split("."):
        out += bytes([len(label)]) + label.encode("ascii")
    out += b"\x00" + struct.pack(">HH", kind, 1)
    if checked or padded:
        options = b""
        if padded:
            # The option's own four bytes, and the eleven of the record around it.
            length = -(len(out) + 11 + 4) % 128
            options = struct.pack(">HH", 12, length) + bytes(length)
        out += b"\x00" + struct.pack(">HHIH", OPT, 1232, 0x8000 if checked else 0, len(options)) + options
    return out


def skip_name(message: bytes, at: int) -> int:
    while True:
        length = message[at]
        if length == 0:
            return at + 1
        if length & 0xC0:
            return at + 2
        at += 1 + length


def read(message: bytes) -> dict | None:
    """The answer's code, whether it is marked as checked, its texts, and
    whether it carries padding."""
    try:
        _, flags, questions, answers, authorities, extras = struct.unpack(">HHHHHH", message[:12])
        at = 12
        for _ in range(questions):
            at = skip_name(message, at) + 4
        texts, padded = [], False
        for _ in range(answers + authorities + extras):
            at = skip_name(message, at)
            kind, _, _, length = struct.unpack(">HHIH", message[at : at + 10])
            data = message[at + 10 : at + 10 + length]
            at += 10 + length
            if kind == TXT:
                texts.append(b"".join(data[i + 1 : i + 1 + data[i]] for i in range(0, len(data), 256) if i < len(data)).decode("ascii", "replace"))
            if kind == OPT:
                i = 0
                while i + 4 <= len(data):
                    code, size = struct.unpack(">HH", data[i : i + 4])
                    padded = padded or code == 12
                    i += 4 + size
        return {"code": flags & 15, "checked": bool(flags & 0x20), "answers": answers, "texts": texts, "padded": padded, "length": len(message)}
    except (struct.error, IndexError):
        return None


# Sent by PowerShell 7's own client, which speaks HTTP/2: several of
# these resolvers take nothing older, and neither curl on this computer
# speaks it.
SENDER = """
param($url, $folder, $count)
foreach ($i in 0..($count - 1)) {
    try {
        $r = Invoke-WebRequest -Uri $url -Method Post -HttpVersion 2.0 -TimeoutSec 12 -ContentType 'application/dns-message' -Headers @{ accept = 'application/dns-message' } -Body ([IO.File]::ReadAllBytes("$folder/q$i")) -SkipHttpErrorCheck
        if ($r.StatusCode -eq 200) { [IO.File]::WriteAllBytes("$folder/a$i", [byte[]]$r.Content) }
        Set-Content "$folder/v$i" $r.BaseResponse.Version
    } catch { Set-Content "$folder/v$i" "failed" }
}
"""


def ask_all(url: str, messages: list[bytes]) -> list[tuple[dict | None, str]]:
    """Each message to the resolver, one after another on one connection:
    what came back, read, and the HTTP version it came by."""
    with tempfile.TemporaryDirectory() as folder:
        here = pathlib.Path(folder)
        (here / "send.ps1").write_text(SENDER, encoding="utf-8")
        for i, message in enumerate(messages):
            (here / f"q{i}").write_bytes(message)
        subprocess.run(["pwsh", "-NoProfile", "-File", str(here / "send.ps1"), url, folder, str(len(messages))], capture_output=True)
        out = []
        for i in range(len(messages)):
            answer = here / f"a{i}"
            version = here / f"v{i}"
            out.append((read(answer.read_bytes()) if answer.exists() else None, version.read_text(encoding="utf-8").strip() if version.exists() else "?"))
        return out


def word(value: bool | None) -> str:
    return "?" if value is None else ("yes" if value else "NO")


def main() -> None:
    print(f'{"":24} answers  checks DNSSEC  hides subnet  asks little  pads  HTTP')
    for name, url in RESOLVERS:
        asked = ask_all(
            url,
            [
                question("example.com", A),
                question("dnssec-failed.org", A),
                question("ietf.org", A, checked=True),
                question("o-o.myaddr.l.google.com", TXT),
                question("qnamemintest.internet.nl", TXT),
                question("example.com", A, padded=True),
            ],
        )
        (plain, version), (wrong, _), (signed, _), (told, _), (little, _), (pad, _) = asked
        if not plain or plain["code"] != 0 or not plain["answers"]:
            print(f"{name:24} no answer ({version})")
            continue
        # Refused outright (code 2), and a good one marked as checked.
        dnssec = None if not wrong or not signed else (wrong["code"] == 2 and signed["checked"])
        subnet = None if not told or not told["texts"] else not any("client-subnet" in t for t in told["texts"])
        minimised = None if not little or not little["texts"] else any(t.startswith("HOORAY") for t in little["texts"])
        pads = None if not pad else (pad["padded"] and pad["length"] % 468 == 0)
        print(f"{name:24} {'yes':7}  {word(dnssec):13}  {word(subnet):12}  {word(minimised):11}  {word(pads):4}  {version}")


if __name__ == "__main__":
    sys.exit(main())

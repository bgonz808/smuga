"""Are the root's keys that this program trusts the ones IANA says are in force?

    python -I -B scripts/root_keys.py             compare; exit 1 if IANA lists a key we do not hold
    python -I -B scripts/root_keys.py --from F    the same, from a copy of root-anchors.xml on disk

Every check of a DNSSEC signature ends at the root's key, which nothing
vouches for: it is compiled into the program (hickory-proto's
`src/dnssec/roots/`). The root's key is changed from time to time (three
keys since 2010), the new one published well ahead. This asks IANA's own
list (RFC 9718: https://data.iana.org/root-anchors/root-anchors.xml)
which keys are good today, and holds each against the keys compiled in.

For running by hand and, weekly, by whatever runs the other checks: the
day it fails is the day a new root key has been announced, and a
release carrying it is owed before the old one is retired. That has
been well over a year each time; it is not a thing to learn from users
whose names have stopped resolving.

It believes IANA's file on the strength of HTTPS alone, which is
enough for a warning to a person. It is not how the program itself
would take on a key (experiment 023's README, "The root's key").

Needs `httpx` and `defusedxml`, as rfc_ingest.py does.
"""

import datetime
import hashlib
import os
import pathlib
import re
import struct
import sys

import defusedxml.ElementTree
import httpx

HERE = pathlib.Path(__file__).resolve().parent.parent
URL = "https://data.iana.org/root-anchors/root-anchors.xml"


def compiled_in() -> list[tuple[int, str, str]]:
    """The root keys in the hickory-proto this experiment builds from: tag, digest, file."""
    lock = (HERE / "harness" / "Cargo.lock").read_text(encoding="utf-8")
    version = re.search(r'name = "hickory-proto"\nversion = "([^"]+)"', lock).group(1)
    home = pathlib.Path(os.environ.get("CARGO_HOME", pathlib.Path.home() / ".cargo"))
    folders = sorted((home / "registry" / "src").glob(f"*/hickory-proto-{version}/src/dnssec/roots"))
    if not folders:
        sys.exit(f"hickory-proto {version} is not unpacked in cargo's registry: fetch the experiment's crates first")
    keys = []
    for file in sorted(folders[0].glob("*.rsa")):
        # As a DNSKEY record's data: a key that signs keys (257), protocol 3, RSA/SHA-256 (8), the key.
        data = struct.pack(">HBB", 257, 3, 8) + file.read_bytes()
        total = sum(b if i % 2 else b << 8 for i, b in enumerate(data))
        tag = (total + (total >> 16)) & 0xFFFF
        # Its digest as a DS record has it (RFC 4034, 5.1.4): the owner's name (the root: one zero byte), then the data.
        digest = hashlib.sha256(b"\x00" + data).hexdigest().upper()
        keys.append((tag, digest, file.name))
    return keys


def main() -> int:
    if "--from" in sys.argv:
        xml = pathlib.Path(sys.argv[sys.argv.index("--from") + 1]).read_bytes()
    else:
        with httpx.Client(http2=True, timeout=httpx.Timeout(connect=10.0, read=30.0, write=10.0, pool=10.0), transport=httpx.HTTPTransport(retries=3, http2=True), headers={"User-Agent": "root-anchors-reader"}) as http:
            reply = http.get(URL)
            reply.raise_for_status()
            xml = reply.content
    root = defusedxml.ElementTree.fromstring(xml)
    if (root.findtext("Zone") or "").strip() != ".":
        sys.exit("what was read is not the root's list of keys")
    now = datetime.datetime.now(datetime.timezone.utc)
    ours = compiled_in()
    print(f"compiled in: {', '.join(f'{tag} ({name})' for tag, _, name in ours)}")
    missing = 0
    for entry in root.findall("KeyDigest"):
        tag = int(entry.findtext("KeyTag"))
        digest = re.sub(r"\s+", "", entry.findtext("Digest") or "").upper()
        since = datetime.datetime.fromisoformat(entry.get("validFrom"))
        until = datetime.datetime.fromisoformat(entry.get("validUntil")) if entry.get("validUntil") else None
        held = any(t == tag and d == digest for t, d, _ in ours)
        if until and until <= now:
            state = f"retired {until:%Y-%m-%d}"
            if held:
                state += "; STILL COMPILED IN (harmless while newer ones are too, and due to go)"
        elif since > now:
            state = f"announced, good from {since:%Y-%m-%d}" + ("; we hold it already" if held else "; WE DO NOT HOLD IT YET")
            missing += not held
        else:
            state = f"good since {since:%Y-%m-%d}" + ("; we hold it" if held else "; WE DO NOT HOLD IT")
            missing += not held
        print(f"IANA: key {tag}, algorithm {entry.findtext('Algorithm')}: {state}")
    unknown = [tag for tag, digest, _ in ours if not any(re.sub(r"\s+", "", e.findtext("Digest") or "").upper() == digest for e in root.findall("KeyDigest"))]
    if unknown:
        print(f"compiled in and NOT IN IANA'S LIST AT ALL: {unknown}")
        return 1
    if missing:
        print(f"{missing} key(s) IANA lists that this program does not hold: a release carrying them is owed")
        return 1
    print("every key IANA lists as good or announced is held")
    return 0


if __name__ == "__main__":
    sys.exit(main())

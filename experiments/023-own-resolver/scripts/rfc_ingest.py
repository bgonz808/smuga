"""Take in the RFC Editor's own list of RFCs, and the text of the ones we read.

    python -I -B scripts/rfc_ingest.py index            fetch the index, rewrite rfcs/*.tsv, say what changed
    python -I -B scripts/rfc_ingest.py index --from F   the same from a copy of rfc-index.xml already on disk
    python -I -B scripts/rfc_ingest.py index --check    write nothing; fail if anything changed (the daily watch)
    python -I -B scripts/rfc_ingest.py text 5625 8906   fetch those RFCs' text into the cache, print the paths
    python -I -B scripts/rfc_ingest.py text --ours      the same for every RFC the ledger says binds us
    python -I -B scripts/rfc_ingest.py errata 5625      print the reported errata of an RFC
    python -I -B scripts/rfc_ingest.py chain 9718       what an RFC replaces, updates and cites, and what
                                                        does so to it, each with where our ledger has it

The owner (2026-12-01): "Do we have a way of ingesting RFCs from the
canonical APIs? So that we can decide which RFCs are available and in
scope?"

**Where it reads from.** The RFC Editor publishes one file that lists
every RFC with its title, status, working group, what it replaces and
is replaced by, what it updates and is updated by, and whether errata
have been reported: https://www.rfc-editor.org/rfc-index.xml. That file
is the canonical list; nothing here is from memory or from a third
party's page. The text of an RFC is at
https://www.rfc-editor.org/rfc/rfcN.txt, and every reported erratum of
every RFC is in one file, https://www.rfc-editor.org/errata.json.

**What it writes.**

- `rfcs/index.tsv`: every RFC that is about the DNS or names: its
  working group is one of the DNS ones (`GROUPS`) or its title says so
  (`TITLE`). Columns: number, status, year, working group, replaced
  by, updated by, errata reported (yes or nothing), title.
- `rfcs/below.tsv`: the RFCs about what the DNS is carried by, whose
  numbers `rfc_ledger.py` names (`BELOW`): number, status, year,
  replaced by, title.
- `rfcs/source.txt`: when the index was read and what the server said
  of its age, with the tag it gave that copy (its ETag). `--check`
  sends the tag back: if the index is still that copy the server says
  so in a few bytes and nothing is fetched (it is 14 MB unpacked).

**What it says.** Against the files as they were: RFCs that are new,
RFCs whose status changed, RFCs replaced since, and, loudest, any of
those that `rfc_ledger.py` lists as binding us. Then run
`rfc_ledger.py`, which stops if an RFC is not sorted.

The text of RFCs goes to a cache outside the repository (the IETF
allows copying them, but they are not ours to keep in history):
`SMUGA_RFC_CACHE_DIR` if set, else the user's cache folder.

This is the one script here that needs more than Python itself:
`httpx` (with HTTP/2), `platformdirs` and `defusedxml`.
"""

import argparse
import datetime
import importlib.util
import json
import os
import pathlib
import re
import sys
from xml.etree.ElementTree import Element

import defusedxml.ElementTree
import httpx
import platformdirs

HERE = pathlib.Path(__file__).resolve().parent.parent
RFCS = HERE / "rfcs"
EDITOR = "https://www.rfc-editor.org"
NS = "{https://www.rfc-editor.org/rfc-index}"

# Working groups whose RFCs are about the DNS, as the index names them.
GROUPS = {
    "dnsop", "dnsext", "dnsind", "dnssec", "dprive", "doh", "add", "dnssd", "dane", "deleg",
    "dbound", "dnsmf", "idn", "idnabis", "enum", "dnsbind", "zeroconf", "dns",
}
# Words in a title that make an RFC one to look at. Wide on purpose:
# what it lets in by mistake is sorted out by rfc_ledger.py, in the open.
TITLE = re.compile(
    r"\bDNS|Domain Name|DNSSEC|\bEDNS|\bNSEC|DNSKEY|RRSIG|Resource Record|\bRR\b|\bRRs\b|Resolver"
    r"|Name Server|Nameserver|\bzone\b|Multicast DNS|\bmDNS\b|TSIG|\bDANE\b|TLSA|Special-Use"
    r"|\.arpa\b|ARPA\b|Reverse Mapping|Internationali[sz]ed Domain|Punycode|IDNA|Top-Level Domain"
    r"|\bTLD|\bSVCB\b|\bHTTPS RR|Service Binding|Encrypted Client Hello|LLMNR|NXDOMAIN|\bDoH\b"
    r"|\bDoT\b|\bDoQ\b|\.onion|home\.arpa|localhost",
    re.I,
)


def client() -> httpx.Client:
    """One client for the whole run: HTTP/2, retries, and no wait without an end."""
    return httpx.Client(
        http2=True,
        timeout=httpx.Timeout(connect=10.0, read=60.0, write=10.0, pool=10.0),
        transport=httpx.HTTPTransport(retries=3, http2=True),
        # A plain name for the program. Nothing about who runs it.
        headers={"User-Agent": "rfc-index-reader"},
        follow_redirects=True,
    )


def cache_dir() -> pathlib.Path:
    chosen = os.environ.get("SMUGA_RFC_CACHE_DIR")
    folder = pathlib.Path(chosen) if chosen else pathlib.Path(platformdirs.user_cache_dir("smuga-rfc"))
    folder.mkdir(parents=True, exist_ok=True)
    return folder


def ledger_module():
    """rfc_ledger.py, for the numbers it names. Loaded by path: with `-I`
    Python does not look beside the script."""
    spec = importlib.util.spec_from_file_location("rfc_ledger", HERE / "scripts" / "rfc_ledger.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def numbers_of(entry: Element, tag: str) -> str:
    """The RFC numbers in one of an entry's lists (BCPs and the like left out)."""
    ids = (d.text or "" for d in entry.findall(f"{NS}{tag}/{NS}doc-id"))
    return ",".join(i[3:].lstrip("0") for i in ids if i.startswith("RFC"))


def read_index(xml: bytes, below: set[int]) -> tuple[list[tuple], list[tuple]]:
    # Read as a file from outside, however well known its publisher:
    # the parser that refuses a document which declares entities of its
    # own or reaches out for anything (defusedxml).
    root = defusedxml.ElementTree.fromstring(xml)
    about_dns, carried_by = [], []
    for entry in root.iter(NS + "rfc-entry"):
        def get(tag: str) -> str:
            return (entry.findtext(NS + tag) or "").strip()

        number = int(get("doc-id")[3:])
        title, group = get("title"), get("wg_acronym")
        year = entry.findtext(f"{NS}date/{NS}year") or ""
        replaced, updated = numbers_of(entry, "obsoleted-by"), numbers_of(entry, "updated-by")
        if number in below:
            carried_by.append((number, get("current-status"), year, replaced, title))
        if group.lower() in GROUPS or TITLE.search(title):
            errata = "yes" if get("errata-url") else ""
            about_dns.append((number, get("current-status"), year, group, replaced, updated, errata, title))
    return sorted(about_dns), sorted(carried_by)


def as_tsv(rows: list[tuple]) -> str:
    return "".join("\t".join(str(field) for field in row) + "\n" for row in rows)


def what_changed(before: dict[int, list[str]], after: list[tuple], ours: set[int]) -> list[str]:
    said = []
    for row in after:
        number, status, replaced, title = row[0], row[1], row[4], row[-1]
        mark = "  ** BINDS US ** " if number in ours else "  "
        old = before.get(number)
        if old is None:
            said.append(f"{mark}new: RFC {number} ({status.lower()}) {title}")
            continue
        if old[1] != status:
            said.append(f"{mark}status: RFC {number} was {old[1].lower()}, is {status.lower()}: {title}")
        if old[4] != replaced and replaced:
            said.append(f"{mark}replaced: RFC {number} by {replaced}: {title}")
        if len(row) > 6 and old[5] != row[5] and row[5]:
            said.append(f"{mark}updated: RFC {number} is now updated by {row[5]} (was: {old[5] or 'by none'}): {title}")
    for number in sorted(set(before) - {row[0] for row in after}):
        said.append(f"  gone from the list: RFC {number} {before[number][-1]}")
    return said


def tag_of_the_copy_we_have() -> str:
    """The ETag the server gave the index the list was last written from, if it was written down."""
    source = RFCS / "source.txt"
    if source.exists():
        for line in source.read_text(encoding="utf-8").splitlines():
            if line.startswith("ETag: "):
                return line[len("ETag: ") :].strip()
    return ""


def index(args: argparse.Namespace) -> None:
    ledger = ledger_module()
    below = {number for number, _, _ in ledger.BELOW}
    tag = ""
    if args.source:
        xml, age = pathlib.Path(args.source).read_bytes(), f"read from {args.source}"
    else:
        with client() as http:
            known = tag_of_the_copy_we_have() if args.check else ""
            reply = http.get(f"{EDITOR}/rfc-index.xml", headers={"If-None-Match": known} if known else {})
            if reply.status_code == 304:
                print("the index is still the copy the list was written from (the server says so): nothing changed")
                return
            reply.raise_for_status()
            xml = reply.content
            age = f"Last-Modified: {reply.headers.get('last-modified', 'not said')}; {reply.http_version}"
            tag = reply.headers.get("etag", "")
    about_dns, carried_by = read_index(xml, below)
    if len(about_dns) < 300:
        sys.exit(f"only {len(about_dns)} RFCs about the DNS in what was read: not the index, or cut short")

    target = RFCS / "index.tsv"
    before = {}
    if target.exists():
        for line in target.read_text(encoding="utf-8").splitlines():
            fields = line.split("\t")
            # The file as first written had no column for errata.
            if len(fields) == 7:
                fields.insert(6, "")
            before[int(fields[0])] = fields
    changes = what_changed(before, about_dns, set(ledger.OURS)) if before else []

    if args.check:
        # Nothing is written. What carries the DNS is compared whole.
        carried = RFCS / "below.tsv"
        was = set(carried.read_text(encoding="utf-8").splitlines()) if carried.exists() else set()
        for line in as_tsv(carried_by).splitlines():
            if line not in was:
                changes.append(f"  ** CARRIES THE DNS ** changed or new: {line}")
        if changes:
            print(f"{len(changes)} changes since the list was last written:")
            print("\n".join(changes))
            print("to take them in: run `rfc_ingest.py index`, sort what is new in rfc_ledger.py, run it, commit")
            sys.exit(1)
        print(f"{len(about_dns)} RFCs about the DNS, {len(carried_by)} that carry it: nothing changed since the list was last written")
        return

    RFCS.mkdir(exist_ok=True)
    target.write_text(as_tsv(about_dns), encoding="utf-8", newline="\n")
    (RFCS / "below.tsv").write_text(as_tsv(carried_by), encoding="utf-8", newline="\n")
    today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    (RFCS / "source.txt").write_text(f"{EDITOR}/rfc-index.xml\nread {today} (UTC)\n{age}\n" + (f"ETag: {tag}\n" if tag else ""), encoding="utf-8", newline="\n")

    current = sum(1 for row in about_dns if not row[4])
    print(f"{len(about_dns)} RFCs about the DNS ({current} not replaced); {len(carried_by)} of {len(below)} named as carrying it")
    missing = below - {row[0] for row in carried_by}
    if missing:
        print(f"named in rfc_ledger.py and not in the index: {sorted(missing)}")
    if not before:
        print("no earlier list to compare with")
    elif changes:
        print(f"{len(changes)} changes since the list was last written:")
        print("\n".join(changes))
    else:
        print("nothing changed since the list was last written")
    print("now run: python -I -B scripts/rfc_ledger.py")


def text(args: argparse.Namespace) -> None:
    numbers = [int(n) for n in args.numbers]
    if args.ours:
        ledger = ledger_module()
        numbers += sorted(set(ledger.OURS) | {number for number, _, _ in ledger.BELOW})
    if not numbers:
        sys.exit("which RFCs? numbers, or --ours")
    folder = cache_dir()
    with client() as http:
        for number in numbers:
            path = folder / f"rfc{number}.txt"
            if not path.exists() or args.again:
                reply = http.get(f"{EDITOR}/rfc/rfc{number}.txt")
                if reply.status_code != 200:
                    print(f"RFC {number}: the server said {reply.status_code}")
                    continue
                path.write_bytes(reply.content)
            print(path)


def errata(args: argparse.Namespace) -> None:
    # One file holds every erratum of every RFC (12 MB). Kept in the
    # cache for a day.
    path = cache_dir() / "errata.json"
    fresh = path.exists() and datetime.datetime.now().timestamp() - path.stat().st_mtime < 86_400
    if not fresh or args.again:
        with client() as http:
            reply = http.get(f"{EDITOR}/errata.json")
            reply.raise_for_status()
            path.write_bytes(reply.content)
    everything = json.loads(path.read_bytes())
    for number in args.numbers:
        entries = [e for e in everything if e.get("doc-id") == f"RFC{int(number):04d}"]
        print(f"RFC {number}: {len(entries)} errata reported")
        for e in entries:
            print(f"  {e.get('errata_status_code', '?')}, {e.get('errata_type_code', '?')}, section {e.get('section', '?')}:")
            for line in (e.get("notes") or e.get("correct_text") or "").strip().splitlines()[:6]:
                print(f"      {line.strip()}")


def whole_index() -> dict:
    """Every RFC in the Editor's index, by number: title, status, and its four
    lists (replaces, replaced by, updates, updated by). Kept in the cache for a day."""
    path = cache_dir() / "rfc-index.xml"
    fresh = path.exists() and datetime.datetime.now().timestamp() - path.stat().st_mtime < 86_400
    if not fresh:
        with client() as http:
            reply = http.get(f"{EDITOR}/rfc-index.xml")
            reply.raise_for_status()
            path.write_bytes(reply.content)
    root = defusedxml.ElementTree.fromstring(path.read_bytes())
    found = {}
    for entry in root.iter(NS + "rfc-entry"):
        number = int((entry.findtext(NS + "doc-id") or "RFC0")[3:])
        lists = {tag: [int(n) for n in numbers_of(entry, tag).split(",") if n] for tag in ("obsoletes", "obsoleted-by", "updates", "updated-by")}
        found[number] = {"title": (entry.findtext(NS + "title") or "").strip(), "status": (entry.findtext(NS + "current-status") or "").strip().lower(), **lists}
    return found


def chain(args: argparse.Namespace) -> None:
    index, ledger = whole_index(), ledger_module()
    ours = ledger.OURS
    below = {number: standing for number, standing, _ in ledger.BELOW}
    listed = {int(line.split(chr(9))[0]) for line in (RFCS / "index.tsv").read_text(encoding="utf-8").splitlines() if line.strip()}

    def where(number: int) -> str:
        if number in ours:
            return f"binds us: {ours[number][0]}"
        if number in below and below[number]:
            return f"carries the DNS: {below[number]}"
        if number in listed:
            return "in our list, sorted as not binding"
        return "NOT IN OUR LIST"

    def line(number: int) -> str:
        entry = index.get(number)
        if entry is None:
            return f"RFC {number}: not in the index"
        replaced = f"; replaced by {', '.join(map(str, entry['obsoleted-by']))}" if entry["obsoleted-by"] else ""
        return f"RFC {number} {entry['title']} ({entry['status']}{replaced}) [{where(number)}]"

    seen: set[int] = set()
    todo = [(int(n), 0) for n in args.numbers]
    while todo:
        number, depth = todo.pop(0)
        if number in seen or number not in index:
            continue
        seen.add(number)
        entry = index[number]
        print(("  " * depth) + line(number))
        for tag, words in (("obsoletes", "replaces"), ("obsoleted-by", "is replaced by"), ("updates", "updates"), ("updated-by", "is updated by")):
            for other in entry[tag]:
                print(("  " * depth) + f"    {words}: {line(other)}")
                if depth < args.depth and tag in ("obsoleted-by", "updated-by", "updates"):
                    todo.append((other, depth + 1))
        # What its own text cites, if the text is in the cache.
        text = cache_dir() / f"rfc{number}.txt"
        if not text.exists():
            with client() as http:
                reply = http.get(f"{EDITOR}/rfc/rfc{number}.txt")
                if reply.status_code == 200:
                    text.write_bytes(reply.content)
        if text.exists():
            cited = sorted({int(n) for n in re.findall(r"\[RFC(\d+)\]", text.read_text(encoding="utf-8", errors="replace"))} - {number})
            for other in cited:
                print(("  " * depth) + f"    cites: {line(other)}")
            if depth < args.depth:
                todo.extend((other, depth + 1) for other in cited if where(other) == "NOT IN OUR LIST" and re.search(TITLE, index.get(other, {}).get("title", "")))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    actions = parser.add_subparsers(dest="action", required=True)
    one = actions.add_parser("index", help="fetch the index and rewrite rfcs/*.tsv")
    one.add_argument("--from", dest="source", help="a copy of rfc-index.xml already on disk")
    one.add_argument("--check", action="store_true", help="write nothing; exit 1 if anything changed since the list was written")
    one.set_defaults(run=index)
    two = actions.add_parser("text", help="fetch the text of RFCs into the cache")
    two.add_argument("numbers", nargs="*")
    two.add_argument("--ours", action="store_true", help="every RFC the ledger says binds us")
    two.add_argument("--again", action="store_true", help="fetch even what is already there")
    two.set_defaults(run=text)
    three = actions.add_parser("errata", help="print the reported errata of RFCs")
    three.add_argument("numbers", nargs="+")
    three.add_argument("--again", action="store_true", help="fetch the list even if today's is there")
    three.set_defaults(run=errata)
    four = actions.add_parser("chain", help="what an RFC replaces, updates and cites, and what does so to it")
    four.add_argument("numbers", nargs="+")
    four.add_argument("--depth", type=int, default=1, help="how far to follow (1: the RFC and what touches it)")
    four.set_defaults(run=chain)
    args = parser.parse_args()
    args.run(args)


if __name__ == "__main__":
    main()

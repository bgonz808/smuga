"""Unpack a crate cargo downloaded and apply a file of rules to it.

    python -I -B scripts/vendor.py RULES          unpack it into third_party/ with the rules applied
    python -I -B scripts/vendor.py RULES check    say whether every rule fits the crate; write nothing

RULES is a TOML file (experiment 025's `rules.toml` was the first): the
crate's name, version and SHA-256, then each rule, a file of the crate,
the text to find in it (exactly once) and what goes in its place, and
why. Experiment 021's `slim.py` does the same for git checkouts.

The crate file is the one in cargo's own cache or, if cargo has not
downloaded it yet, the one at crates.io (into third_party/crates/); it
must have the SHA-256 the rules name, which is the one the lock files
record. It is unpacked into third_party/<name>-<version> (never
committed), so what is built is the crate and the rules and nothing
else. If what is there already is exactly that, byte for byte and no
file more, it is left alone: rewriting it would make cargo build the
crate again for every test run. Otherwise it is made afresh. If a
rule's text does not occur exactly once, nothing is written.

Was experiment 025's `vendor.py` until 2026-12-02, when experiment 023
needed a rule of its own (on hickory-net) and the three experiments
that build 023's resolver came to share it.
"""

import hashlib
import io
import os
import pathlib
import shutil
import sys
import tarfile
import tomllib

import httpx

REPO = pathlib.Path(__file__).resolve().parent.parent
THIRD_PARTY = REPO / "third_party"
MARK = ".unpacked-by-smuga-vendor"
# What this script left when it lived in experiment 025: its folders
# are this script's to replace too.
OLD_MARKS = (".unpacked-by-smuga-experiment-025",)


def crate_bytes(name: str, version: str, checksum: str) -> bytes:
    home = pathlib.Path(os.environ.get("CARGO_HOME", pathlib.Path.home() / ".cargo"))
    found = sorted((home / "registry" / "cache").glob(f"*/{name}-{version}.crate"))
    kept = THIRD_PARTY / "crates" / f"{name}-{version}.crate"
    if found:
        data = found[0].read_bytes()
    elif kept.exists():
        data = kept.read_bytes()
    else:
        with httpx.Client(http2=True, timeout=httpx.Timeout(connect=10.0, read=60.0, write=10.0, pool=10.0), transport=httpx.HTTPTransport(retries=3, http2=True), headers={"User-Agent": "crate-fetcher"}) as http:
            reply = http.get(f"https://static.crates.io/crates/{name}/{name}-{version}.crate")
            reply.raise_for_status()
            data = reply.content
        if hashlib.sha256(data).hexdigest() == checksum:
            kept.parent.mkdir(parents=True, exist_ok=True)
            kept.write_bytes(data)
    digest = hashlib.sha256(data).hexdigest()
    if digest != checksum:
        sys.exit(f"{name}-{version}.crate has SHA-256 {digest}, not the {checksum} the rules were written against")
    return data


def main() -> int:
    if len(sys.argv) < 2 or sys.argv[2:] not in ([], ["check"]):
        sys.exit(__doc__)
    rules_file = pathlib.Path(sys.argv[1]).resolve()
    spec = tomllib.loads(rules_file.read_text(encoding="utf-8"))
    name, version = spec["crate"], spec["version"]
    data = crate_bytes(name, version, spec["checksum"])

    top = f"{name}-{version}/"
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as crate:
        members = {m.name[len(top) :]: m for m in crate.getmembers() if m.isfile() and m.name.startswith(top)}
        # Nothing written outside its own folder: no absolute path, no "..".
        for path in members:
            if pathlib.PurePosixPath(path).is_absolute() or ".." in pathlib.PurePosixPath(path).parts or "\\" in path or ":" in path:
                sys.exit(f"{name}-{version}.crate names a file {path!r} that would land outside its folder")
        texts = {}
        for rule in spec["rule"]:
            if rule["file"] not in texts:
                texts[rule["file"]] = crate.extractfile(members[rule["file"]]).read().decode("utf-8")
        problems = []
        for rule in spec["rule"]:
            text = texts[rule["file"]]
            find, replace = (rule[k].strip("\n") + "\n" for k in ("find", "replace"))
            if text.count(find) != 1:
                problems.append(f"rule '{rule['name']}': its text occurs {text.count(find)} times in {rule['file']}, not once")
            else:
                texts[rule["file"]] = text.replace(find, replace)
        for problem in problems:
            print(problem)
        if problems:
            print("nothing written")
            return 1
        if sys.argv[2:] == ["check"]:
            print(f"{len(spec['rule'])} rule(s) fit {name} {version}")
            return 0

        expected = {path: texts[path].encode("utf-8") if path in texts else crate.extractfile(m).read() for path, m in members.items()}
        mark = f"{name} {version}, SHA-256 {spec['checksum']}, with {len(spec['rule'])} rule(s) of {rules_file.relative_to(REPO).as_posix()} applied\n"
        target = THIRD_PARTY / f"{name}-{version}"
        if target.exists():
            on_disk = {p.relative_to(target).as_posix() for p in target.rglob("*") if p.is_file()}
            if on_disk == set(expected) | {MARK} and (target / MARK).read_text(encoding="utf-8") == mark and all((target / path).read_bytes() == content for path, content in expected.items()):
                print(f"{name} {version}: as the crate and the rules make it already")
                return 0
            # Only a folder this script made is ever removed.
            if not any((target / m).exists() for m in (MARK, *OLD_MARKS)):
                sys.exit(f"{target} is there and was not made by this script: not touched")
            shutil.rmtree(target)
        for path, content in expected.items():
            (target / path).parent.mkdir(parents=True, exist_ok=True)
            (target / path).write_bytes(content)
    (target / MARK).write_text(mark, encoding="utf-8", newline="\n")
    print(f"{name} {version} unpacked (SHA-256 as recorded) with {len(spec['rule'])} rule(s) applied")
    return 0


if __name__ == "__main__":
    sys.exit(main())

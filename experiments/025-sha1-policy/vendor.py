"""Unpack hickory-proto from the crate cargo downloaded, and apply rules.toml.

    python -I -B vendor.py          unpack afresh and apply every rule
    python -I -B vendor.py check    say whether every rule fits the crate; write nothing

The crate file is the one in cargo's own cache, and must have the
SHA-256 that rules.toml names (the one the lock files of experiments
023 and 024 record, which cargo checked against crates.io when it
downloaded it). It is unpacked into third_party/ (never committed),
always from the crate file, so what is built is the crate plus the
rules and nothing left over from an earlier run. Each rule's text must
occur exactly once; if one does not, nothing is written.

The format of the rules is experiment 021's (slim.py there works on
git checkouts; this works on a crate file).
"""

import hashlib
import io
import os
import pathlib
import shutil
import sys
import tarfile
import tomllib

HERE = pathlib.Path(__file__).resolve().parent
THIRD_PARTY = HERE.parents[1] / "third_party"
MARK = ".unpacked-by-smuga-experiment-025"


def crate_file(name: str, version: str) -> pathlib.Path:
    home = pathlib.Path(os.environ.get("CARGO_HOME", pathlib.Path.home() / ".cargo"))
    found = sorted((home / "registry" / "cache").glob(f"*/{name}-{version}.crate"))
    if not found:
        sys.exit(f"{name}-{version}.crate is not in cargo's cache: fetch experiment 024's crates first (its build.sh fetch)")
    return found[0]


def main() -> int:
    spec = tomllib.loads((HERE / "rules.toml").read_text(encoding="utf-8"))
    name, version = spec["crate"], spec["version"]
    data = crate_file(name, version).read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != spec["checksum"]:
        sys.exit(f"{name}-{version}.crate has SHA-256 {digest}, not the {spec['checksum']} the rules were written against")

    # The files the rules touch, read from the crate itself.
    top = f"{name}-{version}/"
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as crate:
        texts = {}
        for rule in spec["rule"]:
            if rule["file"] not in texts:
                texts[rule["file"]] = crate.extractfile(top + rule["file"]).read().decode("utf-8")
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
        if sys.argv[1:] == ["check"]:
            print(f"{len(spec['rule'])} rule(s) fit {name} {version}")
            return 0

        target = THIRD_PARTY / f"{name}-{version}"
        if target.exists():
            # Only a folder this script made is ever removed.
            if not (target / MARK).exists():
                sys.exit(f"{target} is there and was not made by this script: not touched")
            shutil.rmtree(target)
        THIRD_PARTY.mkdir(exist_ok=True)
        crate.extractall(THIRD_PARTY, filter="data")
    for file, text in texts.items():
        (target / file).write_bytes(text.encode("utf-8"))
    (target / MARK).write_text(f"{name} {version}, SHA-256 {digest}, with {len(spec['rule'])} rule(s) of experiment 025 applied\n", encoding="utf-8")
    print(f"{name} {version} unpacked (SHA-256 as recorded) with {len(spec['rule'])} rule(s) applied")
    return 0


if __name__ == "__main__":
    sys.exit(main())

"""Write an OpenVEX document for one build of the programs.

    python -I scripts/vex.py <out-file> <commit> <commit time, seconds> [cargo feature args...]

Run by build.sh, with the rules of rules.toml applied, after a build.

An SBOM says what a program is made of. A VEX document says, for each
known vulnerability in those parts, whether the program is affected and
why. Ours has one statement per advisory that harness/deny.toml lists as
a known exception: those are the advisories we have looked at and
decided about, and deny.toml stays the one place where that decision is
written.

For each, the crate the advisory is about is looked up in this build's
dependency tree:

  not in the tree      "not_affected", "component_not_present"
  in the tree          "under_investigation", with deny.toml's reason as
                       the note. Saying "not affected" of a build that
                       contains the crate takes a person's judgement
                       about whether the flaw can be reached, and that
                       is not something this script can know.

Format: OpenVEX 0.2.0, written from the specification as I understand
it. Not yet checked with a validator (none is installed here).
"""
import datetime
import json
import pathlib
import re
import subprocess
import sys
import tomllib

HARNESS = pathlib.Path(__file__).resolve().parent.parent / "harness"
TARGET = "x86_64-pc-windows-msvc"
ADVISORY_DB = pathlib.Path.home() / ".cargo" / "advisory-db"


def crate_of(advisory):
    """The crate an advisory is filed under, from the local advisory database."""
    if not (ADVISORY_DB / "crates").is_dir():
        sys.exit(f"vex: no advisory database at {ADVISORY_DB}; `cargo audit` fetches it")
    for found in ADVISORY_DB.glob(f"crates/*/{advisory}.md"):
        return found.parent.name
    sys.exit(f"vex: {advisory} is listed in deny.toml but is not in the advisory database")


def in_tree(crate, features):
    out = subprocess.run(["cargo", "tree", "--offline", "--target", TARGET, "-e", "normal,build", "--prefix", "none", *features, "-i", crate],
                         cwd=HARNESS, capture_output=True, text=True)
    m = re.match(rf"{re.escape(crate)} v(\S+)", out.stdout)
    return m.group(1) if m else None


def main():
    out, commit, when, *features = sys.argv[1:]
    # The commit's time in seconds, written in UTC: the usual form would
    # carry the committer's time zone.
    when = datetime.datetime.fromtimestamp(int(when), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    deny = tomllib.loads((HARNESS / "deny.toml").read_text(encoding="utf-8"))
    statements = []
    for entry in deny.get("advisories", {}).get("ignore", []):
        advisory, reason = entry["id"], entry.get("reason", "")
        crate = crate_of(advisory)
        version = in_tree(crate, features) if crate else None
        statement = {
            "vulnerability": {"name": advisory, "@id": f"https://rustsec.org/advisories/{advisory}"},
            "products": [{"@id": f"pkg:github/bgonz808/smuga@{commit}", "subcomponents": [{"@id": f"pkg:cargo/{crate}" + (f"@{version}" if version else "")}]}],
        }
        if crate and not version:
            statement |= {"status": "not_affected", "justification": "component_not_present",
                          "impact_statement": f"This build does not contain the crate `{crate}`."}
        else:
            statement |= {"status": "under_investigation", "status_notes": reason}
        statements.append(statement)
    document = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://github.com/bgonz808/smuga/vex/{commit}/{pathlib.Path(out).parent.name}",
        "author": "smuga",
        "timestamp": when,
        "version": 1,
        "statements": statements,
    }
    pathlib.Path(out).write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8", newline="\n")
    for s in statements:
        print(f"vex: {s['vulnerability']['name']}: {s['status']}" + (f" ({s['justification']})" if "justification" in s else ""))


if __name__ == "__main__":
    main()

"""Compare every file of an extracted .crate with the git tree at the commit
the crate names (.cargo_vcs_info.json). Files cargo writes itself at
packaging (Cargo.toml normalised, .cargo_vcs_info.json, and Cargo.lock
when the repo has none) are reported apart.

    python -I -B provenance.py <extracted crate dir> <git repo dir>
"""

import json
import subprocess
import sys
from pathlib import Path

crate, repo = Path(sys.argv[1]), sys.argv[2]
sha = json.loads((crate / ".cargo_vcs_info.json").read_text())["git"]["sha1"]
tree = set(subprocess.run(["git", "-C", repo, "ls-tree", "-r", "--name-only", sha],
                          capture_output=True, text=True, check=True).stdout.splitlines())
generated = {"Cargo.toml", ".cargo_vcs_info.json"}
same = crlf = 0
for f in sorted(p for p in crate.rglob("*") if p.is_file()):
    rel = f.relative_to(crate).as_posix()
    if rel in generated:
        continue
    if rel == "Cargo.toml.orig":
        src = "Cargo.toml"
    else:
        src = rel
    if src not in tree:
        print(f"NOT IN REPO AT {sha[:12]}: {rel}" + ("  (cargo writes it when the repo has none)" if rel == "Cargo.lock" else ""))
        continue
    blob = subprocess.run(["git", "-C", repo, "show", f"{sha}:{src}"], capture_output=True, check=True).stdout
    mine = f.read_bytes()
    if mine == blob:
        same += 1
    elif mine.replace(b"\r\n", b"\n") == blob.replace(b"\r\n", b"\n"):
        crlf += 1
        print(f"same but for line endings: {rel}")
    else:
        print(f"DIFFERS FROM REPO: {rel} ({len(mine)} bytes packaged, {len(blob)} in repo)")
print(f"identical to the repo: {same}; line endings only: {crlf}")
missing = sorted(t for t in tree if not (crate / t).exists() and not (t == "Cargo.toml"))
print(f"in the repo, not packaged: {len(missing)}: " + ", ".join(missing[:25]) + (" ..." if len(missing) > 25 else ""))

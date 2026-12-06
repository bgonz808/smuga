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
vcs = json.loads((crate / ".cargo_vcs_info.json").read_text())
sha = vcs["git"]["sha1"]
# A crate packaged from a workspace sits in a folder of the repo.
sub = vcs.get("path_in_vcs", "").strip("/")
listing = subprocess.run(["git", "-C", repo, "ls-tree", "-r", "--name-only", sha] + ([sub] if sub else []),
                         capture_output=True, text=True, check=True).stdout.splitlines()
tree = {p[len(sub) + 1:] if sub else p for p in listing}
if sub:
    print(f"package from {sub}/ of the repo")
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
    # cat-file, not show: `git show <sha>:<path>` first asks whether its
    # argument names a file here, and with a full hash, a long path and a
    # deep folder that passed Windows' 260 characters: "Filename too
    # long" (2026-12-05). A blobless clone fetches each blob on demand,
    # hence the second and third try.
    for attempt in range(3):
        got = subprocess.run(["git", "-C", repo, "cat-file", "blob", f"{sha}:{sub + '/' if sub else ''}{src}"],
                             capture_output=True)
        if got.returncode == 0:
            break
    else:
        sys.exit(f"git could not give {src} at {sha[:12]}: {got.stderr.decode(errors='replace').strip()}")
    blob = got.stdout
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

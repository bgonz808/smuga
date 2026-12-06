"""Check a downloaded .crate against crates.io's sha256 and extract it with
tarfile's 'data' filter (no absolute paths, no '..', no links out, no
device files). Lists what is in it: files the build could run, hidden
config cargo would obey, and anything binary.

    python -I -B unpack.py <file.crate> <sha256> <out dir>
"""

import hashlib
import sys
import tarfile
from pathlib import Path

crate, want, out = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
got = hashlib.sha256(crate.read_bytes()).hexdigest()
print(f"sha256 {'MATCHES' if got == want else 'DIFFERS'}: {got}")
if got != want:
    sys.exit(1)
out.mkdir(parents=True, exist_ok=False)
with tarfile.open(crate, "r:gz") as t:
    members = t.getmembers()
    t.extractall(out, filter="data")
files = sorted((m for m in members if m.isfile()), key=lambda m: m.name)
print(f"{len(files)} files, {sum(m.size for m in files)} bytes")
flag = []
for m in files:
    p = m.name.split("/", 1)[-1]
    head = (out / m.name).read_bytes()[:4096]
    binary = b"\0" in head
    note = []
    if p == "build.rs" or p.endswith("/build.rs"):
        note.append("BUILD SCRIPT")
    if p.startswith(".cargo/") or "/.cargo/" in p:
        note.append("CARGO CONFIG")
    if p.startswith("rust-toolchain"):
        note.append("TOOLCHAIN PIN")
    if binary:
        note.append("BINARY")
    print(f"  {m.size:>8}  {p}{'   <-- ' + ', '.join(note) if note else ''}")
    flag += note
print("flags:", sorted(set(flag)) or "none")

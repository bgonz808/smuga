"""What one Cargo.lock brings that another did not: packages added,
removed, or at another version (with crates.io's checksum of each).
New and changed packages are where an update can bring new code.

    python -I -B lock_diff.py <old Cargo.lock> <new Cargo.lock>
"""

import sys
import tomllib
from pathlib import Path


def load(p):
    out = {}
    for pkg in tomllib.loads(Path(p).read_text(encoding="utf-8")).get("package", []):
        out.setdefault(pkg["name"], set()).add((pkg["version"], pkg.get("checksum", "-"), pkg.get("source", "local")))
    return out


old, new = load(sys.argv[1]), load(sys.argv[2])
added = sorted(set(new) - set(old))
removed = sorted(set(old) - set(new))
changed = sorted(n for n in set(old) & set(new) if {v for v, _, _ in old[n]} != {v for v, _, _ in new[n]})
odd = sorted(f"{n} {v} ({s})" for n, vs in new.items() for v, _, s in vs
             if s != "local" and not s.startswith(("registry+https://github.com/rust-lang/crates.io-index",
                                                   "sparse+https://index.crates.io")))
print(f"packages: {sum(len(v) for v in old.values())} -> {sum(len(v) for v in new.values())}")
print(f"added ({len(added)}): " + ", ".join(f"{n} {'/'.join(sorted(v for v, _, _ in new[n]))}" for n in added))
print(f"removed ({len(removed)}): " + ", ".join(removed))
print(f"other version ({len(changed)}): " + ", ".join(
    f"{n} {'/'.join(sorted(v for v, _, _ in old[n]))} -> {'/'.join(sorted(v for v, _, _ in new[n]))}" for n in changed))
print("not from crates.io:", odd or "none")

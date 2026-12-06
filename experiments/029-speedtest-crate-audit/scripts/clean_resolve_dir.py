"""Make a folder cargo can resolve a crate's tree in without any of the
crate's own files: its normalised Cargo.toml and its Cargo.lock only,
and an empty file at every target path the manifest names (cargo checks
they exist). No .cargo/config, no toolchain pin, no build script.

    python -I -B clean_resolve_dir.py <extracted crate dir> <new dir>
"""

import shutil
import sys
import tomllib
from pathlib import Path

src, out = Path(sys.argv[1]), Path(sys.argv[2])
out.mkdir(parents=True, exist_ok=False)
manifest = tomllib.loads((src / "Cargo.toml").read_text(encoding="utf-8"))
if manifest.get("package", {}).get("build") not in (None, False):
    sys.exit(f"the manifest names a build script: {manifest['package']['build']!r}; not resolving here")
shutil.copyfile(src / "Cargo.toml", out / "Cargo.toml")
shutil.copyfile(src / "Cargo.lock", out / "Cargo.lock")
paths = []
lib = manifest.get("lib")
if lib is not None:
    paths.append(lib.get("path", "src/lib.rs"))
elif (src / "src/lib.rs").exists():
    paths.append("src/lib.rs")
for kind in ("bin", "example", "test", "bench"):
    for t in manifest.get(kind, []):
        if "path" in t:
            paths.append(t["path"])
if not manifest.get("bin") and (src / "src/main.rs").exists():
    paths.append("src/main.rs")
for p in paths:
    f = out / p
    if ".." in Path(p).parts or Path(p).is_absolute():
        sys.exit(f"target path leaves the folder: {p!r}")
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text("", encoding="utf-8")
print(f"{out.name}: manifest, lockfile, {len(paths)} empty target files: {', '.join(paths)}")

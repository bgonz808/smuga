"""Make a cargo-cyclonedx SBOM say what is built, and nothing about the
computer it was made on:
  - keep only components `cargo tree` builds for the target (all.txt:
    cargo tree -e normal,build --prefix none -f "{p}"); cargo-cyclonedx
    reads cargo metadata, whose features are merged across every
    configuration, so it can list crates no build of the target uses;
  - drop dependency edges to what was removed;
  - the root and its targets named by their crates.io purl, not a local
    file:// path.

    python -I -B sbom_fix.py <in.cdx.json> <all.txt> <out.cdx.json>
"""

import json
import re
import sys
from pathlib import Path

src, tree_txt, out = (Path(a) for a in sys.argv[1:4])
j = json.loads(src.read_text(encoding="utf-8"))
built = set()
for line in tree_txt.read_text(encoding="utf-8").splitlines():
    m = re.match(r"(\S+) v(\S+)", line.strip())
    if m:
        built.add((m.group(1), m.group(2)))

root = j["metadata"]["component"]
name, ver = root["name"], root["version"]
clean_root = f"pkg:cargo/{name}@{ver}"
old_root_ref = root["bom-ref"]


def scrub(v):
    if isinstance(v, str) and "file://" in v:
        return re.sub(r"\?download_url=file://[^#\"]*", "", v)
    return v


def walk(o):
    if isinstance(o, dict):
        return {k: walk(scrub(v)) for k, v in o.items()}
    if isinstance(o, list):
        return [walk(scrub(v)) for v in o]
    return scrub(o)


keep, dropped = [], []
for c in j.get("components", []):
    (keep if (c["name"], c["version"]) in built else dropped).append(c)
kept_refs = {c["bom-ref"] for c in keep} | {old_root_ref}
j["components"] = keep
deps = []
for d in j.get("dependencies", []):
    if d["ref"] in kept_refs:
        d["dependsOn"] = [x for x in d.get("dependsOn", []) if x in kept_refs]
        deps.append(d)
j["dependencies"] = deps
j = walk(j)
# The root's bom-ref and every edge to it, renamed together.
text = json.dumps(j, indent=2, ensure_ascii=False)
text = text.replace(json.dumps(scrub(old_root_ref))[1:-1], clean_root)
j = json.loads(text)
j["metadata"]["component"]["purl"] = clean_root
j["metadata"].setdefault("properties", []).append({
    "name": "smuga:filtered",
    "value": "components limited to what `cargo tree -e normal,build --target x86_64-pc-windows-msvc` builds",
})
out.write_text(json.dumps(j, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
left = re.findall(r"file://[^\"]{0,40}|[A-Za-z]:[\\/]{1,2}Users[^\"]{0,30}", out.read_text(encoding="utf-8"))
print(f"{out.name}: kept {len(keep)}, dropped {len(dropped)}: {', '.join(c['name'] for c in dropped) or 'none'}; local paths left: {left or 'none'}")

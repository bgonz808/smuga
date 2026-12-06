"""From `cargo metadata --filter-platform` JSON: every package of the tree
for that platform, whether it ends up in the program (reached by normal
dependencies) or only runs while building (build scripts, proc-macros,
and what those depend on), and a static count, from its source, of what
its code reaches for. A heuristic, not cackle: macros, re-exports and
generated code are missed; comments and tests may be counted.

    python -I -B tree.py <metadata.json> [--csv out.csv]
"""

import csv
import json
import re
import sys
from pathlib import Path

meta = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
pk = {p["id"]: p for p in meta["packages"]}
nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
root = meta["resolve"]["root"]


def kinds(dep):
    return {k["kind"] for k in dep["dep_kinds"]}


def is_proc_macro(pid):
    return any("proc-macro" in t["kind"] for t in pk[pid]["targets"])


def has_build(pid):
    return any("custom-build" in t["kind"] for t in pk[pid]["targets"])


# Runtime: from the root by normal dependencies, not through proc-macros.
runtime, todo = set(), [root]
while todo:
    i = todo.pop()
    if i in runtime:
        continue
    runtime.add(i)
    for d in nodes[i]["deps"]:
        if None in kinds(d) and not is_proc_macro(d["pkg"]):
            todo.append(d["pkg"])
# Build time: build-dependencies and proc-macros of anything in the tree,
# and everything those reach.
buildtime, todo = set(), []
for i in nodes:
    for d in nodes[i]["deps"]:
        if "build" in kinds(d) or (None in kinds(d) and is_proc_macro(d["pkg"])):
            todo.append(d["pkg"])
while todo:
    i = todo.pop()
    if i in buildtime:
        continue
    buildtime.add(i)
    for d in nodes[i]["deps"]:
        if None in kinds(d) or "build" in kinds(d):
            todo.append(d["pkg"])
# Dev-only (tests, examples) left out: not built by `cargo install`.
caps = {
    "unsafe": re.compile(r"\bunsafe\b"),
    "fs": re.compile(r"\bstd::fs\b|\bfs::(read|write|File|OpenOptions|remove|create_dir|rename|copy)|\bFile::(open|create)"),
    "net": re.compile(r"\bstd::net\b|\bTcpStream\b|\bUdpSocket\b|\bTcpListener\b"),
    "process": re.compile(r"\bstd::process::Command\b|\bCommand::new\b|\bprocess::Command\b"),
    "env": re.compile(r"\benv::var(_os)?\b|\bstd::env\b"),
    "ffi": re.compile(r"extern\s+\"(C|system)\"|#\[link\("),
}


def scan(pid):
    base = Path(pk[pid]["manifest_path"]).parent
    hits = dict.fromkeys(caps, 0)
    files = [p for p in (base / "src").rglob("*.rs")] if (base / "src").exists() else []
    files += [p for p in base.glob("*.rs")]  # build.rs and the like
    for f in files:
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for k, rx in caps.items():
            hits[k] += len(rx.findall(text))
    return hits


rows = []
for i in sorted(runtime | buildtime, key=lambda i: (pk[i]["name"], pk[i]["version"])):
    p = pk[i]
    where = "program" if i in runtime else "build"
    if i in runtime and i in buildtime:
        where = "both"
    h = scan(i)
    rows.append({
        "name": p["name"], "version": p["version"], "where": where,
        "build_rs": has_build(i), "proc_macro": is_proc_macro(i), "links": p.get("links") or "",
        "license": p.get("license") or "", "source": "crates.io" if (p.get("source") or "").startswith(("registry+https://github.com/rust-lang/crates.io-index", "sparse+https://index.crates.io")) else (p.get("source") or "root"),
        **h, "repository": p.get("repository") or "",
    })
print(f"{len(rows)} packages for this platform: {sum(r['where'] != 'build' for r in rows)} in the program, "
      f"{sum(r['where'] != 'program' for r in rows)} run or build at build time")
print("not from crates.io:", [r["name"] for r in rows if r["source"] not in ("crates.io", "root")] or "none")
print("build scripts:", ", ".join(f"{r['name']}{'(links ' + r['links'] + ')' if r['links'] else ''}" for r in rows if r["build_rs"]))
print("proc-macros:", ", ".join(r["name"] for r in rows if r["proc_macro"]))
print("licenses:", sorted({r["license"] for r in rows}))
print()
print(f"{'crate':<28}{'version':<12}{'where':<9}{'unsafe':>7}{'fs':>5}{'net':>5}{'proc':>5}{'env':>5}{'ffi':>5}")
for r in rows:
    if any(r[k] for k in ("fs", "net", "process", "env", "ffi")) or r["unsafe"] > 50:
        print(f"{r['name']:<28}{r['version']:<12}{r['where']:<9}{r['unsafe']:>7}{r['fs']:>5}{r['net']:>5}{r['process']:>5}{r['env']:>5}{r['ffi']:>5}")
quiet = [r["name"] for r in rows if not any(r[k] for k in ("fs", "net", "process", "env", "ffi")) and r["unsafe"] <= 50]
print(f"\nno fs/net/process/env/ffi seen, unsafe <= 50: {len(quiet)}: {', '.join(quiet)}")
if "--csv" in sys.argv:
    out = Path(sys.argv[sys.argv.index("--csv") + 1])
    with out.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)

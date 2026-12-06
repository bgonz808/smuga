"""Restrict tree.py's CSV to what `cargo tree` (the real feature resolver)
says is built for the platform:
  program.txt: cargo tree -e normal,no-proc-macro --prefix none -f "{p}"
  all.txt:     cargo tree -e normal,build --prefix none -f "{p}"
The rest of all.txt runs or is built only while building.

    python -I -B recount.py <tree.csv> <program.txt> <all.txt>
"""

import csv
import re
import sys
from pathlib import Path


def names(path):
    out = set()
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        m = re.match(r"(\S+) v(\S+)", line.strip())
        if m:
            out.add((m.group(1), m.group(2)))
    return out


rows = {(r["name"], r["version"]): r for r in csv.DictReader(open(sys.argv[1], encoding="utf-8"))}
program, everything = names(sys.argv[2]), names(sys.argv[3])
build = everything - program
missing = sorted(everything - set(rows))
print(f"built for the platform: {len(everything)}; in the program: {len(program)}; only at build time: {len(build)}")
if missing:
    print("not in the metadata table (unexpected):", missing)
yes = lambda v: v == "True"  # noqa: E731
for label, group in (("in the program", program), ("only at build time", build)):
    g = [rows[k] for k in sorted(group) if k in rows]
    print(f"\n{label}:")
    print("  build scripts:", ", ".join(r["name"] + (f" (links {r['links']})" if r["links"] else "") for r in g if yes(r["build_rs"])) or "none")
    print("  proc-macros:", ", ".join(r["name"] for r in g if yes(r["proc_macro"])) or "none")
    for cap in ("net", "fs", "process", "env", "ffi"):
        hit = [f"{r['name']}({r[cap]})" for r in g if int(r[cap])]
        print(f"  {cap}: {', '.join(hit) or 'none'}")
    print("  unsafe, total occurrences:", sum(int(r["unsafe"]) for r in g),
          "| top:", ", ".join(f"{r['name']}({r['unsafe']})" for r in sorted(g, key=lambda r: -int(r["unsafe"]))[:6]))

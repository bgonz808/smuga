"""Summarise crates.io metadata saved as JSON (data only; nothing fetched)."""

import json
import sys
from pathlib import Path

meta = Path(sys.argv[1])
for name in sys.argv[2:]:
    c = json.loads((meta / f"{name}.json").read_text(encoding="utf-8"))
    o = json.loads((meta / f"{name}.owners.json").read_text(encoding="utf-8"))
    r = json.loads((meta / f"{name}.revdeps.json").read_text(encoding="utf-8"))
    k = c["crate"]
    print(f"=== {name}")
    for f in ("description", "repository", "homepage", "documentation", "created_at", "updated_at",
              "downloads", "recent_downloads", "max_version", "max_stable_version", "newest_version"):
        print(f"  {f}: {k.get(f)}")
    print("  owners:", [(u.get("login"), u.get("kind"), u.get("url")) for u in o.get("users", [])])
    print("  reverse dependencies:", r.get("meta", {}).get("total"))
    vs = c["versions"]
    print(f"  versions: {len(vs)}, yanked: {[v['num'] for v in vs if v.get('yanked')]}")
    publishers = {}
    for v in vs:
        p = (v.get("published_by") or {}).get("login")
        publishers[p] = publishers.get(p, 0) + 1
    print("  published by:", publishers)
    for v in vs[:6]:
        tp = v.get("trustpub_data") or {}
        print(f"   {v['num']:<8} {v['created_at'][:10]} license={v.get('license')} size={v.get('crate_size')} "
              f"bins={v.get('bin_names')} lib={v.get('has_lib')} rust={v.get('rust_version')} "
              f"by={(v.get('published_by') or {}).get('login')} trusted_publishing={tp.get('provider') or '-'} "
              f"sha256={v.get('checksum')}")

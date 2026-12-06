"""Validate CycloneDX JSON against the official schema of its own
specVersion, offline: the schema and every schema it references must be
in <schema dir> (named by the last part of their URL), as fetched from
cyclonedx.org. Lists references that are missing instead of fetching.

    python -I -B cdx_validate.py <schema dir> <bom.cdx.json>...
"""

import json
import sys
from pathlib import Path

from jsonschema import Draft7Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

schemas = Path(sys.argv[1])


def refs(node, out):
    if isinstance(node, dict):
        r = node.get("$ref")
        if isinstance(r, str) and not r.startswith("#"):
            out.add(r.split("#")[0])
        for v in node.values():
            refs(v, out)
    elif isinstance(node, list):
        for v in node:
            refs(v, out)
    return out


failed = 0
for bom_path in sys.argv[2:]:
    bom = json.loads(Path(bom_path).read_text(encoding="utf-8"))
    main = schemas / f"bom-{bom['specVersion']}.schema.json"
    loaded, todo, missing = {}, [main.name], []
    while todo:
        name = todo.pop()
        if name in loaded:
            continue
        f = schemas / name
        if not f.exists():
            missing.append(name)
            continue
        loaded[name] = json.loads(f.read_text(encoding="utf-8"))
        todo += [r.rsplit("/", 1)[-1] for r in refs(loaded[name], set())]
    if missing:
        print(f"{Path(bom_path).name}: schemas to fetch first: {sorted(set(missing))}")
        failed += 1
        continue
    registry = Registry()
    for name, s in loaded.items():
        res = Resource.from_contents(s, default_specification=DRAFT7)
        registry = registry.with_resource(s.get("$id", name), res).with_resource(name, res)
    v = Draft7Validator(loaded[main.name], registry=registry)
    errors = sorted(v.iter_errors(bom), key=lambda e: list(e.absolute_path))
    print(f"{Path(bom_path).name}: CycloneDX {bom['specVersion']}, {len(bom.get('components', []))} components, "
          f"schemas {sorted(loaded)}: {'VALID' if not errors else f'{len(errors)} ERRORS'}")
    for e in errors[:10]:
        print(f"   at /{'/'.join(map(str, e.absolute_path))}: {e.message[:200]}")
    failed += bool(errors)
sys.exit(1 if failed else 0)

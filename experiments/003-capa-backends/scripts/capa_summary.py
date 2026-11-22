import json, sys, collections
d = json.load(open(sys.argv[1], encoding="utf-8"))
m = d["meta"]
print("capa", m.get("version"), "| format/arch/os:", m["analysis"].get("format"), m["analysis"].get("arch"), m["analysis"].get("os"))
fc = m["analysis"].get("feature_counts", {})
print("functions analysed:", len(fc.get("functions", [])), "| library functions skipped:", len(m["analysis"].get("library_functions", [])))
rules = d["rules"]
by_ns = collections.defaultdict(list)
for name, r in rules.items():
    meta = r["meta"]
    if meta.get("lib") or meta.get("is_subscope_rule"): continue
    by_ns[meta.get("namespace", "(none)")].append((name, len(r.get("matches", [])), [a.get("technique", "") + ("::" + a["subtechnique"] if a.get("subtechnique") else "") for a in meta.get("attack", [])]))
print("capability rules matched:", sum(len(v) for v in by_ns.values()))
for ns in sorted(by_ns):
    for name, n, att in sorted(by_ns[ns]):
        print("  %-48s %-58s x%-4d %s" % (ns[:48], name[:58], n, ",".join(att)[:50]))

"""Compare the capability rules matched by two capa JSON result files."""
import json, sys

def load(path):
    d = json.load(open(path, encoding="utf-8"))
    return {n: len(r.get("matches", [])) for n, r in d["rules"].items()
            if not r["meta"].get("lib") and not r["meta"].get("is_subscope_rule")}

a_name, a_path, b_name, b_path = sys.argv[1:5]
a, b = load(a_path), load(b_path)
print("%s rules: %d | %s rules: %d | common: %d" % (a_name, len(a), b_name, len(b), len(set(a) & set(b))))
print("ONLY %s:" % a_name)
for n in sorted(set(a) - set(b)): print("   %-58s x%d" % (n, a[n]))
print("ONLY %s:" % b_name)
for n in sorted(set(b) - set(a)): print("   %-58s x%d" % (n, b[n]))
print("count differs:")
for n in sorted(set(a) & set(b)):
    if a[n] != b[n]: print("   %-58s %s x%-4d %s x%d" % (n, a_name, a[n], b_name, b[n]))

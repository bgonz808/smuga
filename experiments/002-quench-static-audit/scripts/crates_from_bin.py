"""Recover crate name/version pairs from cargo paths embedded in a Rust binary, then query OSV."""
import json, re, sys, urllib.request

data = open(sys.argv[1], "rb").read()
SEP = rb"[\x5c/]"
reg = re.compile(rb"registry" + SEP + rb"src" + SEP + rb"[^\x5c/]+" + SEP + rb"([A-Za-z0-9_\-]+)-(\d+\.\d+\.\d+[A-Za-z0-9.+\-]*)" + SEP)
git = re.compile(rb"git" + SEP + rb"checkouts" + SEP + rb"([^\x5c/]+)" + SEP + rb"([0-9a-f]{6,})" + SEP)
crates = sorted({(m.group(1).decode(), m.group(2).decode()) for m in reg.finditer(data)})
gits = sorted({(m.group(1).decode(), m.group(2).decode()) for m in git.finditer(data)})
print("registry crates:", len(crates))
print(" ".join("%s@%s" % c for c in crates))
print("git deps:", gits)
if "--osv" in sys.argv:
    hits = 0
    for name, ver in crates:
        body = json.dumps({"version": ver, "package": {"name": name, "ecosystem": "crates.io"}}).encode()
        req = urllib.request.Request("https://api.osv.dev/v1/query", data=body, headers={"content-type": "application/json"})
        try:
            vulns = json.load(urllib.request.urlopen(req, timeout=20)).get("vulns", [])
        except Exception as e:  # network errors are reported, not fatal
            print("ERR", name, ver, e); continue
        for v in vulns:
            hits += 1
            sev = (v.get("database_specific") or {}).get("severity", "")
            print("VULN %s@%s %s %s | %s" % (name, ver, v["id"], sev, (v.get("summary") or "")[:90]))
    print("osv hits:", hits)

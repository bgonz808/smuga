"""Deduplicate OSV advisories for crates recovered from a binary; report severity and fix availability."""
import json, re, sys, urllib.request, collections

def post(url, body):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"content-type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=25))

def cvss_base(vec):
    # Minimal CVSS v3.x base score; returns None for other versions.
    if not vec.startswith("CVSS:3"): return None
    m = dict(p.split(":") for p in vec.split("/")[1:])
    try:
        av = {"N":.85,"A":.62,"L":.55,"P":.2}[m["AV"]]; ac = {"L":.77,"H":.44}[m["AC"]]
        s = m["S"]; pr = {"N":.85,"L":.62 if s=="U" else .68,"H":.27 if s=="U" else .5}[m["PR"]]
        ui = {"N":.85,"R":.62}[m["UI"]]; cia = {"H":.56,"L":.22,"N":0}
        iss = 1-(1-cia[m["C"]])*(1-cia[m["I"]])*(1-cia[m["A"]])
        imp = 6.42*iss if s=="U" else 7.52*(iss-.029)-3.25*(iss-.02)**15
        exp = 8.22*av*ac*pr*ui
        if imp <= 0: return 0.0
        raw = min(imp+exp,10) if s=="U" else min(1.08*(imp+exp),10)
        import math; return math.ceil(raw*10)/10
    except KeyError: return None

def band(score):
    return "none" if score is None else "CRITICAL" if score>=9 else "HIGH" if score>=7 else "MODERATE" if score>=4 else "LOW"

data = open(sys.argv[1], "rb").read()
SEP = rb"[\x5c/]"
reg = re.compile(rb"registry"+SEP+rb"src"+SEP+rb"[^\x5c/]+"+SEP+rb"([A-Za-z0-9_\-]+)-(\d+\.\d+\.\d+[A-Za-z0-9.+\-]*)"+SEP)
crates = sorted({(m.group(1).decode(), m.group(2).decode()) for m in reg.finditer(data)})
groups = {}  # canonical id -> record
for name, ver in crates:
    for v in post("https://api.osv.dev/v1/query", {"version": ver, "package": {"name": name, "ecosystem": "crates.io"}}).get("vulns", []):
        ids = {v["id"], *v.get("aliases", [])}
        key = next((k for k, g in groups.items() if g["ids"] & ids and g["crate"] == name), None)
        g = groups.setdefault(key or v["id"], {"ids": set(), "crate": name, "ver": ver, "sev": None, "label": None, "fixed": set(), "summary": "", "informational": False})
        g["ids"] |= ids
        g["summary"] = g["summary"] or v.get("summary", "")
        for s in v.get("severity", []):
            sc = cvss_base(s.get("score", ""))
            if sc is not None and (g["sev"] is None or sc > g["sev"]): g["sev"] = sc
        lab = (v.get("database_specific") or {}).get("severity")
        if lab: g["label"] = lab
        if (v.get("database_specific") or {}).get("informational") or any((a.get("database_specific") or {}).get("informational") for a in v.get("affected", [])):
            g["informational"] = (v.get("database_specific") or {}).get("informational") or next((a["database_specific"]["informational"] for a in v.get("affected", []) if (a.get("database_specific") or {}).get("informational")), True)
        for a in v.get("affected", []):
            if a.get("package", {}).get("name") != name: continue
            for r in a.get("ranges", []):
                for e in r.get("events", []):
                    if "fixed" in e: g["fixed"].add(e["fixed"])
rows = sorted(groups.values(), key=lambda g: -(g["sev"] or 0))
tally = collections.Counter()
for g in rows:
    b = (g["label"] or band(g["sev"])).upper() if (g["label"] or g["sev"] is not None) else "UNRATED"
    if g["informational"]: b = "INFO(%s)" % g["informational"]
    tally[b] += 1
    cve = next((i for i in sorted(g["ids"]) if i.startswith("CVE")), "")
    print("%-9s %-4s %-22s %-16s fix:%-28s %s" % (b, g["sev"] if g["sev"] is not None else "-", g["crate"]+"@"+g["ver"], cve or sorted(g["ids"])[0], ",".join(sorted(g["fixed"]))[:28] or "NONE", g["summary"][:70]))
print("\nDISTINCT:", len(rows), dict(tally))
print("with a fixed release available:", sum(1 for g in rows if g["fixed"]), "| no fix:", [(g["crate"], sorted(g["ids"])[0]) for g in rows if not g["fixed"]])

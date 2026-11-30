"""Make the map lab: one page to try the map's simplification live.

Usage: python -I -B map_lab.py <folder of Natural Earth files> <out.html>

The page has smuga's map as the tray would read it back, over Natural
Earth's own points, the two moving together; sliders for what
make_map.py has as constants; and the bytes each choice costs. It is
map_lab.html with map_lab.js and the points put into it, and fetches
nothing when open. It holds Natural Earth's data, 4 MB: it is made
where it is wanted and not kept in the repository.

The lines' ends are moved onto coasts and borders here, as make_map.py
moves them; everything after that is map_lab.js. If node is there to
run it, this checks that map_lab.js with make_map.py's settings gives
make_map.py's file, to the byte, for each section.
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("make_map", os.path.join(HERE, "make_map.py"))
mm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mm)

ALWAYS = float("inf")


def ended(lines, near):
    """Each line with its ends moved as make_map.py moves them, and the
    area of the smallest land it ends on (None: it ends on none)."""
    out = []
    for line in lines:
        need = ALWAYS
        for end in (0, -1):
            found = near.to(line[end])
            if found:
                line[end], on = found
                need = min(need, on)
        out.append((None if need == ALWAYS else need, line))
    return out


def data(folder):
    rings = [("sea" if depth else "land", ring) for depth, ring in mm.rings_of(mm.load(folder, mm.LAND))]
    lakes = [("lake", ring) for depth, ring in mm.rings_of(mm.load(folder, mm.LAKES)) if depth == 0]

    # What a line can end on: a point of a coast, remembered with its
    # land's area, so the page can leave the line out when it leaves
    # the land out; or, for a state's line, a point of a border.
    near = mm.Near()
    for _, ring in rings:
        near.add(ring, mm.area(ring))
    borders = ended(mm.lines_of(mm.load(folder, mm.BORDERS)), near)
    for need, line in borders:
        if need is None or need >= mm.MIN_AREA:
            near.add(line, ALWAYS)
    states_file = mm.load(folder, mm.STATES)
    states = []
    for name in sorted({f["properties"]["ADM0_NAME"] for f in states_file["features"]}):
        states += [(need, name, line) for need, line in ended(mm.lines_of(states_file, {name}), near)]
    return {
        "rings": [{"k": kind, "a": mm.area(ring), "p": ring} for kind, ring in rings + lakes],
        "borders": [{"need": need, "p": line} for need, line in borders],
        "states": [{"need": need, "n": name, "p": line} for need, name, line in states],
    }


def checked(page_data, core):
    """Whether map_lab.js makes what make_map.py makes; None without node."""
    node = shutil.which("node")
    if not node:
        return None
    with tempfile.TemporaryDirectory() as folder:
        out = os.path.join(folder, "land.bin")
        said = subprocess.run(
            [sys.executable, "-I", "-B", os.path.join(HERE, "make_map.py"), sys.argv[1], out],
            capture_output=True, text=True, check=True,
        ).stdout
        want = {line.split(":")[0]: int(line.split()[-2]) for line in said.splitlines()[:4]}
        want["all"] = os.path.getsize(out)
        with open(os.path.join(folder, "data.json"), "w", encoding="utf-8") as f:
            json.dump(page_data, f)
        with open(os.path.join(folder, "run.js"), "w", encoding="utf-8") as f:
            f.write(core + """
const data = JSON.parse(require("fs").readFileSync(process.argv[2], "utf8"));
const o = JSON.parse(process.argv[3]);
o.countries = new Set(o.countries);
const r = make(data, o);
const out = { all: r.bytes };
for (const name in r.parts) out[name] = r.parts[name].bytes;
console.log(JSON.stringify(out));
""")
        settings = {
            "method": mm.METHOD, "amount": mm.AMOUNT, "grid": mm.GRID, "minArea": mm.MIN_AREA,
            "reach": mm.REACH, "split": mm.SPLIT, "lakes": True, "borders": True,
            "countries": sorted(mm.STATE_COUNTRIES), "circles": 0,
        }
        got = json.loads(subprocess.run(
            [node, os.path.join(folder, "run.js"), os.path.join(folder, "data.json"), json.dumps(settings)],
            capture_output=True, text=True, check=True,
        ).stdout)
    print(f"make_map.py: {want}\nmap_lab.js:  {got}")
    return got == want


def main(folder, out):
    page_data = data(folder)
    core = open(os.path.join(HERE, "map_lab.js"), encoding="utf-8").read()
    same = checked(page_data, core)
    if same is False:
        sys.exit("map_lab.js does not make what make_map.py makes: the page is not written")
    page = open(os.path.join(HERE, "map_lab.html"), encoding="utf-8").read()
    # "</" inside a script element would end it early.
    page = page.replace("/*DATA*/", json.dumps(page_data, separators=(",", ":")).replace("</", "<\\/"))
    page = page.replace("/*CORE*/", core.replace("</", "<\\/"))
    page = page.replace("/*COUNTRIES*/", json.dumps(sorted(mm.STATE_COUNTRIES)))
    with open(out, "w", encoding="utf-8", newline="\n") as f:
        f.write(page)
    how = "checked against make_map.py" if same else "not checked: node is not installed"
    print(f"{out}: {os.path.getsize(out):,} bytes ({how})")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])

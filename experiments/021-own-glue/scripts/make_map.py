"""Make the tray's map data from Natural Earth's 1:50m land and borders.

Usage: python -I make_map.py <folder of Natural Earth files> <out land.bin>

Input: public domain, https://www.naturalearthdata.com, as geojson from
the nvkelso/natural-earth-vector repository at release v5.1.2 (commit
f1890d9f152c896d250a77557a5751a93d494776):

  ne_50m_land.geojson                         sha256 e874b27a...2f9826b
  ne_50m_admin_0_boundary_lines_land.geojson  sha256 2faac4f6...147fa48

Steps:
  - Leave out what lies wholly south of LAT_BOTTOM (the map does not
    show it) and land smaller than MIN_AREA square degrees, which at the
    furthest zoom is smaller than the dot of a city drawn on it.
  - Simplify (Douglas-Peucker, within TOLERANCE degrees). A border
    that ends within NEAR degrees of a point of a coast is made to end
    on that point, and the point is kept whatever the simplification,
    so border and coast still meet. A border on land left out is left
    out too.
  - Snap to a grid of GRID points per degree, drop repeats.
  - Join borders end to end: Natural Earth has one line per pair of
    countries, and each line costs a header.

Format, little-endian. One byte, GRID; then three sections, each a u16
count and that many shapes.
  1 land          closed rings, filled
  2 inland seas   closed rings, filled as sea over the land (the Caspian)
  3 borders       open lines
A shape: point count (LEB128), u16 x, u16 y, then count-1 steps.
  x = (longitude + 180) * GRID, y = (90 - latitude) * GRID
A step: one byte, high half dx + 8, low half dy + 8, each of -7..7;
or the byte 0 followed by i8 dx, i8 dy. A longer step is split.
"""
import hashlib
import json
import os
import struct
import sys

GRID = 8
# How far the simplified line may stray from the source, in degrees.
TOLERANCE = 0.125
MIN_AREA = 0.25
LAT_BOTTOM = -58.0
# A border end this near a point of a coast (degrees) ends on that coast.
NEAR = 0.1
LAND = ("ne_50m_land.geojson", "e874b27a51d146452be360cafb3cc50c86001074a67d534113e6534682f9826b")
BORDERS = (
    "ne_50m_admin_0_boundary_lines_land.geojson",
    "2faac4f6b34386f3d21b6e018cf151f241f00e5c936d44dd17d7d9bfb147fa48",
)


def load(folder, source):
    name, expected = source
    raw = open(os.path.join(folder, name), "rb").read()
    found = hashlib.sha256(raw).hexdigest()
    if found != expected:
        sys.exit(f"{name}: sha256 {found}, expected {expected}")
    return json.loads(raw.decode("utf-8"))


def simplify(points, tolerance):
    """Douglas-Peucker; the first and last points are always kept."""
    if len(points) < 3:
        return list(points)
    keep = [False] * len(points)
    keep[0] = keep[-1] = True
    stack = [(0, len(points) - 1)]
    limit = tolerance * tolerance
    while stack:
        a, b = stack.pop()
        (x1, y1), (x2, y2) = points[a], points[b]
        dx, dy = x2 - x1, y2 - y1
        length2 = dx * dx + dy * dy
        worst, index = 0.0, -1
        for i in range(a + 1, b):
            px, py = points[i]
            if length2 == 0:
                d2 = (px - x1) ** 2 + (py - y1) ** 2
            else:
                t = max(0.0, min(1.0, ((px - x1) * dx + (py - y1) * dy) / length2))
                d2 = (px - x1 - t * dx) ** 2 + (py - y1 - t * dy) ** 2
            if d2 > worst:
                worst, index = d2, i
        if worst > limit:
            keep[index] = True
            stack.append((a, index))
            stack.append((index, b))
    return [p for p, k in zip(points, keep) if k]


def area(ring):
    return abs(sum(a[0] * b[1] - b[0] * a[1] for a, b in zip(ring, ring[1:] + ring[:1]))) / 2


def snap(points):
    out = []
    for lon, lat in points:
        p = (round((lon + 180) * GRID), round((90 - lat) * GRID))
        if not out or out[-1] != p:
            out.append(p)
    return out


def ring_on_grid(ring, pinned):
    """A closed ring simplified in pieces that begin and end at the
    pinned points (or, with none, at two points half the ring apart)."""
    if ring[0] == ring[-1]:
        ring = ring[:-1]
    cuts = [i for i, p in enumerate(ring) if p in pinned]
    if len(cuts) < 2:
        first = cuts[0] if cuts else 0
        cuts = sorted({first, (first + len(ring) // 2) % len(ring)})
    out = []
    for a, b in zip(cuts, cuts[1:] + [cuts[0] + len(ring)]):
        piece = [ring[i % len(ring)] for i in range(a, b + 1)]
        out += simplify(piece, TOLERANCE)[:-1]
    grid = snap(out)
    if len(grid) > 1 and grid[0] == grid[-1]:
        grid.pop()
    return grid


def joined(lines):
    """Lines that share an end, joined into longer lines."""
    lines = [list(line) for line in lines]
    done = []
    while lines:
        line = lines.pop()
        grew = True
        while grew:
            grew = False
            for i, other in enumerate(lines):
                if other[0] == line[-1]:
                    line += other[1:]
                elif other[-1] == line[-1]:
                    line += other[-2::-1]
                elif other[-1] == line[0]:
                    line = other + line[1:]
                elif other[0] == line[0]:
                    line = other[::-1] + line[1:]
                else:
                    continue
                del lines[i]
                grew = True
                break
        done.append(line)
    return done


def leb128(n):
    out = bytearray()
    while True:
        if n < 0x80:
            out.append(n)
            return bytes(out)
        out.append(n & 0x7F | 0x80)
        n >>= 7


def section(shapes):
    blob = bytearray(struct.pack("<H", len(shapes)))
    points = 0
    for shape in shapes:
        # A step too long for a signed byte becomes several points.
        final = [shape[0]]
        for x, y in shape[1:]:
            px, py = final[-1]
            parts = max(1, -(-max(abs(x - px), abs(y - py)) // 127))
            for s in range(1, parts + 1):
                final.append((px + (x - px) * s // parts, py + (y - py) * s // parts))
        blob += leb128(len(final)) + struct.pack("<HH", *final[0])
        for (ax, ay), (bx, by) in zip(final, final[1:]):
            dx, dy = bx - ax, by - ay
            if abs(dx) <= 7 and abs(dy) <= 7:
                blob.append((dx + 8) << 4 | (dy + 8))
            else:
                blob += b"\x00" + struct.pack("<bb", dx, dy)
        points += len(final)
    return bytes(blob), points


def nearest(cells, point):
    """The nearest coast point to `point` within NEAR degrees, and the
    index of its ring; None when there is none."""
    cx, cy = int(point[0] // NEAR), int(point[1] // NEAR)
    best = None
    for x in (cx - 1, cx, cx + 1):
        for y in (cy - 1, cy, cy + 1):
            for q, ring in cells.get((x, y), ()):
                d2 = (q[0] - point[0]) ** 2 + (q[1] - point[1]) ** 2
                if d2 <= NEAR * NEAR and (best is None or d2 < best[0]):
                    best = (d2, q, ring)
    return best and best[1:]


def main(folder, out):
    rings = []  # (is an inland sea, points, kept)
    for feature in load(folder, LAND)["features"]:
        g = feature["geometry"]
        for polygon in g["coordinates"] if g["type"] == "MultiPolygon" else [g["coordinates"]]:
            for depth, ring in enumerate(polygon):
                ring = [(p[0], p[1]) for p in ring]
                if max(p[1] for p in ring) >= LAT_BOTTOM:
                    rings.append((depth > 0, ring, area(ring) >= MIN_AREA))
    cells = {}
    for index, (_, ring, _) in enumerate(rings):
        for p in ring:
            cells.setdefault((int(p[0] // NEAR), int(p[1] // NEAR)), []).append((p, index))

    # A border that ends at a coast is made to end on a point of that
    # coast, and that point is kept through the simplification; a border
    # on land left out is left out with it.
    lines, pinned, coastal, lost = [], set(), 0, 0
    for feature in load(folder, BORDERS)["features"]:
        g = feature["geometry"]
        for line in g["coordinates"] if g["type"] == "MultiLineString" else [g["coordinates"]]:
            line = [(p[0], p[1]) for p in line]
            if max(p[1] for p in line) < LAT_BOTTOM:
                continue
            keep = True
            for end in (0, -1):
                found = nearest(cells, line[end])
                if found:
                    line[end] = found[0]
                    keep = keep and rings[found[1]][2]
                    coastal += 1
            if keep:
                pinned |= {line[0], line[-1]}
                lines.append(line)
            else:
                lost += 1

    land, seas = [], []
    for sea, ring, kept in rings:
        if kept:
            grid = ring_on_grid(ring, pinned)
            if len(grid) >= 3:
                (seas if sea else land).append(grid)

    borders = joined([g for g in (snap(simplify(line, TOLERANCE)) for line in lines) if len(g) >= 2])

    blob = bytes([GRID])
    for name, shapes in (("land", land), ("inland seas", seas), ("borders", borders)):
        part, points = section(shapes)
        blob += part
        print(f"{name}: {len(shapes)} shapes, {points} points, {len(part)} bytes")
    print(f"borders: {len(lines)} lines before joining, {coastal} ends on a coast, {lost} lines left out with their land")
    open(out, "wb").write(blob)
    print(f"{out}: {len(blob)} bytes")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])

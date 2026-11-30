"""Make the tray's map data from Natural Earth's 1:50m files.

Usage: python -I make_map.py <folder of Natural Earth files> <out land.bin>
                             [dp DEGREES | vw SQUARE_DEGREES | fewest DEGREES]

Input: public domain, https://www.naturalearthdata.com, as geojson from
the nvkelso/natural-earth-vector repository at release v5.1.2 (commit
f1890d9f152c896d250a77557a5751a93d494776); the files and their hashes
are named below.

Steps:
  - Leave out what lies wholly south of LAT_BOTTOM (the map does not
    show it) and land and lakes smaller than MIN_AREA square degrees,
    which at the furthest zoom are smaller than the dot of a city.
  - Simplify, by one of three methods (METHOD, AMOUNT). A line that ends
    within NEAR degrees of a point of a coast (or, for a state's line,
    of a border) is made to end on that point, and the point is kept
    whatever the simplification, so the lines still meet. A line on
    land left out is left out too.
  - Snap to a grid of GRID points per degree, drop repeats.
  - Join lines end to end: Natural Earth has one line per pair of
    neighbours, and each line costs a header.

Format, little-endian. One byte, GRID; then four sections, each a u16
count and that many shapes.
  1 land      closed rings, filled
  2 water     closed rings, filled as sea over the land and over the
              lines that cross it: the Caspian, and lakes
  3 borders   open lines, between countries
  4 states    open lines, within the countries of STATE_COUNTRIES
A shape: point count (LEB128), u16 x, u16 y, then count-1 steps.
  x = (longitude + 180) * GRID, y = (90 - latitude) * GRID
A step: one byte, high half dx + 8, low half dy + 8, each of -7..7;
or the byte 0 followed by i8 dx, i8 dy. A step of 8 to 14 is written as
two of the first kind, through a point added for the purpose; one over
127 as several of the second.
"""
import hashlib
import heapq
import json
import os
import struct
import sys

GRID = 8
# How to simplify, and by how much:
#   "fewest"  no point left out further than this many degrees from the
#             line that replaces it, in the fewest bytes that allows
#   "dp"      Douglas-Peucker: the same promise, kept by taking the
#             first way found; about a fifth more bytes
#   "vw"      Visvalingam-Whyatt: the smallest triangle, in square
#             degrees, a point may make with its neighbours and stay;
#             no promise about distance
METHOD, AMOUNT = "fewest", 0.125
# "fewest": the most points of the source one line may replace.
REACH = 40
# Whether a step of 8 to 14 grid points is written as two short ones.
SPLIT = True
MIN_AREA = 0.25
LAT_BOTTOM = -58.0
# A line's end this near a point of a coast or a border (degrees) ends on it.
NEAR = 0.1
LAND = ("ne_50m_land.geojson", "e874b27a51d146452be360cafb3cc50c86001074a67d534113e6534682f9826b")
LAKES = ("ne_50m_lakes.geojson", "d350b75978b26fe839b797c2c529b2fb8f47fb3983c03f4964e36d5df9378a52")
BORDERS = (
    "ne_50m_admin_0_boundary_lines_land.geojson",
    "2faac4f6b34386f3d21b6e018cf151f241f00e5c936d44dd17d7d9bfb147fa48",
)
STATES = (
    "ne_50m_admin_1_states_provinces_lines.geojson",
    "72cca93c850d412628a5da4bc5ebfe21ba4d376eb34611bde6b623ee73f0fdcf",
)
# Whose states, by the file's ADM0_NAME (its ADM0_A3 has India's and
# Indonesia's codes the wrong way round). None: all nine the file has.
# These are the seven of the nine where Nord has servers; the other two
# are China and Russia, 3 KB between them.
STATE_COUNTRIES = {
    "Australia",
    "Brazil",
    "Canada",
    "India",
    "Indonesia",
    "South Africa",
    "United States of America",
}


def load(folder, source):
    name, expected = source
    raw = open(os.path.join(folder, name), "rb").read()
    found = hashlib.sha256(raw).hexdigest()
    if found != expected:
        sys.exit(f"{name}: sha256 {found}, expected {expected}")
    return json.loads(raw.decode("utf-8"))


def douglas_peucker(points, tolerance):
    """Keep the point furthest from the straight line between the ends,
    if it is further than the tolerance, and do the same either side."""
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


def visvalingam(points, least):
    """Take away, one at a time, the point that makes the smallest
    triangle with its two neighbours, until none is under `least`."""
    n = len(points)
    before, after = list(range(-1, n - 1)), list(range(1, n + 1))
    gone = [False] * n
    size = [0.0] * n

    def triangle(i):
        (ax, ay), (bx, by), (cx, cy) = points[before[i]], points[i], points[after[i]]
        return abs((bx - ax) * (cy - ay) - (cx - ax) * (by - ay)) / 2

    heap = []
    for i in range(1, n - 1):
        size[i] = triangle(i)
        heap.append((size[i], i))
    heapq.heapify(heap)
    while heap:
        a, i = heapq.heappop(heap)
        if gone[i] or a != size[i]:
            continue
        if a >= least:
            break
        gone[i] = True
        after[before[i]], before[after[i]] = after[i], before[i]
        for j in (before[i], after[i]):
            if 0 < j < n - 1:
                # Never smaller than the triangle just removed, or a
                # point could go before a less important one.
                size[j] = max(triangle(j), a)
                heapq.heappush(heap, (size[j], j))
    return [p for p, g in zip(points, gone) if not g]


def on_grid(point):
    return (round((point[0] + 180) * GRID), round((90 - point[1]) * GRID))


def step_bytes(dx, dy):
    """What section() writes for a step."""
    longer = max(abs(dx), abs(dy))
    return 0 if longer == 0 else 1 if longer <= 7 else 2 if longer <= 14 else 3


def fewest_bytes(points, tolerance):
    """Of all the ways to keep some points so that no point left out is
    further than the tolerance from the line that replaces it, the one
    that section() writes in the fewest bytes (then the fewest points).
    Douglas-Peucker keeps to the same tolerance but takes the first way
    it finds. A line here replaces at most REACH points."""
    n = len(points)
    grid = [on_grid(p) for p in points]
    limit = tolerance * tolerance
    cost = [(0, 0)] + [None] * (n - 1)
    back = [0] * n
    for j in range(1, n):
        x2, y2 = points[j]
        for i in range(max(0, j - REACH), j):
            new = (cost[i][0] + step_bytes(grid[j][0] - grid[i][0], grid[j][1] - grid[i][1]), cost[i][1] + 1)
            if cost[j] is not None and new >= cost[j]:
                continue
            x1, y1 = points[i]
            dx, dy = x2 - x1, y2 - y1
            length2 = dx * dx + dy * dy
            for k in range(i + 1, j):
                px, py = points[k]
                if length2 == 0:
                    d2 = (px - x1) ** 2 + (py - y1) ** 2
                else:
                    t = max(0.0, min(1.0, ((px - x1) * dx + (py - y1) * dy) / length2))
                    d2 = (px - x1 - t * dx) ** 2 + (py - y1 - t * dy) ** 2
                if d2 > limit:
                    break
            else:
                cost[j], back[j] = new, i
    kept = [n - 1]
    while kept[-1]:
        kept.append(back[kept[-1]])
    return [points[i] for i in reversed(kept)]


def simplify(points):
    """The first and last points are always kept."""
    if len(points) < 3:
        return list(points)
    return {"dp": douglas_peucker, "vw": visvalingam, "fewest": fewest_bytes}[METHOD](points, AMOUNT)


def area(ring):
    return abs(sum(a[0] * b[1] - b[0] * a[1] for a, b in zip(ring, ring[1:] + ring[:1]))) / 2


def snap(points):
    out = []
    for point in points:
        p = on_grid(point)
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
        out += simplify(piece)[:-1]
    grid = snap(out)
    if len(grid) > 1 and grid[0] == grid[-1]:
        grid.pop()
    return grid


def line_on_grid(line, pinned):
    """An open line simplified in pieces that end at its pinned points."""
    cuts = [0] + [i for i in range(1, len(line) - 1) if line[i] in pinned] + [len(line) - 1]
    out = [line[0]]
    for a, b in zip(cuts, cuts[1:]):
        out += simplify(line[a : b + 1])[1:]
    return snap(out)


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
        # A step of 8 to 14 is two one-byte steps, a byte less than the
        # long form: by way of the point of the grid nearest its line.
        halved = [final[0]]
        for (ax, ay), (bx, by) in zip(final, final[1:]):
            dx, dy = bx - ax, by - ay
            if SPLIT and 7 < max(abs(dx), abs(dy)) <= 14:
                ways = [
                    (abs(hx * dy - hy * dx), abs(2 * hx - dx) + abs(2 * hy - dy), hx, hy)
                    for hx in range(-7, 8)
                    for hy in range(-7, 8)
                    if abs(dx - hx) <= 7 and abs(dy - hy) <= 7
                ]
                _, _, hx, hy = min(ways)
                halved.append((ax + hx, ay + hy))
            halved.append((bx, by))
        final = halved
        blob += leb128(len(final)) + struct.pack("<HH", *final[0])
        for (ax, ay), (bx, by) in zip(final, final[1:]):
            dx, dy = bx - ax, by - ay
            if abs(dx) <= 7 and abs(dy) <= 7:
                blob.append((dx + 8) << 4 | (dy + 8))
            else:
                blob += b"\x00" + struct.pack("<bb", dx, dy)
        points += len(final)
    return bytes(blob), points


class Near:
    """Points for a line to end on, each with whether what it is part
    of is kept."""

    def __init__(self):
        self.cells = {}

    def add(self, points, kept):
        for p in points:
            self.cells.setdefault((int(p[0] // NEAR), int(p[1] // NEAR)), []).append((p, kept))

    def to(self, point):
        """The nearest within NEAR degrees, and whether it is kept."""
        cx, cy = int(point[0] // NEAR), int(point[1] // NEAR)
        best = None
        for x in (cx - 1, cx, cx + 1):
            for y in (cy - 1, cy, cy + 1):
                for q, kept in self.cells.get((x, y), ()):
                    d2 = (q[0] - point[0]) ** 2 + (q[1] - point[1]) ** 2
                    if d2 <= NEAR * NEAR and (best is None or d2 < best[0]):
                        best = (d2, q, kept)
        return best and best[1:]


def rings_of(data):
    """(depth, points) of every ring north of LAT_BOTTOM: depth 0 is an
    outline, more is a hole in it."""
    for feature in data["features"]:
        g = feature["geometry"]
        for polygon in g["coordinates"] if g["type"] == "MultiPolygon" else [g["coordinates"]]:
            for depth, ring in enumerate(polygon):
                ring = [(p[0], p[1]) for p in ring]
                if max(p[1] for p in ring) >= LAT_BOTTOM:
                    yield depth, ring


def lines_of(data, countries=None):
    for feature in data["features"]:
        if countries is not None and feature["properties"].get("ADM0_NAME") not in countries:
            continue
        g = feature["geometry"]
        for line in g["coordinates"] if g["type"] == "MultiLineString" else [g["coordinates"]]:
            line = [(p[0], p[1]) for p in line]
            if max(p[1] for p in line) >= LAT_BOTTOM:
                yield line


def ended(lines, near, pinned):
    """The lines, each end moved onto the nearest point there is to end
    on and that point pinned, without the lines that end on something
    left out. Also how many ends were moved and how many lines left out."""
    out, moved, lost = [], 0, 0
    for line in lines:
        keep = True
        for end in (0, -1):
            found = near.to(line[end])
            if found:
                line[end], kept = found
                keep = keep and kept
                moved += 1
        if keep:
            pinned |= {line[0], line[-1]}
            out.append(line)
        else:
            lost += 1
    return out, moved, lost


def main(folder, out):
    # Land, and the one sea inside it; then lakes, which are drawn as
    # that sea is.
    rings = [(depth > 0, ring, area(ring) >= MIN_AREA) for depth, ring in rings_of(load(folder, LAND))]
    lakes = [ring for depth, ring in rings_of(load(folder, LAKES)) if depth == 0 and area(ring) >= MIN_AREA]

    near, pinned = Near(), set()
    for _, ring, kept in rings:
        near.add(ring, kept)
    borders, coastal, lost = ended(lines_of(load(folder, BORDERS)), near, pinned)
    for line in borders:
        near.add(line, True)
    states, met, lost_states = ended(lines_of(load(folder, STATES), STATE_COUNTRIES), near, pinned)

    land, water = [], []
    for sea, ring, kept in rings:
        if kept:
            grid = ring_on_grid(ring, pinned)
            if len(grid) >= 3:
                (water if sea else land).append(grid)
    water += [grid for grid in (ring_on_grid(ring, ()) for ring in lakes) if len(grid) >= 3]

    def lines_on_grid(lines):
        return joined([g for g in (line_on_grid(line, pinned) for line in lines) if len(g) >= 2])

    blob = bytes([GRID])
    total = 0
    for name, shapes in (("land", land), ("water", water), ("borders", lines_on_grid(borders)), ("states", lines_on_grid(states))):
        part, points = section(shapes)
        blob += part
        total += points
        print(f"{name}: {len(shapes)} shapes, {points} points, {len(part)} bytes")
    print(f"borders: {len(borders)} lines before joining, {coastal} ends moved onto a coast, {lost} lines left out with their land")
    print(f"states: {len(states)} lines before joining, {met} ends moved onto a coast or a border, {lost_states} left out")
    open(out, "wb").write(blob)
    print(f"{out}: {total} points, {len(blob)} bytes ({METHOD} {AMOUNT})")


if __name__ == "__main__":
    if len(sys.argv) > 3:
        METHOD, AMOUNT = sys.argv[3], float(sys.argv[4])
    main(sys.argv[1], sys.argv[2])

"""Shrink Natural Earth's 1:110m land outline to a few kilobytes.

Usage: python -I make_map.py <ne_110m_land.geojson> <out land.bin>

Input: public domain, https://www.naturalearthdata.com (file from the
nvkelso/natural-earth-vector repository, geojson/ne_110m_land.geojson).

Steps: drop rings smaller than MIN_AREA square degrees, simplify each
ring (Douglas-Peucker, TOLERANCE degrees), snap to a half-degree grid,
and write deltas.

Format, little-endian:
  u16 ring count
  per ring: u16 point count, u16 x, u16 y, then (count-1) pairs of i8 dx, dy
  x = (longitude + 180) * 2, y = (90 - latitude) * 2
A step too long for an i8 is split into several points.
"""
import json
import struct
import sys

TOLERANCE = 0.6
MIN_AREA = 6.0


def simplify(points, tolerance):
    if len(points) < 3:
        return points
    (x1, y1), (x2, y2) = points[0], points[-1]
    dx, dy = x2 - x1, y2 - y1
    length2 = dx * dx + dy * dy
    worst, index = 0.0, 0
    for i in range(1, len(points) - 1):
        px, py = points[i]
        if length2 == 0:
            d2 = (px - x1) ** 2 + (py - y1) ** 2
        else:
            t = max(0.0, min(1.0, ((px - x1) * dx + (py - y1) * dy) / length2))
            d2 = (px - x1 - t * dx) ** 2 + (py - y1 - t * dy) ** 2
        if d2 > worst:
            worst, index = d2, i
    if worst <= tolerance * tolerance:
        return [points[0], points[-1]]
    return simplify(points[: index + 1], tolerance)[:-1] + simplify(points[index:], tolerance)


def area(ring):
    return abs(sum(a[0] * b[1] - b[0] * a[1] for a, b in zip(ring, ring[1:] + ring[:1]))) / 2


def main(source, out):
    data = json.load(open(source, encoding="utf-8"))
    rings = []
    for feature in data["features"]:
        geometry = feature["geometry"]
        polygons = geometry["coordinates"] if geometry["type"] == "MultiPolygon" else [geometry["coordinates"]]
        for polygon in polygons:
            rings.append([(p[0], p[1]) for p in polygon[0]])  # outer ring only

    blob = bytearray()
    kept = points_out = 0
    for ring in rings:
        if area(ring) < MIN_AREA:
            continue
        # A closed ring: simplify the two halves so the ends are kept.
        if ring[0] == ring[-1]:
            ring = ring[:-1]
        half = len(ring) // 2
        ring = simplify(ring[: half + 1], TOLERANCE)[:-1] + simplify(ring[half:] + ring[:1], TOLERANCE)[:-1]
        grid = []
        for lon, lat in ring:
            p = (round((lon + 180) * 2), round((90 - lat) * 2))
            if not grid or grid[-1] != p:
                grid.append(p)
        if len(grid) < 3:
            continue
        # Split steps that do not fit a signed byte.
        final = [grid[0]]
        for x, y in grid[1:]:
            px, py = final[-1]
            steps = max(1, -(-max(abs(x - px), abs(y - py)) // 127))
            for s in range(1, steps + 1):
                final.append((px + (x - px) * s // steps, py + (y - py) * s // steps))
        blob += struct.pack("<HHH", len(final), *final[0])
        for (ax, ay), (bx, by) in zip(final, final[1:]):
            blob += struct.pack("<bb", bx - ax, by - ay)
        kept += 1
        points_out += len(final)
    blob = struct.pack("<H", kept) + blob
    open(out, "wb").write(blob)
    print(f"{len(rings)} rings in, {kept} kept, {points_out} points, {len(blob)} bytes")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])

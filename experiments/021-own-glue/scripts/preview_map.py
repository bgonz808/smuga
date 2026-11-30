"""Draw land.bin to a PNG, to look at the data without running the tray.

Usage: python -I preview_map.py <land.bin> <out.png> [longitude latitude zoom [scale]]

The view is the tray's: 560 x 222 at scale 1, latitudes 84 to -58 at
zoom 1, the given point in the middle. The format is read as map.rs
reads it (see make_map.py); the drawing is this script's own.
"""
import struct
import sys
import zlib

W, H = 560, 222
LAT_TOP, LAT_BOTTOM = 84.0, -58.0
SEA, LAND, BORDER, STATE = (22, 30, 42), (66, 80, 94), (40, 50, 64), (54, 66, 80)
# States' lines are drawn from this zoom up, as in map.rs.
STATE_ZOOM = 2.5


def sections(data):
    grid, o = data[0], 1
    out = []
    while o < len(data):
        (count,) = struct.unpack_from("<H", data, o)
        o += 2
        shapes = []
        for _ in range(count):
            n = shift = 0
            while True:
                b = data[o]
                o += 1
                n |= (b & 0x7F) << shift
                shift += 7
                if b < 0x80:
                    break
            x, y = struct.unpack_from("<HH", data, o)
            o += 4
            shape = [(x, y)]
            for _ in range(n - 1):
                b = data[o]
                o += 1
                if b == 0:
                    dx, dy = struct.unpack_from("<bb", data, o)
                    o += 2
                else:
                    dx, dy = (b >> 4) - 8, (b & 15) - 8
                x, y = x + dx, y + dy
                shape.append((x, y))
            shapes.append([(px / grid - 180.0, 90.0 - py / grid) for px, py in shape])
        out.append(shapes)
    if o != len(data):
        sys.exit(f"{len(data) - o} bytes left over")
    return out


def main(source, out, lon=0.0, lat=(LAT_TOP + LAT_BOTTOM) / 2, zoom=1.0, scale=1.0):
    w, h = round(W * scale), round(H * scale)
    sx, sy = w / 360.0 * zoom, h / (LAT_TOP - LAT_BOTTOM) * zoom
    land, seas, borders, states = sections(open(source, "rb").read())
    rows = [bytearray(bytes(SEA) * w) for _ in range(h)]

    def place(shape, turn):
        return [(w / 2 + (x - lon + turn) * sx, h / 2 + (lat - y) * sy) for x, y in shape]

    def fill(points, colour):
        ys = [p[1] for p in points]
        for row in range(max(0, int(min(ys))), min(h, int(max(ys)) + 1)):
            y = row + 0.5
            xs = sorted(
                ax + (y - ay) * (bx - ax) / (by - ay)
                for (ax, ay), (bx, by) in zip(points, points[1:] + points[:1])
                if (ay <= y) != (by <= y)
            )
            for a, b in zip(xs[::2], xs[1::2]):
                a, b = max(0, round(a)), min(w, round(b))
                if b > a:
                    rows[row][a * 3 : b * 3] = bytes(colour) * (b - a)

    def line(points, colour):
        for (ax, ay), (bx, by) in zip(points, points[1:]):
            steps = max(1, int(max(abs(bx - ax), abs(by - ay))))
            if steps > 4 * (w + h):
                continue
            for s in range(steps + 1):
                x, y = round(ax + (bx - ax) * s / steps), round(ay + (by - ay) * s / steps)
                if 0 <= x < w and 0 <= y < h:
                    rows[y][x * 3 : x * 3 + 3] = bytes(colour)

    for turn in (-360.0, 0.0, 360.0):
        for ring in land:
            fill(place(ring, turn), LAND)
    for turn in (-360.0, 0.0, 360.0):
        for state in states if zoom >= STATE_ZOOM else ():
            line(place(state, turn), STATE)
        for border in borders:
            line(place(border, turn), BORDER)
    for turn in (-360.0, 0.0, 360.0):
        for ring in seas:
            fill(place(ring, turn), SEA)

    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))

    raw = b"".join(b"\x00" + bytes(row) for row in rows)
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")
    open(out, "wb").write(png)
    print(f"{out}: {w} x {h}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2], *[float(a) for a in sys.argv[3:]])

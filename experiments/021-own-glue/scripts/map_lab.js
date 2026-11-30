// The map's simplifiers and its file format, as make_map.py has them,
// for the page that map_lab.py makes. The same steps in the same order:
// with make_map.py's settings this gives make_map.py's bytes, which
// map_lab.py checks when node is there to run it.
"use strict";

// Python's round(): a half goes to the even neighbour.
function pyRound(v) {
  const r = Math.round(v);
  return Math.abs(v - Math.trunc(v)) === 0.5 && r % 2 !== 0 ? r - 1 : r;
}

function segD2(px, py, x1, y1, x2, y2) {
  const dx = x2 - x1, dy = y2 - y1, l2 = dx * dx + dy * dy;
  if (l2 === 0) return (px - x1) ** 2 + (py - y1) ** 2;
  const t = Math.max(0, Math.min(1, ((px - x1) * dx + (py - y1) * dy) / l2));
  return (px - x1 - t * dx) ** 2 + (py - y1 - t * dy) ** 2;
}

function area(ring) {
  let s = 0;
  for (let i = 0; i < ring.length; i++) {
    const a = ring[i], b = ring[(i + 1) % ring.length];
    s += a[0] * b[1] - b[0] * a[1];
  }
  return Math.abs(s) / 2;
}

// Each simplifier is given points and returns the indices it keeps,
// the first and the last always among them.
function douglasPeucker(points, tolerance) {
  const n = points.length, keep = new Uint8Array(n), limit = tolerance * tolerance;
  keep[0] = keep[n - 1] = 1;
  const stack = [[0, n - 1]];
  while (stack.length) {
    const [a, b] = stack.pop();
    const [x1, y1] = points[a], [x2, y2] = points[b];
    let worst = 0, index = -1;
    for (let i = a + 1; i < b; i++) {
      const d2 = segD2(points[i][0], points[i][1], x1, y1, x2, y2);
      if (d2 > worst) { worst = d2; index = i; }
    }
    if (worst > limit) { keep[index] = 1; stack.push([a, index], [index, b]); }
  }
  const out = [];
  for (let i = 0; i < n; i++) if (keep[i]) out.push(i);
  return out;
}

function visvalingam(points, least) {
  const n = points.length;
  const before = new Int32Array(n), after = new Int32Array(n), gone = new Uint8Array(n);
  const size = new Float64Array(n);
  for (let i = 0; i < n; i++) { before[i] = i - 1; after[i] = i + 1; }
  const triangle = (i) => {
    const a = points[before[i]], b = points[i], c = points[after[i]];
    return Math.abs((b[0] - a[0]) * (c[1] - a[1]) - (c[0] - a[0]) * (b[1] - a[1])) / 2;
  };
  // A heap of [size, index], smallest first, then the lower index.
  const heap = [];
  const less = (p, q) => p[0] < q[0] || (p[0] === q[0] && p[1] < q[1]);
  const push = (item) => {
    let i = heap.push(item) - 1;
    while (i > 0) {
      const up = (i - 1) >> 1;
      if (!less(heap[i], heap[up])) break;
      [heap[i], heap[up]] = [heap[up], heap[i]];
      i = up;
    }
  };
  const pop = () => {
    const top = heap[0], last = heap.pop();
    if (heap.length) {
      heap[0] = last;
      let i = 0;
      for (;;) {
        const l = 2 * i + 1, r = l + 1;
        let m = i;
        if (l < heap.length && less(heap[l], heap[m])) m = l;
        if (r < heap.length && less(heap[r], heap[m])) m = r;
        if (m === i) break;
        [heap[i], heap[m]] = [heap[m], heap[i]];
        i = m;
      }
    }
    return top;
  };
  for (let i = 1; i < n - 1; i++) { size[i] = triangle(i); push([size[i], i]); }
  while (heap.length) {
    const [a, i] = pop();
    if (gone[i] || a !== size[i]) continue;
    if (a >= least) break;
    gone[i] = 1;
    after[before[i]] = after[i];
    before[after[i]] = before[i];
    for (const j of [before[i], after[i]]) {
      if (j > 0 && j < n - 1) { size[j] = Math.max(triangle(j), a); push([size[j], j]); }
    }
  }
  const out = [];
  for (let i = 0; i < n; i++) if (!gone[i]) out.push(i);
  return out;
}

function stepBytes(dx, dy, split) {
  const longer = Math.max(Math.abs(dx), Math.abs(dy));
  return longer === 0 ? 0 : longer <= 7 ? 1 : split && longer <= 14 ? 2 : 3;
}

function fewestBytes(points, tolerance, o) {
  const n = points.length, limit = tolerance * tolerance;
  const gx = new Int32Array(n), gy = new Int32Array(n);
  for (let i = 0; i < n; i++) {
    gx[i] = pyRound((points[i][0] + 180) * o.grid);
    gy[i] = pyRound((90 - points[i][1]) * o.grid);
  }
  const bytes = new Int32Array(n).fill(-1), count = new Int32Array(n), back = new Int32Array(n);
  bytes[0] = 0;
  for (let j = 1; j < n; j++) {
    const x2 = points[j][0], y2 = points[j][1];
    for (let i = Math.max(0, j - o.reach); i < j; i++) {
      const nb = bytes[i] + stepBytes(gx[j] - gx[i], gy[j] - gy[i], o.split), nc = count[i] + 1;
      if (bytes[j] >= 0 && (nb > bytes[j] || (nb === bytes[j] && nc >= count[j]))) continue;
      const x1 = points[i][0], y1 = points[i][1];
      let ok = true;
      for (let k = i + 1; k < j; k++) {
        if (segD2(points[k][0], points[k][1], x1, y1, x2, y2) > limit) { ok = false; break; }
      }
      if (ok) { bytes[j] = nb; count[j] = nc; back[j] = i; }
    }
  }
  const kept = [n - 1];
  while (kept[kept.length - 1]) kept.push(back[kept[kept.length - 1]]);
  return kept.reverse();
}

function simplify(points, o, errors) {
  if (points.length < 3) return points.slice();
  const kept = o.method === "dp" ? douglasPeucker(points, o.amount)
    : o.method === "vw" ? visvalingam(points, o.amount)
    : fewestBytes(points, o.amount, o);
  if (errors) {
    // How far each point left out is from the line that replaces it.
    for (let s = 0; s + 1 < kept.length; s++) {
      const a = points[kept[s]], b = points[kept[s + 1]];
      for (let k = kept[s] + 1; k < kept[s + 1]; k++) {
        errors.push(Math.sqrt(segD2(points[k][0], points[k][1], a[0], a[1], b[0], b[1])));
      }
      errors.push(0);
    }
  }
  return kept.map((i) => points[i]);
}

const key = (p) => p[0] + "," + p[1];

function snap(points, grid) {
  const out = [];
  for (const p of points) {
    const g = [pyRound((p[0] + 180) * grid), pyRound((90 - p[1]) * grid)];
    const last = out[out.length - 1];
    if (!last || last[0] !== g[0] || last[1] !== g[1]) out.push(g);
  }
  return out;
}

function ringOnGrid(ring, pinned, o, errors) {
  if (key(ring[0]) === key(ring[ring.length - 1])) ring = ring.slice(0, -1);
  const n = ring.length;
  let cuts = [];
  if (pinned.size) for (let i = 0; i < n; i++) if (pinned.has(key(ring[i]))) cuts.push(i);
  if (cuts.length < 2) {
    const first = cuts.length ? cuts[0] : 0;
    cuts = [...new Set([first, (first + Math.floor(n / 2)) % n])].sort((a, b) => a - b);
  }
  let out = [];
  for (let c = 0; c < cuts.length; c++) {
    const a = cuts[c], b = c + 1 < cuts.length ? cuts[c + 1] : cuts[0] + n;
    const piece = [];
    for (let i = a; i <= b; i++) piece.push(ring[i % n]);
    const s = simplify(piece, o, errors);
    s.pop();
    out = out.concat(s);
  }
  const grid = snap(out, o.grid);
  if (grid.length > 1 && grid[0][0] === grid[grid.length - 1][0] && grid[0][1] === grid[grid.length - 1][1]) grid.pop();
  return grid;
}

function lineOnGrid(line, pinned, o, errors) {
  const cuts = [0];
  for (let i = 1; i < line.length - 1; i++) if (pinned.has(key(line[i]))) cuts.push(i);
  cuts.push(line.length - 1);
  let out = [line[0]];
  for (let c = 0; c + 1 < cuts.length; c++) {
    out = out.concat(simplify(line.slice(cuts[c], cuts[c + 1] + 1), o, errors).slice(1));
  }
  return snap(out, o.grid);
}

function joined(lines) {
  lines = lines.map((l) => l.slice());
  const same = (p, q) => p[0] === q[0] && p[1] === q[1];
  const done = [];
  while (lines.length) {
    let line = lines.pop();
    let grew = true;
    while (grew) {
      grew = false;
      for (let i = 0; i < lines.length; i++) {
        const other = lines[i], end = line[line.length - 1];
        if (same(other[0], end)) line = line.concat(other.slice(1));
        else if (same(other[other.length - 1], end)) line = line.concat(other.slice(0, -1).reverse());
        else if (same(other[other.length - 1], line[0])) line = other.concat(line.slice(1));
        else if (same(other[0], line[0])) line = other.slice().reverse().concat(line.slice(1));
        else continue;
        lines.splice(i, 1);
        grew = true;
        break;
      }
    }
    done.push(line);
  }
  return done;
}

// What the file holds for these shapes: its size, and the points as
// the tray will read them back.
function section(shapes, o) {
  let bytes = 2, header = 2, one = 0, two = 0, three = 0, points = 0;
  const drawn = [];
  for (const shape of shapes) {
    let final = [shape[0]];
    for (let s = 1; s < shape.length; s++) {
      const [x, y] = shape[s], [px, py] = final[final.length - 1];
      const parts = Math.max(1, Math.ceil(Math.max(Math.abs(x - px), Math.abs(y - py)) / 127));
      for (let k = 1; k <= parts; k++) {
        final.push([px + Math.floor(((x - px) * k) / parts), py + Math.floor(((y - py) * k) / parts)]);
      }
    }
    const halved = [final[0]];
    for (let s = 1; s < final.length; s++) {
      const [ax, ay] = final[s - 1], [bx, by] = final[s];
      const dx = bx - ax, dy = by - ay, longer = Math.max(Math.abs(dx), Math.abs(dy));
      if (o.split && longer > 7 && longer <= 14) {
        let best = null;
        for (let hx = -7; hx <= 7; hx++) {
          for (let hy = -7; hy <= 7; hy++) {
            if (Math.abs(dx - hx) > 7 || Math.abs(dy - hy) > 7) continue;
            const way = [Math.abs(hx * dy - hy * dx), Math.abs(2 * hx - dx) + Math.abs(2 * hy - dy), hx, hy];
            if (!best || way[0] < best[0] || (way[0] === best[0] && way[1] < best[1])) best = way;
          }
        }
        halved.push([ax + best[2], ay + best[3]]);
        two++;
      }
      halved.push([bx, by]);
    }
    final = halved;
    const head = (final.length < 128 ? 1 : 2) + 4;
    bytes += head;
    header += head;
    for (let s = 1; s < final.length; s++) {
      const dx = final[s][0] - final[s - 1][0], dy = final[s][1] - final[s - 1][1];
      if (Math.abs(dx) <= 7 && Math.abs(dy) <= 7) { bytes += 1; one++; } else { bytes += 3; three++; }
    }
    points += final.length;
    drawn.push(final);
  }
  // `two` counted pairs of one-byte steps that stand for one step.
  return { bytes, header, one: one - 2 * two, two, three, points, shapes: drawn };
}

// Shapes' starting points as differences from the nearest shape not yet
// written, in as many bytes as each difference needs: what that would
// take off the 4 bytes a start costs now.
function cheaperStarts(shapes) {
  if (!shapes.length) return 0;
  const size = (v) => { let z = v < 0 ? -2 * v - 1 : 2 * v, k = 1; while (z >= 0x80) { z = Math.floor(z / 128); k++; } return k; };
  const left = shapes.map((s) => s[0]);
  let at = left.shift(), total = size(at[0]) + size(at[1]);
  while (left.length) {
    let best = 0, bestD = Infinity;
    for (let i = 0; i < left.length; i++) {
      const d = Math.abs(left[i][0] - at[0]) + Math.abs(left[i][1] - at[1]);
      if (d < bestD) { bestD = d; best = i; }
    }
    const next = left.splice(best, 1)[0];
    total += size(next[0] - at[0]) + size(next[1] - at[1]);
    at = next;
  }
  return 4 * shapes.length - total;
}

// data: { rings: [{k: "land" | "sea" | "lake", a: area, p: points}],
//         borders: [{need, p}], states: [{need, n: country, p}] }
// where `need` is the area of the smallest land a line ends on (null:
// none), so the line is left out when that land is.
// o: { method, amount, grid, minArea, reach, split, lakes, borders,
//      countries: Set of names, circles: least area or 0 }
function make(data, o) {
  const errors = [];
  const keptLine = (l) => l.need === null || l.need >= o.minArea;
  const borders = o.borders ? data.borders.filter(keptLine) : [];
  const states = data.states.filter((l) => o.countries.has(l.n) && keptLine(l));
  const pinned = new Set();
  for (const l of borders.concat(states)) { pinned.add(key(l.p[0])); pinned.add(key(l.p[l.p.length - 1])); }

  const land = [], water = [], circles = [];
  for (const r of data.rings) {
    if (r.k === "lake") continue;
    if (r.a < o.minArea) {
      if (r.k === "land" && o.circles && r.a >= o.circles) circles.push(r);
      continue;
    }
    const grid = ringOnGrid(r.p, pinned, o, errors);
    if (grid.length >= 3) (r.k === "sea" ? water : land).push(grid);
  }
  if (o.lakes) {
    for (const r of data.rings) {
      if (r.k !== "lake" || r.a < o.minArea) continue;
      const grid = ringOnGrid(r.p, new Set(), o, errors);
      if (grid.length >= 3) water.push(grid);
    }
  }
  const lines = (ls) => joined(ls.map((l) => lineOnGrid(l.p, pinned, o, errors)).filter((g) => g.length >= 2));
  const parts = {
    land: section(land, o),
    water: section(water, o),
    borders: section(lines(borders), o),
    states: section(lines(states), o),
  };
  let bytes = 1;
  for (const name in parts) bytes += parts[name].bytes;
  let starts = 0;
  for (const name in parts) starts += cheaperStarts(parts[name].shapes);
  errors.sort((a, b) => a - b);
  return { parts, bytes, circles, starts, errors };
}

if (typeof module !== "undefined") module.exports = { make, area };

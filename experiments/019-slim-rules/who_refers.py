"""Who refers to whom in the linked program.

    python who_refers.py <program.ll> <regex-on-symbol-name> [depth]

Reads LLVM's text form of the whole linked program (cargo rustc ...
-- --emit=llvm-ir, with lto on) and, for the first symbol whose name
matches, walks upward: what refers to it, what refers to that.
Shows the shortest chain to each first symbol outside the crate named
by the text, which is where a cut has to be made.
"""
import collections, re, sys

path, needle = sys.argv[1], sys.argv[2]
depth = int(sys.argv[3]) if len(sys.argv) > 3 else 12
sym = re.compile(r'@("[^"]+"|[\w.$]+)')
refs = collections.defaultdict(set)   # symbol -> symbols that refer to it
current = None
with open(path, encoding="utf-8", errors="replace") as f:
    for line in f:
        if line.startswith("define "):
            m = sym.search(line); current = m.group(1) if m else None
            continue
        if line.startswith("}"):
            current = None; continue
        if line.startswith("@"):
            m = sym.match(line); owner = m.group(1)
            for other in sym.findall(line)[1:]:
                refs[other].add(owner)
            continue
        if current and "@" in line:
            for other in sym.findall(line):
                if other != current:
                    refs[other].add(current)
seeds = [s for s in refs if re.search(needle, s)]
print(f"{len(seeds)} referenced symbols contain {needle!r}")
crate = re.match(r"\w+", needle).group(0)
seen, queue, shown = set(seeds), collections.deque((s, (s,)) for s in seeds), 0
while queue and shown < 12:
    s, chain = queue.popleft()
    if len(chain) > depth: continue
    for up in refs.get(s, ()):
        if up in seen: continue
        seen.add(up)
        if crate not in up and "drop_glue" not in up and not up.startswith("anon."):
            shown += 1
            print("\n".join("   " * i + c[:230] for i, c in enumerate(reversed(chain + (up,)))), "\n")
        else:
            queue.append((up, chain + (up,)))

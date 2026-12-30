"""Each step that uses taiki-e/install-action says `fallback: none`, and
none turns its checksum off.

    python -I -B scripts/tool_installs.py PATH...         files, or folders of .yml
    python -I -B scripts/tool_installs.py must-fail FILE  that it can refuse

The action installs a tool from its own list, each file held to the
SHA-256 recorded there. As it comes (`fallback: cargo-binstall`), a
tool or a version missing from that list is handed to cargo-binstall
instead: fetched with no recorded hash, by a program given the
workflow's token. `checksum: false` drops the check for the listed ones
too. Until 2026-12-29 only a comment beside each use kept
`fallback: none` there.

Read by line: Python's own library has no YAML parser, and none is
installed for this. A step is its `uses:` line and the lines about it
indented at least as far. What is not understood is refused, not
passed: inputs written on one line in braces, an input given twice, a
line that names the action anywhere but in a step's `uses:`. So is an
input whose name is not one of the action's three, letter for letter:
`Checksum: false`, or a name with an escape in it, may well be taken
by GitHub for `checksum`, and would otherwise not be seen here.

`must-fail` is for scripts/testdata/tool-installs-must-fail.yml: the
lines refused must be exactly the ones marked "must be refused" there,
and at least one use must pass, so a pass on our own workflows is known
to be able to fail.

Exit 0: as required. 1: something refused (for must-fail: not refused
as marked). 2: wrong use, or a file not read.
"""
import pathlib
import re
import sys

ACTION = "taiki-e/install-action"
# The action's inputs (its action.yml, at 2.91.1). One more in a later
# release has to be added here before a step can use it.
INPUTS = ("tool", "fallback", "checksum")
MARK = "must be refused"
USES = re.compile(r"^(\s*)(-\s+)?uses:\s*(\S+)")
KEY = re.compile(r"^(\s*)(-\s+)?([^\s:#][^:]*?):(?:\s+(.*)|\s*)$")
DASH = re.compile(r"^\s*-\s+")


def indent(line):
    return len(line) - len(line.lstrip(" "))


def quiet(line):
    """Blank, or a comment alone."""
    text = line.strip()
    return not text or text.startswith("#")


def bare(value):
    """A key or a value without its comment and its quotes."""
    value = (value or "").strip()
    if value.startswith("#"):
        return ""
    value = re.sub(r"\s#.*$", "", value).strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        value = value[1:-1]
    return value


def shown(value):
    return ascii(value[:40])


def uses_of(lines):
    """{index of a `uses:` line that names the action: the column its step's keys are at}."""
    found = {}
    for i, line in enumerate(lines):
        m = USES.match(line)
        if not m:
            continue
        name = bare(m.group(3)).split("@")[0].lower()
        if name == ACTION or name.startswith(ACTION + "/"):
            found[i] = len(m.group(1)) + len(m.group(2) or "")
    return found


def step(lines, i, col):
    """The lines of the step whose `uses:` is line i, comments and blanks left out."""
    first = i
    if not USES.match(lines[i]).group(2):
        j = i - 1
        while j >= 0 and (quiet(lines[j]) or indent(lines[j]) >= col):
            j -= 1
        dash = DASH.match(lines[j]) if j >= 0 else None
        first = j if dash and len(dash.group(0)) == col else j + 1
    end = i + 1
    while end < len(lines) and (quiet(lines[end]) or indent(lines[end]) >= col):
        end += 1
    return [(k, lines[k]) for k in range(first, end) if not quiet(lines[k])]


def faults(lines, i, col):
    """What is wrong with the inputs of the step whose `uses:` is line i."""
    body = step(lines, i, col)
    withs = []
    for at, (_, text) in enumerate(body):
        m = KEY.match(text)
        if m and len(m.group(1)) + len(m.group(2) or "") == col and bare(m.group(3)) == "with":
            withs.append((at, m.group(4)))
    if not withs:
        return ["no inputs, so no `fallback: none`: a tool missing from the action's list would go to cargo-binstall"]
    if len(withs) > 1:
        return ["`with:` twice; not read"]
    at, rest = withs[0]
    if bare(rest):
        return ["the inputs are not written one to a line under `with:`; not read"]
    inputs = {}
    child = None
    for k, text in body[at + 1:]:
        depth = indent(text)
        if depth <= col:
            break
        if child is None:
            child = depth
        if depth > child:
            continue
        m = KEY.match(text)
        if depth < child or not m or m.group(2) or bare(m.group(3)) == "<<":
            return [f"line {k + 1}, under `with:`, is not read as an input"]
        key = bare(m.group(3))
        if key not in INPUTS:
            return [f"the input {shown(key)} is not one of the action's, as they are written ({', '.join(INPUTS)}); not read"]
        if key in inputs:
            return [f"the input {shown(key)} is given twice"]
        inputs[key] = bare(m.group(4))
    found = []
    fallback = inputs.get("fallback")
    if fallback is None:
        found.append("no `fallback: none`: a tool missing from the action's list would go to cargo-binstall")
    elif fallback != "none":
        found.append(f"fallback is {shown(fallback)}, not none")
    checksum = inputs.get("checksum")
    if checksum is not None and checksum != "true":
        found.append(f"checksum is {shown(checksum)}: the files would not be held to the SHA-256 recorded for them")
    return found


def check(lines):
    """(how many uses of the action, [(line number, what is wrong)])."""
    uses = uses_of(lines)
    found = [(i + 1, fault) for i, col in uses.items() for fault in faults(lines, i, col)]
    for i, line in enumerate(lines):
        if i not in uses and not quiet(line) and ACTION in line.lower():
            found.append((i + 1, "the action is named here, but not as a step's `uses:`; not read"))
    return len(uses), sorted(found)


def stop(words):
    print(f"tool installs: {words}", file=sys.stderr)
    sys.exit(2)


def read(path):
    try:
        return path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as error:
        stop(f"{path} not read ({type(error).__name__})")


def files(names):
    found = []
    for name in names:
        path = pathlib.Path(name)
        if path.is_dir():
            found += sorted(p for p in path.rglob("*") if p.suffix in (".yml", ".yaml") and p.is_file())
        elif path.is_file():
            found.append(path)
        else:
            stop(f"{name} is neither a file nor a folder")
    return found


def must_fail(name):
    path = pathlib.Path(name)
    lines = read(path)
    marked = {i + 1 for i, line in enumerate(lines) if MARK in line and not quiet(line)}
    uses, found = check(lines)
    refused = {line for line, _ in found}
    passed = uses - len(refused & {i + 1 for i in uses_of(lines)})
    if marked and refused == marked and passed > 0:
        print(f"the faulty example was refused: {len(marked)} lines, each of them marked; {passed} sound uses passed")
        return 0
    for line, fault in found:
        print(f"{path}:{line}: {fault}")
    print(
        "tool installs: the example was not refused as marked"
        f" (marked and passed: {sorted(marked - refused) or 'none'};"
        f" refused and not marked: {sorted(refused - marked) or 'none'};"
        f" sound uses passed: {passed})",
        file=sys.stderr,
    )
    return 1


def main(args):
    if len(args) == 2 and args[0] == "must-fail":
        return must_fail(args[1])
    if not args or args[0] == "must-fail":
        stop("usage: tool_installs.py PATH... | must-fail FILE")
    paths = files(args)
    uses = 0
    wrong = 0
    for path in paths:
        count, found = check(read(path))
        uses += count
        wrong += len(found)
        for line, fault in found:
            print(f"{path}:{line}: {fault}")
    if wrong:
        print(f"tool installs: refused, {wrong} of them, in the uses of {ACTION}", file=sys.stderr)
        return 1
    print(f"tool installs: {uses} uses of {ACTION} in {len(paths)} files, each with fallback: none and its checksum on")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))

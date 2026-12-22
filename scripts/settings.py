"""Each name in a JSON file and its value, one to a line.

    python -I -B scripts/settings.py <file>
    python -I -B scripts/settings.py self-test

For reading, in a run's log, the settings another maker's program ships
with (scripts/nord-compare.sh files). The file is not ours, and a runner
reads what a step prints: a line that starts `::` or `##[` is a command
to it, and an escape character can redraw what a person sees. So,
whatever the file holds:

- every line printed starts with a full stop (the path to a value, as
  in `.a.b[0].c = 1`), so none can be a command;
- names and values are printed as JSON writes them, in ASCII: a line
  break, an escape or a letter outside ASCII is printed as its escape
  (`\\n`, `\\u001b`) and not as itself;
- a value longer than 200 characters is cut, and its length given.

A value that is text holding JSON of its own (settings are often kept
so) is read as well: its names come under the path followed by `:json`.

Nothing of the file is run or written out. A file that is not JSON, or
is longer than 1 MiB, is refused in words that quote none of it.
"""

import json
import re
import sys

LONGEST_FILE = 1 << 20
LONGEST_VALUE = 200
# How many times text that holds JSON is opened, one inside another.
DEEPEST = 3
PLAIN = re.compile(r"[A-Za-z0-9_-]+")


def lines(value, path="", depth=0):
    """A line for each value under `value`: the path to it, then the value."""
    if isinstance(value, dict) and value:
        for name, inner in value.items():
            step = name if PLAIN.fullmatch(name) else "[" + json.dumps(name) + "]"
            yield from lines(inner, f"{path}.{step}", depth)
        return
    if isinstance(value, list) and value:
        for at, inner in enumerate(value):
            yield from lines(inner, f"{path}[{at}]", depth)
        return
    if isinstance(value, str) and depth < DEEPEST and value.lstrip()[:1] in ("{", "["):
        try:
            held = json.loads(value)
        except ValueError:
            held = None
        if isinstance(held, (dict, list)) and held:
            yield from lines(held, f"{path}:json", depth + 1)
            return
    text = json.dumps(value)
    if len(text) > LONGEST_VALUE:
        text = f"{text[:LONGEST_VALUE]} (cut: {len(text)} characters)"
    yield f"{path if path.startswith('.') else '.' + path} = {text}"


def self_test() -> None:
    hostile = {
        "::error::a name": "::add-mask::a value",
        "##[group]": ["\n::stop-commands::t", "\x1b[2Jgone", "caf\u00e9"],
        "line\nbreak": {"text": json.dumps({"::notice::": "\r\n::warning::x"})},
        "long": "x" * 5000,
        "empty": {},
        "none": None,
        "number": 25,
    }
    # The test can fail: written out as they are, these do start lines
    # that a runner would take for commands.
    raw = "\n".join(f"{name}={value}" for name, value in hostile.items())
    assert any(line.startswith(("::", "##[")) for line in raw.splitlines())

    for document in (hostile, [hostile], "::error::x", json.dumps(hostile)):
        for line in lines(document):
            assert line.startswith("."), line
            assert all(" " <= letter <= "~" for letter in line), line
            assert len(line) < 400, line

    out = list(lines(hostile))
    assert '.["::error::a name"] = "::add-mask::a value"' in out
    assert '.["##[group]"][0] = "\\n::stop-commands::t"' in out
    assert '.["##[group]"][1] = "\\u001b[2Jgone"' in out
    assert '.["##[group]"][2] = "caf\\u00e9"' in out
    assert '.["line\\nbreak"].text:json.["::notice::"] = "\\r\\n::warning::x"' in out
    assert '.long = "' + "x" * 199 + " (cut: 5002 characters)" in out
    assert ".empty = {}" in out and ".none = null" in out and ".number = 25" in out
    assert list(lines(7)) == [". = 7"]
    assert list(lines([1, [2]])) == [".[0] = 1", ".[1][0] = 2"]
    # Text that only looks like JSON is a value like any other.
    assert list(lines({"a": "{not json"})) == ['.a = "{not json"']
    print("settings: self-test ok")


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    if sys.argv[1] == "self-test":
        self_test()
        return 0
    with open(sys.argv[1], "rb") as file:
        data = file.read(LONGEST_FILE + 1)
    if len(data) > LONGEST_FILE:
        print("settings: longer than 1 MiB, not read", file=sys.stderr)
        return 1
    try:
        document = json.loads(data)
        out = list(lines(document))
    except (ValueError, RecursionError) as error:
        print(f"settings: not read as JSON ({type(error).__name__})", file=sys.stderr)
        return 1
    print("\n".join(out))
    return 0


if __name__ == "__main__":
    sys.exit(main())

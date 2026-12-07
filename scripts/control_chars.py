"""No control characters in the repository's text files.

    python -I scripts/control_chars.py           every tracked file
    python -I scripts/control_chars.py self-test  that it can find them

An edit made through a program can turn a backslash and a letter into
one control character: `data\\api-addresses` became "data", a bell,
"pi-addresses" in three files, and four paths in a lab's script lost
their backslash-r and backslash-t, on 2026-12-07 and before. Nothing
complained: a bell in a comment compiles, and a carriage return inside
a quoted path passes a syntax check. The lab then failed in the test
machine.

Looked for, in every tracked file that reads as UTF-8: NUL, bell,
backspace, vertical tab, form feed, escape, and a carriage return that
is not the first half of a line ending. Not looked for: tabs, which
some files rightly have.
"""
import pathlib
import subprocess
import sys

BAD = {0: "NUL", 7: "bell", 8: "backspace", 11: "vertical tab", 12: "form feed", 27: "escape"}
NOT_TEXT = {".png", ".ico", ".jpg", ".gif", ".pdf", ".zip", ".gz", ".msix", ".cer", ".pfx", ".exe", ".dll", ".bin"}


def faults(data):
    """(line number, what) for each line of `data` that has one."""
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return []
    found = []
    for number, line in enumerate(text.split("\n"), 1):
        what = [label for code, label in BAD.items() if chr(code) in line]
        if "\r" in line[:-1]:
            what.append("a carriage return inside the line")
        if what:
            found.append((number, ", ".join(what)))
    return found


def self_test():
    assert faults(b"plain\ntext\r\nwith both endings\n") == []
    assert faults("a tab\tis let be\n".encode()) == []
    assert faults(b"data\x07pi-addresses\n") == [(1, "bell")]
    assert faults(b"one\nLabDir\reader.ps1\n") == [(2, "a carriage return inside the line")]
    assert faults(b"\x08ack\n\x0c\n") == [(1, "backspace"), (2, "form feed")]
    assert faults(b"\xff\xfe not text") == []
    print("control_chars: finds a bell, a carriage return inside a line, a backspace and a form feed; lets line endings and tabs be")


def main():
    if sys.argv[1:] == ["self-test"]:
        return self_test()
    repo = pathlib.Path(__file__).resolve().parent.parent
    names = subprocess.run(["git", "-C", str(repo), "ls-files", "-z"], capture_output=True, check=True).stdout.decode("utf-8").split("\0")
    bad = looked = 0
    for name in names:
        path = repo / name
        if not name or path.suffix.lower() in NOT_TEXT or not path.is_file():
            continue
        looked += 1
        for number, what in faults(path.read_bytes()):
            bad += 1
            print(f"{name}:{number}: {what}")
    if bad:
        sys.exit(f"control_chars: {bad} lines have a control character that an edit left there (often a backslash and a letter gone wrong)")
    print(f"control_chars: none in {looked} files")


if __name__ == "__main__":
    main()

"""What a built program can ask Windows for: its import table.

    python -I scripts/imports.py list  <exe>             print it
    python -I scripts/imports.py check <exe> <baseline>  compare
    python -I scripts/imports.py write <exe> <baseline>  record it

A Windows program reaches the system through the functions its import
table names, one line here per function: `library!function`. The table
covers our code and every dependency together, so it is a list of what
kinds of thing the finished program could do: start a program, write
the registry, open a socket.

`check` fails if the table is not the recorded one, and prints what was
added and what went. A new line is then something a person looks at
before recording it: why can the service now do that?

What it does not show:

  - functions found by name while running (LoadLibrary and
    GetProcAddress, both of which are in the table). That is how
    wireguard.dll is used.
  - what is done with a function the program rightly has.

Reads the file itself (PE format, 64-bit); needs no tool.
"""
import pathlib
import struct
import sys


def imports(path):
    data = pathlib.Path(path).read_bytes()
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        sys.exit(f"imports: {path} is not a Windows program")
    sections_n, optional_size = struct.unpack_from("<H", data, pe + 6)[0], struct.unpack_from("<H", data, pe + 20)[0]
    optional = pe + 24
    if struct.unpack_from("<H", data, optional)[0] != 0x20B:
        sys.exit(f"imports: {path} is not a 64-bit program")
    table_rva = struct.unpack_from("<I", data, optional + 112 + 8)[0]  # data directory 1: imports
    sections = [struct.unpack_from("<8sIIII", data, optional + optional_size + 40 * i) for i in range(sections_n)]

    def at(rva):
        for _, size, start, raw_size, raw in sections:
            if start <= rva < start + max(size, raw_size):
                return raw + rva - start
        sys.exit(f"imports: address {rva:#x} is in no section of {path}")

    def text(rva):
        start = at(rva)
        return data[start:data.index(b"\0", start)].decode("ascii")

    found = set()
    entry = at(table_rva)
    while True:
        lookup, _, _, name, first = struct.unpack_from("<IIIII", data, entry)
        if not name:
            break
        library = text(name).lower()
        thunk = at(lookup or first)
        while True:
            value = struct.unpack_from("<Q", data, thunk)[0]
            if not value:
                break
            found.add(f"{library}!#{value & 0xFFFF}" if value >> 63 else f"{library}!{text((value & 0x7FFFFFFF) + 2)}")
            thunk += 8
        entry += 20
    return sorted(found)


def main():
    if len(sys.argv) < 3 or sys.argv[1] not in ("list", "check", "write"):
        sys.exit(__doc__)
    have = imports(sys.argv[2])
    if sys.argv[1] == "list":
        print("\n".join(have))
        return
    baseline = pathlib.Path(sys.argv[3])
    if sys.argv[1] == "write":
        baseline.write_text("\n".join(have) + "\n", encoding="utf-8", newline="\n")
        print(f"imports: {len(have)} recorded in {baseline.name}")
        return
    want = baseline.read_text(encoding="utf-8").split()
    added, gone = sorted(set(have) - set(want)), sorted(set(want) - set(have))
    for line in added:
        print(f"imports: NEW   {line}")
    for line in gone:
        print(f"imports: gone  {line}")
    if added or gone:
        sys.exit(f"imports: {pathlib.Path(sys.argv[2]).name} does not match {baseline.name}. If the change is meant: scripts/imports.py write")
    print(f"imports: {pathlib.Path(sys.argv[2]).name}: {len(have)}, as recorded")


if __name__ == "__main__":
    main()

"""Windows programs held whole inside a file, each with its SHA-256.

    python -I -B scripts/inside.py <file> [name=sha256 ...]
    python -I -B scripts/inside.py self-test <a Windows program>

A library can carry another library inside it (as wireguard.dll carries
its driver), and then no file of the inner one's name is to be found.
This finds each one, wherever it lies, and says where it starts, how
long it is, its SHA-256, which processor it is for and the version it
states. A SHA-256 given as `name=sha256` is named when met, so "is the
copy inside the very file its maker published" is answered by the hash
and not by what the copy says of itself.

How long a program is: to the end of its last section, or of its
signature if that lies further (a signature is in no section). So a
signed program is cut out with its signature, byte for byte as it was
published. Bytes its maker appended after both would be missed, and the
hash would then differ: that reads as "not the same", never as "the
same".

Not found: a copy that is compressed or otherwise rewritten inside its
holder. The file itself (a program that starts at 0) is not listed.
Nothing is run, and nothing is written out: each program is hashed
where it lies.
"""

import hashlib
import os
import struct
import sys

MACHINES = {0x014C: "x86", 0x8664: "x64", 0xAA64: "arm64", 0x01C4: "arm"}


def extent(data: bytes, at: int) -> tuple[int, int] | None:
    """Length and processor of the program that starts at `at`, if one does."""
    try:
        (header,) = struct.unpack_from("<I", data, at + 0x3C)
        pe = at + header
        if header < 0x40 or data[pe : pe + 4] != b"PE\0\0":
            return None
        machine, sections, _, _, _, optional, _ = struct.unpack_from("<HHIIIHH", data, pe + 4)
        if not 1 <= sections <= 96:
            return None
        (magic,) = struct.unpack_from("<H", data, pe + 24)
        if magic not in (0x10B, 0x20B):
            return None
        directories = pe + 24 + (96 if magic == 0x10B else 112)
        (count,) = struct.unpack_from("<I", data, directories - 4)
        (end,) = struct.unpack_from("<I", data, pe + 24 + 60)  # the headers' own length
        table = pe + 24 + optional
        for index in range(sections):
            size, pointer = struct.unpack_from("<II", data, table + 40 * index + 16)
            if pointer:
                end = max(end, pointer + size)
        if count > 4:
            # The fifth entry is the signature's, and unlike the others
            # gives a place in the file.
            signature, length = struct.unpack_from("<II", data, directories + 8 * 4)
            if signature:
                end = max(end, signature + length)
    except struct.error:
        return None
    if at + end > len(data):
        return None
    return end, machine


def stated(image: bytes, key: str) -> str:
    """The last value of `key` in a version resource of `image`."""
    needle = (key + "\0").encode("utf-16-le")
    found = image.rfind(needle)
    if found < 6:
        return ""
    # Before the key: the entry's length, its value's length in letters,
    # and its kind. The value starts on the next multiple of four bytes.
    _, letters, _ = struct.unpack_from("<HHH", image, found - 6)
    start = found - 6 + ((6 + len(needle) + 3) & ~3)
    if not 0 < letters < 512:
        return ""
    return image[start : start + 2 * letters].decode("utf-16-le", "replace").split("\0")[0]


def inside(data: bytes) -> list[tuple[int, int, str, int]]:
    """(start, length, SHA-256, processor) of each program inside, in order."""
    found = []
    at = data.find(b"MZ", 1)
    while at != -1:
        size = extent(data, at)
        if size:
            found.append((at, size[0], hashlib.sha256(data[at : at + size[0]]).hexdigest(), size[1]))
        at = data.find(b"MZ", at + 1)
    return found


def report(data: bytes, known: dict[str, str]) -> list[str]:
    lines = []
    for at, length, digest, machine in inside(data):
        image = data[at : at + length]
        version = " ".join(part for part in (stated(image, "FileDescription"), stated(image, "FileVersion")) if part)
        line = f"{at:>12}  {length:>10}  {digest}  {MACHINES.get(machine, hex(machine)):<5}  [{version or 'no version stated'}]"
        if digest in known:
            line += f"  = {known[digest]}"
        lines.append(line)
    return lines


def self_test(path: str) -> None:
    """With a real program: found whole inside another file, and not when one byte of it differs."""
    with open(path, "rb") as file:
        program = file.read()
    size = extent(program, 0)
    assert size and size[0] == len(program), f"the program's length is taken for {size}, and it is {len(program)}"
    digest = hashlib.sha256(program).hexdigest()
    before, after = os.urandom(4099), os.urandom(101)
    lines = report(before + program + after, {digest: "the program given"})
    whole = [line for line in lines if line.endswith("= the program given")]
    assert len(whole) == 1 and whole[0].split()[0] == "4099", lines
    changed = bytearray(program)
    changed[len(changed) // 2] ^= 1
    lines = report(before + bytes(changed) + after, {digest: "the program given"})
    assert lines and not any("= the program given" in line for line in lines), lines
    print(f"inside: self-test passed ({len(program)} bytes, SHA-256 {digest[:16]})")


def main() -> None:
    if len(sys.argv) == 3 and sys.argv[1] == "self-test":
        self_test(sys.argv[2])
        return
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    known = {}
    for pair in sys.argv[2:]:
        name, _, digest = pair.partition("=")
        known[digest.lower()] = name
    with open(sys.argv[1], "rb") as file:
        data = file.read()
    for line in report(data, known):
        print(line)


if __name__ == "__main__":
    main()

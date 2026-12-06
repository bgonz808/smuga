"""Experiment 030: the ready-made objects in aws-lc-sys's crate, beside
the same .asm files assembled here by our NASM.

    python -I -B objects.py <aws-lc-sys crate folder> <nasm.exe>

aws-lc-sys says its CI checks that these objects match what NASM makes
of the sources (its README, "About prebuilt NASM objects"). This asks
the same of the copy cargo downloaded, with the NASM that
scripts/fetch-nasm.sh pins. Each .asm is assembled as the crate's build
script would (builder/nasm_builder.rs: win64, its three include
folders, its symbol prefix), without the two definitions a build for
size adds, which the ready-made objects are said not to have. Then the
two objects are compared.

An object file (COFF) begins with a header that holds the time it was
made, and one of its symbols holds the path of the source file as the
assembler was given it, so two honest runs differ in those two. What is
compared is everything else: every section's bytes and relocations,
every symbol, and the names.

Exit 1 if any object's code differs, or an .asm is missing or does not
assemble.
"""

import struct
import subprocess
import sys
import tempfile
from pathlib import Path

# Sections that hold what runs, or what the linker needs to run it.
CODE = (".text", ".rdata", ".data", ".pdata", ".xdata", ".bss")


def parse(data):
    """The sections, symbols and strings of a COFF object."""
    _machine, count, _stamp, symbols_at, symbol_count, optional, _flags = struct.unpack_from("<HHIIIHH", data, 0)
    strings_at = symbols_at + 18 * symbol_count

    def name_of(raw):
        # A long name is "/" and where it is in the string table.
        if raw[:1] == b"/":
            start = strings_at + int(raw[1:].rstrip(b"\0").decode("ascii"))
            return data[start : data.index(b"\0", start)].decode("ascii")
        return raw.rstrip(b"\0").decode("ascii")

    sections = {}
    for i in range(count):
        raw, _vsize, _vaddr, size, at, relocs_at, _lines_at, reloc_count, _line_count, flags = struct.unpack_from(
            "<8sIIIIIIHHI", data, 20 + optional + 40 * i
        )
        body = data[at : at + size] if at else b""
        relocs = data[relocs_at : relocs_at + 10 * reloc_count]
        sections[name_of(raw)] = (flags, body, relocs)

    # Each symbol with the records that follow it. The one that names
    # the source file (class 103) holds the path the assembler was given,
    # which is ours to differ in: its following records are left out.
    symbols, i = [], 0
    while i < symbol_count:
        record = data[symbols_at + 18 * i : symbols_at + 18 * (i + 1)]
        storage, extra = record[16], record[17]
        following = data[symbols_at + 18 * (i + 1) : symbols_at + 18 * (i + 1 + extra)]
        symbols.append((record, b"" if storage == 103 else following))
        i += 1 + extra
    return sections, symbols, data[strings_at:]


def compare(ready, ours):
    """One word for how two objects differ, and the detail."""
    if ready == ours:
        return "same", ""
    if ready[:4] == ours[:4] and ready[8:] == ours[8:]:
        return "same but for the time", ""
    ready_sections, ready_symbols, ready_strings = parse(ready)
    our_sections, our_symbols, our_strings = parse(ours)
    differing = []
    for name in sorted(set(ready_sections) | set(our_sections)):
        a, b = ready_sections.get(name), our_sections.get(name)
        if a != b:
            size = lambda s: "absent" if s is None else f"{len(s[1])} bytes"
            differing.append(f"{name} ({size(a)} ready-made, {size(b)} ours)")
    # A symbol is a name and where it is: one that moved is code that
    # differs, whatever the sections say.
    if ready_symbols != our_symbols or ready_strings != our_strings:
        return "CODE DIFFERS", ", ".join(differing + ["symbols"])
    if not differing:
        return "same but for the time and the source file's name", ""
    code = any(d.split(" ")[0].startswith(CODE) for d in differing)
    return ("CODE DIFFERS" if code else "code the same"), ", ".join(differing)


def main():
    crate, nasm = Path(sys.argv[1]), sys.argv[2]
    version = crate.name.removeprefix("aws-lc-sys-")
    prefix = "aws_lc_" + version.replace(".", "_")
    sources = {p.stem: p for p in (crate / "aws-lc" / "generated-src" / "win-x86_64").rglob("*.asm")}
    includes = [crate / "generated-include", crate / "include", crate / "aws-lc" / "include"]
    said = subprocess.run([nasm, "-version"], capture_output=True, text=True, check=True).stdout.strip()
    print(f"{said}; symbol prefix {prefix}")
    counts, bad = {}, False
    with tempfile.TemporaryDirectory() as work:
        for ready in sorted((crate / "builder" / "prebuilt-nasm").glob("*.obj")):
            source = sources.get(ready.stem)
            if source is None:
                print(f"{ready.stem}: NO .asm FOR IT")
                bad = True
                continue
            out = Path(work) / ready.name
            command = [nasm, "-f", "win64", "-o", str(out)]
            for folder in includes:
                command += ["-I", str(folder)]
            command += ["-DBORINGSSL_IMPLEMENTATION=1", f"-DBORINGSSL_PREFIX={prefix}", str(source)]
            ran = subprocess.run(command, capture_output=True, text=True, check=False)
            if ran.returncode != 0:
                print(f"{ready.stem}: DID NOT ASSEMBLE: {ran.stderr.strip()[:200]}")
                bad = True
                continue
            verdict, detail = compare(ready.read_bytes(), out.read_bytes())
            counts[verdict] = counts.get(verdict, 0) + 1
            bad = bad or verdict == "CODE DIFFERS"
            print(f"{ready.stem}: {verdict}" + (f": {detail}" if detail else ""))
    print("; ".join(f"{n} {verdict}" for verdict, n in sorted(counts.items())))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

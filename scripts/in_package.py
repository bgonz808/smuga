"""Are the programs inside a package the files in a folder, byte for byte?

Usage: python -I -B scripts/in_package.py PACKAGE.msix FOLDER

For the release workflow. The checks on the finished programs are made
in a job of their own, on the files the build left in built/winhttp;
this says that those are the files the package holds, so that what was
checked is what is signed.

A package is a zip archive. Apart from what a package has for itself
(its manifest, block map and content types, its pictures, and a
signature once it is signed), every file in it has to be in FOLDER
under the same name and with the same bytes. A file of the package in
a folder of its own, or named twice, is refused: nothing here would
have looked at it.

Exit 0 if so, 1 if not, 2 if used wrongly or a file cannot be read.
"""
import hashlib
import re
import sys
import zipfile
from pathlib import Path

OWN = {"AppxManifest.xml", "AppxBlockMap.xml", "[Content_Types].xml", "AppxSignature.p7x"}
PICTURE = re.compile(r"images/[A-Za-z0-9_.-]+\.png")
PLAIN = re.compile(r"[A-Za-z0-9_.-]+")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def compare(package, folder):
    same, faults, seen = [], [], set()
    with zipfile.ZipFile(package) as archive:
        for entry in archive.infolist():
            name = entry.filename
            if name.casefold() in seen:
                faults.append(f"{name!r} is in the package twice")
                continue
            seen.add(name.casefold())
            if name in OWN or PICTURE.fullmatch(name):
                continue
            if not PLAIN.fullmatch(name):
                faults.append(f"{name!r} is not a plainly named file at the top of the package")
                continue
            beside = folder / name
            if not beside.is_file():
                faults.append(f"{name} is in the package and not in {folder}")
            elif digest(archive.read(entry)) != digest(beside.read_bytes()):
                faults.append(f"{name} in the package is not the {name} in {folder}")
            else:
                same.append(name)
    if not same and not faults:
        faults.append("the package holds nothing but its own files")
    return same, faults


def main(argv):
    if len(argv) != 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    package, folder = Path(argv[1]), Path(argv[2])
    if not package.is_file() or not folder.is_dir():
        print(f"in_package: {package} has to be a file and {folder} a folder", file=sys.stderr)
        return 2
    try:
        same, faults = compare(package, folder)
    except (OSError, zipfile.BadZipFile) as error:
        print(f"in_package: {package} cannot be read as a package: {error}", file=sys.stderr)
        return 2
    for fault in faults:
        print(f"in_package: {fault}", file=sys.stderr)
    if faults:
        return 1
    print(f"in_package: the {len(same)} files of {package.name} that are not the package's own are in {folder}, byte for byte: {' '.join(same)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))

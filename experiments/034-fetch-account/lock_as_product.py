"""Experiment 034: which crates in a lock file are at another version
than the product's lock file has, and which version of the product's
they should go to (the one that fits where the other was asked for).

    python -I -B lock_as_product.py <the product's Cargo.lock> <ours>

Prints, for each: name, our version, the product's version.
"""
import sys


def packages(path):
    found, entry = [], {}
    for line in open(path, encoding="utf-8").read().splitlines() + ["[[package]]"]:
        if line == "[[package]]":
            # Only crates from a registry: not the program itself.
            if "source" in entry:
                found.append((entry["name"], entry["version"]))
            entry = {}
        elif " = " in line:
            key, value = line.split(" = ", 1)
            entry[key] = value.strip('"')
    return found


def fits(version):
    """What cargo takes as compatible: the first part that is not 0."""
    parts = version.split(".")
    return parts[:1] if parts[0] != "0" else parts[:2]


# One line ending on every system: the shell reads these lines.
sys.stdout.reconfigure(newline=chr(10))
product = packages(sys.argv[1])
for name, version in packages(sys.argv[2]):
    if (name, version) in product:
        continue
    same = [theirs for other, theirs in product if other == name and fits(theirs) == fits(version)]
    if len(same) != 1:
        sys.exit(f"lock_as_product.py: {name} {version}: the product has {same or 'no version that fits'}")
    print(name, version, same[0])

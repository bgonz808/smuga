"""Apply, check or undo the changes in rules.toml on the vendored sources.

The same tool as experiment 019, pointed at the tagged copy of libtelio
and, for rules that say `tree = "neptun"`, at NepTUN.

    python slim.py check    say whether every rule fits; change nothing
    python slim.py apply    make the cuts (all or none)
    python slim.py revert   put the touched files back as git has them
    python slim.py status   say whether the cuts are in place

Options: --only a,b   use just the named rules
"""
import pathlib
import subprocess
import sys
import tomllib

HERE = pathlib.Path(__file__).resolve().parent
THIRD_PARTY = HERE.parent / "third_party"
# Each tree, and the key in rules.toml that names the commit its rules
# were written against.
TREES = {"libtelio": (THIRD_PARTY / "libtelio-v8.1.1", "commit"), "neptun": (THIRD_PARTY / "neptun-v3.0.8", "neptun_commit")}


def git(tree, *args):
    return subprocess.run(["git", "-C", str(TREES[tree][0]), *args], capture_output=True, text=True, check=True).stdout.strip()


def main():
    args = sys.argv[1:]
    verb = args[0] if args else "check"
    only = None
    if "--only" in args:
        only = set(args[args.index("--only") + 1].split(","))
    spec = tomllib.loads((HERE.parent / "crates" / "rules.toml").read_text(encoding="utf-8"))
    rules = [r for r in spec["rule"] if only is None or r["name"] in only]
    # A file is known by its tree and its path in it.
    for r in rules:
        r["at"] = (r.get("tree", "libtelio"), r["file"])
    files = sorted({r["at"] for r in rules})
    trees = sorted({tree for tree, _ in files})

    if verb == "revert":
        for tree in trees:
            git(tree, "checkout", "--", *[f for t, f in files if t == tree])
        print(f"reverted {len(files)} file(s)")
        return 0

    for tree in trees:
        head, wanted = git(tree, "rev-parse", "--short=8", "HEAD"), spec[TREES[tree][1]]
        if head != wanted:
            print(f"note: {tree} is at {head}; the rules were written against {wanted}")

    # Newlines as they are on disk, so a file is never rewritten wholesale.
    texts = {at: (TREES[at[0]][0] / at[1]).read_bytes().decode("utf-8") for at in files}
    done = fit = 0
    problems = []
    for rule in rules:
        text = texts[rule["at"]]
        crlf = "\r\n" in text
        find, replace = (rule[k].strip("\n") + "\n" for k in ("find", "replace"))
        if crlf:
            find, replace = find.replace("\n", "\r\n"), replace.replace("\n", "\r\n")
        if text.count(replace) == 1:
            done += 1
        elif text.count(find) == 1:
            fit += 1
            texts[rule["at"]] = text.replace(find, replace)
        else:
            problems.append(f"rule '{rule['name']}': its text occurs {text.count(find)} times in {rule['file']}, not once")

    if verb == "status":
        print(f"{done} of {len(rules)} rules in place")
        return 0
    for problem in problems:
        print(problem)
    if problems:
        print("nothing changed")
        return 1
    if verb == "check":
        print(f"{fit} rule(s) fit, {done} already in place")
        return 0
    if verb == "apply":
        for (tree, name), text in texts.items():
            (TREES[tree][0] / name).write_bytes(text.encode("utf-8"))
        print(f"applied {fit} rule(s); {done} were already in place")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())

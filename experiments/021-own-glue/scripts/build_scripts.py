"""What does each dependency's build script do?

    python -I scripts/build_scripts.py            (from experiments/021-own-glue)
    python -I scripts/build_scripts.py <harness folder> [cargo tree arguments]
                                                  another experiment's crates

A crate's `build.rs` is an ordinary program that cargo compiles and runs
on the build computer, with the rights of whoever is building, before
the crate itself is compiled. This lists every build script among the
crates the two programs are built from (for x64 Windows) and, for each,
the things a build script can do that matter: start programs, use the
network, read or write files outside its own output folder, read
environment variables, and carry data that is not readable source.

It is a first sorting by pattern, to say which scripts need reading by a
person. It proves nothing about a script it calls plain: a hostile one
could hide what it does from these patterns.
"""
import json
import pathlib
import re
import subprocess
import sys

HARNESS = pathlib.Path(__file__).resolve().parent.parent / "harness"
# What `cargo tree` is asked for, once for each program.
PROGRAMS = (["-p", "smuga-service", "--no-default-features", "--features", "winhttp,small"], ["-p", "smuga-tray"])
TARGET = "x86_64-pc-windows-msvc"

CHECKS = {
    "starts programs": r"Command::new|process::Command|\.spawn\(\)|\.output\(\)|\.status\(\)",
    "compiles C/asm": r"\bcc::Build|cc::Build::new|nasm|cmake::|bindgen::",
    "network": r"TcpStream|UdpSocket|reqwest|ureq|curl|hyper::|http://|https://|ToSocketAddrs",
    "writes files": r"fs::write|File::create|OpenOptions|fs::copy|fs::rename|fs::remove|create_dir",
    "reads files": r"fs::read|File::open|read_to_string|include_bytes!|include_str!|read_dir",
    "home or system paths": r"HOME|USERPROFILE|APPDATA|home_dir|\.ssh|\.cargo/credentials|/etc/|C:\\\\|SystemRoot",
    "encoded data": r"base64|from_hex|hex::decode|\\x[0-9a-fA-F]{2}(\\x[0-9a-fA-F]{2}){15,}|[A-Za-z0-9+/]{120,}",
    "unsafe": r"\bunsafe\b",
}
ENV = re.compile(r'env::var(?:_os)?\(\s*"([A-Z0-9_]+)"|env!\(\s*"([A-Z0-9_]+)"')
# Variables cargo itself sets for a build script: reading them is ordinary.
CARGO_SET = re.compile(r"^(CARGO|OUT_DIR$|TARGET$|HOST$|PROFILE$|OPT_LEVEL$|DEBUG$|NUM_JOBS$|RUSTC|RUSTDOC|DEP_)")


def used():
    """Names and versions of the crates in either program."""
    out = set()
    for args in PROGRAMS:
        text = subprocess.run(["cargo", "tree", "--offline", "--target", TARGET, "--prefix", "none", "-e", "normal,build", *args],
                              cwd=HARNESS, capture_output=True, text=True, check=True).stdout
        for line in text.splitlines():
            m = re.match(r"(\S+) v(\S+)", line)
            if m:
                out.add((m.group(1), m.group(2)))
    return out


def main():
    global HARNESS, PROGRAMS
    if len(sys.argv) > 1:
        HARNESS = pathlib.Path(sys.argv[1]).resolve()
        PROGRAMS = (sys.argv[2:],)
    meta = json.loads(subprocess.run(["cargo", "metadata", "--offline", "--format-version", "1", "--all-features", "--filter-platform", TARGET],
                                     cwd=HARNESS, capture_output=True, text=True, check=True).stdout)
    wanted = used()
    scripts, macros = [], []
    for p in meta["packages"]:
        if (p["name"], p["version"]) not in wanted:
            continue
        for t in p["targets"]:
            if "custom-build" in t["kind"]:
                scripts.append((p, pathlib.Path(t["src_path"])))
            if "proc-macro" in t["kind"]:
                macros.append(p["name"])
    print(f"{len(wanted)} crates in what is built; {len(scripts)} have a build script; {len(macros)} are macro crates")
    print("(a macro crate also runs at build time, inside the compiler; not examined here)\n")
    rows = []
    for p, path in sorted(scripts, key=lambda s: s[0]["name"]):
        text = path.read_text(encoding="utf-8", errors="replace")
        code = "\n".join(l for l in text.splitlines() if not l.strip().startswith("//"))
        found = [name for name, pattern in CHECKS.items() if re.search(pattern, code)]
        env = sorted({a or b for a, b in ENV.findall(code)} - {v for v in {a or b for a, b in ENV.findall(code)} if CARGO_SET.match(v)})
        origin = "ours/libtelio" if p["source"] is None else ("Nord git" if "git+" in p["source"] else "crates.io")
        rows.append((p["name"], p["version"], origin, len(code.splitlines()), found, env))
    width = max(len(r[0]) for r in rows)
    for name, version, origin, lines, found, env in rows:
        print(f"{name:{width}} {version:10} {origin:13} {lines:4} lines | {', '.join(found) or 'none of these'}" + (f" | reads env: {', '.join(env)}" if env else ""))
    plain = sum(1 for r in rows if not r[4] and not r[5])
    print(f"\n{plain} of {len(rows)} match none of the patterns and read only cargo's own variables")
    print("macro crates:", ", ".join(sorted(set(macros))))


if __name__ == "__main__":
    sys.exit(main())

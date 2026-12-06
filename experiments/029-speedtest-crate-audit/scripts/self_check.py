"""Read-only look at what could quietly change our own builds, and at what
our own dependencies carry for AI agents. No network; prints names and
counts, and values only for keys that change what runs.

    python -I -B self_check.py <repo root>

1. Cargo's configuration (the user's and every .cargo/config* in the
   repo): rustc wrappers, source replacement, runners, linkers, aliases,
   [env]. ~/.cargo/credentials* is never opened.
2. Environment variables that cargo or rustc obey.
3. ~/.cargo/bin: each program, against what `cargo install --list` and
   rustup account for.
4. git: hooks that are not samples, core.hooksPath, filters (they run on
   checkout), fsmonitor, in the repo's config and the global one.
5. Every crate pinned by a Cargo.lock under experiments/ (and the top):
   files written for AI agents in its unpacked source.
"""

import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

repo = Path(sys.argv[1]).resolve()
home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
RISKY = re.compile(r"(rustc-wrapper|rustc-workspace-wrapper|rustc$|rustdoc$|replace-with|runner|linker|"
                   r"registry|index|directory|local-registry|git-fetch-with-cli|hookspath|"
                   r"^filter\.|fsmonitor|sshcommand|askpass|credential)", re.I)


def flat(d, prefix=""):
    for k, v in d.items():
        key = f"{prefix}.{k}" if prefix else k
        if isinstance(v, dict):
            yield from flat(v, key)
        else:
            yield key, v


print("== 1. cargo configuration")
configs = [p for p in (home / "config.toml", home / "config") if p.exists()]
configs += [p for p in repo.rglob(".cargo/config*") if "third_party" not in p.parts and p.is_file()]
for p in configs:
    try:
        data = tomllib.loads(p.read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        print(f"  {p}: unreadable as TOML ({e})")
        continue
    keys = list(flat(data))
    shown = [f"{k} = {v!r}" for k, v in keys if RISKY.search(k.split(".")[-1]) or k.startswith(("alias.", "env.", "source."))]
    rel = p.relative_to(repo) if p.is_relative_to(repo) else Path("~/.cargo") / p.name
    print(f"  {rel}: {len(keys)} keys: {', '.join(k for k, _ in keys) or 'none'}")
    for s in shown:
        print(f"      NOTE {s}")

print("\n== 2. environment cargo and rustc obey")
env = {k: v for k, v in os.environ.items() if re.match(r"(RUSTC|RUSTDOC|RUSTFLAGS|CARGO_|RUSTUP_|CC$|CXX$|AR$|LD$)", k)}
for k in sorted(env):
    print(f"  {k} = {env[k] if RISKY.search(k) or 'WRAPPER' in k or k in ('RUSTC', 'RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS') else '(set)'}")
print("  none" if not env else "")

print("== 3. ~/.cargo/bin")
listed = subprocess.run(["cargo", "install", "--list"], capture_output=True, text=True).stdout
installed = {ln.strip().removesuffix(".exe") for ln in listed.splitlines() if ln.startswith(" ")}
packages = [ln.rstrip(":") for ln in listed.splitlines() if ln and not ln.startswith(" ")]
proxies = {"cargo", "cargo-clippy", "cargo-fmt", "cargo-miri", "clippy-driver", "rls", "rust-analyzer", "rust-gdb",
           "rust-gdbgui", "rust-lldb", "rustc", "rustdoc", "rustfmt", "rustup"}
unknown = []
for f in sorted((home / "bin").iterdir()):
    stem = f.name.removesuffix(".exe")
    if stem not in installed and stem not in proxies:
        unknown.append(f.name)
print(f"  installed by cargo install: {', '.join(packages)}")
print(f"  rustup's proxies present: {len([f for f in (home / 'bin').iterdir() if f.name.removesuffix('.exe') in proxies])}")
print(f"  NOT accounted for: {unknown or 'none'}")

print("\n== 4. git")
hooks = [h.name for h in (repo / ".git" / "hooks").iterdir() if not h.name.endswith(".sample")]
print(f"  repo hooks (not samples): {hooks or 'none'}")
for scope in ("--local", "--global", "--system"):
    out = subprocess.run(["git", "-C", str(repo), "config", scope, "--list", "--name-only"], capture_output=True, text=True).stdout.split()
    risky = sorted({k for k in out if RISKY.search(k)})
    print(f"  {scope[2:]}: {len(out)} keys; that change what runs: {risky or 'none'}")
    for k in risky:
        if not k.startswith("credential"):
            v = subprocess.run(["git", "-C", str(repo), "config", scope, "--get-all", k], capture_output=True, text=True).stdout.strip()
            print(f"      {k} = {v}")
attrs = [p for p in repo.rglob(".gitattributes") if "third_party" not in p.parts]
filt = [f"{p.relative_to(repo)}: {ln.strip()}" for p in attrs for ln in p.read_text(encoding="utf-8", errors="replace").splitlines() if "filter=" in ln]
print(f"  .gitattributes filters: {filt or 'none'}")

print("\n== 5. files for AI agents in our dependencies")
AGENT = re.compile(r"^(AGENTS\.md|CLAUDE\.md|GEMINI\.md|SKILL\.md|\.cursorrules|\.windsurfrules|copilot-instructions\.md|"
                   r"\.clinerules|CONVENTIONS\.md|\.aider.*|llms\.txt|llms-full\.txt)$", re.I)
AGENT_DIRS = {".agents", ".claude", ".cursor", ".codex", ".gemini", ".windsurf", ".clinerules", ".github/prompts"}
locks = [p for p in repo.rglob("Cargo.lock") if "third_party" not in p.parts and "target" not in p.parts]
pinned = set()
for lock in locks:
    for pkg in tomllib.loads(lock.read_text(encoding="utf-8")).get("package", []):
        if str(pkg.get("source", "")).startswith(("registry+", "sparse+")):
            pinned.add((pkg["name"], pkg["version"]))
srcs = [d for d in (home / "registry" / "src").iterdir() if d.is_dir()] if (home / "registry" / "src").exists() else []
found, absent = [], 0
for name, ver in sorted(pinned):
    dirs = [s / f"{name}-{ver}" for s in srcs if (s / f"{name}-{ver}").is_dir()]
    if not dirs:
        absent += 1
        continue
    d = dirs[0]
    for f in d.rglob("*"):
        rel = f.relative_to(d).as_posix()
        if AGENT.match(f.name) or any(rel == a or rel.startswith(a + "/") for a in AGENT_DIRS):
            found.append(f"{name} {ver}: {rel}")
print(f"  lockfiles: {len(locks)}; crates pinned: {len(pinned)}; unpacked here and scanned: {len(pinned) - absent}; not unpacked here: {absent}")
print("  agent files:" if found else "  agent files: none")
for f in found:
    print(f"    {f}")

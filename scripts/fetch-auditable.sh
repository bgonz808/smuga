#!/usr/bin/env bash
# Build cargo-auditable from its source at one pinned commit, and put it
# where cargo finds it: scripts/build.sh builds the programs with
# `cargo auditable build`.
#
#   scripts/fetch-auditable.sh
#
# For a GitHub runner, and it refuses to run anywhere else: compiling it
# runs its dependencies' build scripts, and it writes into cargo's
# folder of installed programs.
#
# Why from source: of the tools the workflows use, this is the one that
# stands between cargo and the compiler. Every compiler command of the
# build passes through it, so it is in a position to change what is
# compiled into the programs. The others only read and report, and are
# taken ready-made (checks.yml). A ready-made cargo-auditable would be a
# file whose making we cannot look into, at the one place where that
# matters.
#
# What it is made from, and how each part is held:
#
#   its own source     the commit below, compared after the fetch (a git
#                      commit names the source's contents exactly).
#                      Small enough to read; what changed since the
#                      version before is read before the commit here is
#                      moved.
#   its dependencies   from crates.io, at the versions and with the
#                      checksums of the lock file in that commit
#                      (--locked). Not read by us.
#   the compiler       the one named in crates/rust-toolchain.toml, as
#                      for the programs.
#
# Built each time, with nothing kept between runs, as innoextract is
# (scripts/fetch-innoextract.sh): a program built from the pin just now
# leaves no stored one to trust. Its SHA-256 is printed, to say which
# file a run built with. Two runs do not give the same file (the first
# three runs gave three); the programs built through two of them, from
# one commit, were the same files byte for byte.
#
# The version is watched with the other tools' (scripts/updates.sh reads
# it from the line below).
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
# v0.7.8, 2026-11-25.
version=0.7.8
commit=74ae287406c16070a2410bd0b9791cd515ca9e16

if [ "${GITHUB_ACTIONS:-}" != true ]; then
    echo "fetch-auditable: for a GitHub runner only (it runs other crates' build scripts, and writes into cargo's folder of programs)" >&2
    exit 2
fi

src="third_party/cargo-auditable-v$version"
cd "$repo"
rm -rf "$src"
mkdir -p "$src"
git -C "$src" init --quiet
git -C "$src" fetch --quiet --depth 1 https://github.com/rust-secure-code/cargo-auditable.git "$commit"
git -C "$src" checkout --quiet --detach FETCH_HEAD
if [ "$(git -C "$src" rev-parse HEAD)" != "$commit" ]; then
    echo "fetch-auditable: what was fetched is not commit $commit" >&2
    exit 1
fi
said="$(sed -nE 's/^version = "([^"]+)"[[:space:]]*$/\1/p' "$src/cargo-auditable/Cargo.toml" | tr -d '\r' | head -n 1)"
if [ "$said" != "$version" ]; then
    echo "fetch-auditable: the source at that commit says it is version '$said', not $version" >&2
    exit 1
fi

channel="$(sed -nE 's/^channel = "([^"]+)"[[:space:]]*$/\1/p' crates/rust-toolchain.toml | tr -d '\r')"
[ -n "$channel" ] || { echo "fetch-auditable: no compiler named in crates/rust-toolchain.toml" >&2; exit 1; }

# From the top folder of the repository, where there is no configuration
# of cargo's and no choice of compiler: the compiler is named outright,
# and with --path cargo looks for configuration from the source's own
# folder upwards, where there is none either (crates/.cargo is ours, for
# the programs, and is not on that way).
cargo "+$channel" install --locked --path "$src/cargo-auditable" >"$src/install.log" 2>&1 || {
    tail -n 40 "$src/install.log" >&2
    exit 1
}
made="$(command -v cargo-auditable)"
echo "cargo-auditable $version at ${commit:0:12}, built here by $channel ($(grep -c '^ *Compiling ' "$src/install.log") crates compiled): SHA-256 $(sha256sum "$made" | cut -d' ' -f1)"

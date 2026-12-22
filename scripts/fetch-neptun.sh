#!/usr/bin/env bash
# Make sure third_party/neptun-v3.0.8 is NepTUN (Nord's WireGuard in Rust,
# which libtelio's key exchange uses) at the commit of its tag v3.0.8.
# (libtelio v8.1.3 names v3.0.6; crates/rules.toml says where it is
# written why we are ahead.) cargo used to fetch it itself; it is
# fetched here so that rules.toml can change it. As with libtelio: where
# it is already present, this only checks the commit.
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
dir="$repo/third_party/neptun-v3.0.8"
commit=2a8f5bea15dfbcf789c45c18e93a8b650bf3e56f
# ".git" may be a folder or, in a linked checkout, a file: ask git.
if [ -e "$dir/.git" ]; then
    have="$(git -C "$dir" rev-parse HEAD)"
    [ "$have" = "$commit" ] || { echo "neptun is at $have, not $commit" >&2; exit 1; }
    exit 0
fi
mkdir -p "$dir"
git -C "$dir" init -q
git -C "$dir" remote add origin https://github.com/NordSecurity/neptun.git
# By commit, not by tag: a tag can be moved, a commit cannot.
git -C "$dir" fetch -q --depth 1 origin "$commit"
git -C "$dir" -c advice.detachedHead=false checkout -q FETCH_HEAD
[ "$(git -C "$dir" rev-parse HEAD)" = "$commit" ]
echo "neptun fetched at $commit"

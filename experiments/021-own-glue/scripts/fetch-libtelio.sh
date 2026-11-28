#!/usr/bin/env bash
# Make sure third_party/libtelio-v8.1.1 is libtelio at the one commit
# this experiment builds from. third_party/ is never committed, so a
# fresh checkout (GitHub's runner, a new computer) has to fetch it.
# Where it is already present, this only checks the commit.
set -euo pipefail
repo="$(cd "$(dirname "$0")/../../.." && pwd)"
dir="$repo/third_party/libtelio-v8.1.1"
commit=0fc0172ac15fbf5f74d3801e6b937cf82f97c4c4
# ".git" may be a folder or, in a linked checkout, a file: ask git.
if [ -e "$dir/.git" ]; then
    have="$(git -C "$dir" rev-parse HEAD)"
    [ "$have" = "$commit" ] || { echo "libtelio is at $have, not $commit" >&2; exit 1; }
    exit 0
fi
mkdir -p "$dir"
git -C "$dir" init -q
git -C "$dir" remote add origin https://github.com/NordSecurity/libtelio.git
# By commit, not by tag: a tag can be moved, a commit cannot.
git -C "$dir" fetch -q --depth 1 origin "$commit"
git -C "$dir" -c advice.detachedHead=false checkout -q FETCH_HEAD
[ "$(git -C "$dir" rev-parse HEAD)" = "$commit" ]
echo "libtelio fetched at $commit"

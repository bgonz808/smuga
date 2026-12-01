#!/usr/bin/env bash
# Delete cargo's working files everywhere under this repository, and
# say how much room that made.
#
#   scripts/clean-build-files.sh          delete
#   scripts/clean-build-files.sh --list   only say what would go
#
# What goes: every folder named `target` that carries cargo's own mark
# (the file CACHEDIR.TAG, which cargo writes into each folder of its
# working files and into nothing else). All of it is made again by the
# next build, which is then slow once: some minutes for the product.
#
# What stays: finished programs (experiments/*/built), everything
# downloaded (third_party, .tools, cargo's own store of crates, which
# the offline builds need), and every result of an experiment.
#
# Why this exists: one folder (target/, at the top) is shared by the
# experiments that build, and by 2026-12-01 it had grown to 20.8 GB on
# a disk with 4 GB left. It grows because cargo keeps a full set of
# compiled crates for each combination of settings it is asked for
# (tests, release, release with the standard library rebuilt, each
# set of features, each change of compiler flags) and never removes
# one. Run this after a stretch of building.
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo"
free() { df -BM --output=avail . | tail -1 | tr -d ' M'; }
before="$(free)"
found=0
while IFS= read -r mark; do
    folder="$(dirname "$mark")"
    [ "$(basename "$folder")" = target ] || continue
    found=$((found + 1))
    if [ "${1:-}" = --list ]; then
        echo "would delete: $folder"
    else
        rm -rf "$folder"
        echo "deleted: $folder"
    fi
done < <(find . -maxdepth 6 -name CACHEDIR.TAG -not -path './.git/*' 2>/dev/null)
[ "$found" -gt 0 ] || echo "nothing to delete"
[ "${1:-}" = --list ] || echo "free: $before MB before, $(free) MB now"

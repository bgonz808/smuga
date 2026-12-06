#!/usr/bin/env bash
# Build innoextract (the unpacker of Inno Setup installers) from its
# source at one pinned commit, in the folder given, and print where the
# program is.
#
#   scripts/fetch-innoextract.sh <folder>
#
# For `scripts/nord-compare.sh files`, on a GitHub runner. It is not
# meant for a development computer: nothing of it is fetched or built
# there.
#
# Why from source: its last release (1.9, 2020) cannot read Inno Setup
# 6.3.0, which Nord's installer is. Its source since then can.
#
# Why built each time, with nothing kept between runs: it runs only when
# Nord ships a version not yet listed, a build is a minute or two, and a
# program built from the pin just now leaves no stored one to trust.
#
# The pin is a git commit, which names the source's contents exactly.
# The built program's SHA-256 is printed, so two runs can be compared.
#
# Needs git, cmake, a C++ compiler, and the headers of liblzma and of
# Boost (iostreams, filesystem, date_time, system, program_options).
# The workflow installs them.
set -euo pipefail
# master, 2025-02-06.
commit=6e9e34ed0876014fdb46e684103ef8c3605e382e
into="${1:?the folder to build in}"
mkdir -p "$into/src"
git -C "$into/src" init --quiet
git -C "$into/src" fetch --quiet --depth 1 https://github.com/dscharrer/innoextract.git "$commit"
git -C "$into/src" checkout --quiet --detach FETCH_HEAD
if [ "$(git -C "$into/src" rev-parse HEAD)" != "$commit" ]; then
    echo "fetch-innoextract: what was fetched is not commit $commit" >&2
    exit 1
fi
cmake -S "$into/src" -B "$into/build" -DCMAKE_BUILD_TYPE=Release >"$into/cmake.log" 2>&1 || { tail -30 "$into/cmake.log" >&2; exit 1; }
cmake --build "$into/build" --parallel >"$into/build.log" 2>&1 || { tail -40 "$into/build.log" >&2; exit 1; }
echo "innoextract at ${commit:0:12}, built here: SHA-256 $(sha256sum "$into/build/innoextract" | cut -d' ' -f1)" >&2
echo "$into/build/innoextract"

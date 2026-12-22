#!/usr/bin/env bash
# Nord's Windows app beside ours, in numbers, as of now. So that what is
# said of its size or age is a dated measurement and not a memory.
#
#   scripts/nord-compare.sh           print today's numbers
#   scripts/nord-compare.sh record    and add them to docs/dev/nord-compare.md
#   scripts/nord-compare.sh version   Nord's newest version only (updates.sh
#                                     asks, to tell when the record is stale)
#   scripts/nord-compare.sh files     what Nord's installer holds: fetched,
#                                     unpacked and summed up, and the
#                                     settings it ships for libtelio
#                                     printed. For a GitHub runner
#                                     (nord-files.yml), not for a
#                                     development computer
#   scripts/nord-compare.sh keep <run>
#                                     put the summary that run printed into
#                                     docs/dev/nord-files/<version>.txt
#
# Nord's side:
#   - the newest version, its release date, its installer's address and
#     SHA-256, from winget's manifest (microsoft/winget-pkgs on GitHub,
#     read with git: no API, no token);
#   - the installer's length, as Nord's server states it. Only `files`
#     downloads it, and then checks it against that SHA-256.
# Ours: the programs `scripts/build.sh winhttp` left in built/winhttp.
#
# An installer is compressed and our programs are not, so the first two
# compare unlike things, in Nord's favour. `files` gives what the
# installer unpacks to. Nothing of Nord's is ever run.
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
record="$repo/docs/dev/nord-compare.md"
kept="$repo/docs/dev/nord-files"
package=manifests/n/NordSecurity/NordVPN
mb() { awk -v b="$1" 'BEGIN { printf "%.1f", b / 1048576 }'; }

if [ "${1:-}" = keep ]; then
    run="${2:?the number of a run of nord-files.yml}"
    # A line of a run's log is: job, step, then the time and the text.
    summary="$(gh run view "$run" --log | cut -f3- | sed -E 's/^[0-9TZ:.-]+ //' | sed -n '/^=== nord files: begin /,/^=== nord files: end/p')"
    version="$(printf '%s\n' "$summary" | sed -n '1s/^=== nord files: begin //p')"
    [ -n "$version" ] || { echo "nord-compare: run $run printed no summary" >&2; exit 1; }
    mkdir -p "$kept"
    printf '%s\n' "$summary" | sed '1d;$d' >"$kept/$version.txt"
    echo "kept: ${kept#"$repo"/}/$version.txt"
    exit 0
fi

# What a folder of unpacked files comes to. $1 the folder, then what to
# say of where they came from.
summarise() {
    local dir="$1" list
    list="$(cd "$dir" && find . -type f -printf '%s\t%P\n' | LC_ALL=C sort -t "$(printf '\t')" -k2)"
    echo "$2"
    echo "$3"
    printf '%s\n' "$list" | awk -F'\t' '{ n++; b += $1 } END { printf "files: %d; unpacked: %d bytes (%.1f MB)\n", n, b, b / 1048576 }'
    echo
    echo "By kind (bytes, files):"
    printf '%s\n' "$list" | awk -F'\t' '
        { name = $2; sub(/.*\//, "", name); kind = "(none)"
          if (match(name, /\.[A-Za-z0-9]+$/)) kind = tolower(substr(name, RSTART))
          bytes[kind] += $1; files[kind]++ }
        END { for (k in bytes) printf "%12d  %5d  %s\n", bytes[k], files[k], k }' | sort -rn | awk 'NR <= 12'
    echo
    # The first lines are taken by awk, which reads to the end. `head`
    # would leave early and stop `sort` short, which this script takes
    # for a failure (as it did on the first run, with 806 files).
    echo "The 25 largest (bytes, path):"
    printf '%s\n' "$list" | sort -t "$(printf '\t')" -k1,1 -rn | awk -F'\t' 'NR <= 25 { printf "%12d  %s\n", $1, $2 }'
    echo
    echo "Drivers and tunnel libraries (bytes, version in the file, SHA-256, path):"
    printf '%s\n' "$list" | cut -f2 | { grep -iE '\.sys$|wireguard|nordlynx|wintun|tunnel|telio' || true; } | while IFS= read -r path; do
        # The version a Windows program states of itself is text of
        # two-byte letters: the word FileVersion, then the version. (awk
        # reads to the end: leaving early would stop `strings` short,
        # which this script takes for a failure.)
        stated="$(strings -n 2 -e l "$dir/$path" | awk 'prev == "FileVersion" && !found { stated = $0; found = 1 } { prev = $0 } END { print stated }')"
        printf '%12d  %-14s  %s  %s\n' "$(stat -c %s "$dir/$path")" "${stated:-(none)}" "$(sha256sum "$dir/$path" | cut -c1-16)" "$path"
    done
    echo
    # WireGuard-NT need not be a file of its own name: a program can
    # carry wireguard.dll inside it. So: every file that holds the
    # library's name or the first call of its interface, in one-byte or
    # two-byte letters, and every version stated anywhere inside it. (A
    # copy that is compressed inside another file would not show.)
    echo "Files that name WireGuard-NT (bytes, path, [each description and version stated inside]):"
    local naming
    naming="$(cd "$dir" && {
        LC_ALL=C grep -rlaiE 'WireGuardCreateAdapter|wireguard\.dll' . || true
        LC_ALL=C grep -rlaiP 'w\x00i\x00r\x00e\x00g\x00u\x00a\x00r\x00d\x00\.\x00d\x00l\x00l\x00' . || true
    } | sed 's|^\./||' | LC_ALL=C sort -u)"
    printf '%s\n' "$naming" | while IFS= read -r path; do
        [ -n "$path" ] || continue
        inside="$(strings -n 2 -e l "$dir/$path" | awk 'prev == "FileDescription" { what = $0 } prev == "FileVersion" { printf "%s%s %s", sep, what, $0; sep = "; " } { prev = $0 }')"
        printf '%12d  %s  [%s]\n' "$(stat -c %s "$dir/$path")" "$path" "${inside:-no version stated}"
    done
    echo
    # A version stated is what a copy says of itself. So each program
    # held whole inside those files is cut out and hashed
    # (scripts/inside.py), and named if it is, byte for byte, a
    # wireguard.dll that WireGuard published: the two whose SHA-256 the
    # service's verify.rs holds.
    local python known=() name digest
    python="$(command -v python3 || command -v python)"
    while read -r name digest; do
        known+=("WireGuard's own wireguard.dll $name for x64=$digest")
    done < <(sed -n 's/^const WIREGUARD_DLL_\([0-9_]*\): &str = "\([0-9a-f]\{64\}\)";.*/\1 \2/p' "$repo/crates/service/src/verify.rs" | tr -d '\r' | tr _ .)
    [ "${#known[@]}" -ge 2 ] || { echo "nord-compare: verify.rs no longer names WireGuard's own files as this script reads them" >&2; exit 1; }
    echo "Programs held whole inside them (where it starts, bytes, SHA-256, processor, [the version it states]):"
    printf '%s\n' "$naming" | while IFS= read -r path; do
        [ -n "$path" ] || continue
        found="$("$python" -I -B "$repo/scripts/inside.py" "$dir/$path" "${known[@]}" | tr -d '\r')"
        [ -n "$found" ] || continue
        echo "  $path"
        printf '%s\n' "$found" | sed 's/^/  /'
    done
}

# For trying `summarise` on a folder of one's own.
if [ "${1:-}" = summarise ]; then
    summarise "${2:?a folder}" "a folder given by hand" "nothing of it was run"
    exit 0
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Only as much of winget's repository as names this one package: the
# newest commit, and the folders on the way down, fetched as asked for.
git clone --quiet --depth 1 --filter=tree:0 --no-checkout https://github.com/microsoft/winget-pkgs.git "$work/winget"
version="$(git -C "$work/winget" ls-tree --name-only HEAD "$package/" | sed 's|.*/||' | grep -E '^[0-9]+(\.[0-9]+)+$' | sort -V | tail -1)"
[ -n "$version" ] || { echo "nord-compare: no version of NordVPN found in winget's manifests" >&2; exit 1; }
if [ "${1:-}" = version ]; then
    echo "$version"
    exit 0
fi
# The weekly run has nothing more to do once a version is listed.
if [ "${1:-}" = files ] && [ "${GITHUB_EVENT_NAME:-}" = schedule ] && [ -f "$kept/$version.txt" ]; then
    echo "nord-compare: $version is already listed (${kept#"$repo"/}/$version.txt)"
    exit 0
fi

manifest="$(git -C "$work/winget" show "HEAD:$package/$version/NordSecurity.NordVPN.installer.yaml" | tr -d '\r')"
field() { printf '%s\n' "$manifest" | sed -n "s/^ *$1: *//p" | head -1 | tr -d "'\""; }
url="$(field InstallerUrl)"
sha="$(field InstallerSha256 | tr 'A-F' 'a-f')"
released="$(field ReleaseDate)"
# The address is what a file on GitHub says. Asked only if it is Nord's.
case "$url" in
https://downloads.nordcdn.com/*) ;;
*) echo "nord-compare: the installer's address is not on Nord's download server" >&2; exit 1 ;;
esac
bytes="$(curl --fail --silent --show-error --head --location --proto '=https' --tlsv1.2 "$url" | tr -d '\r' | awk 'tolower($1) == "content-length:" { n = $2 } END { print n }')"
[ -n "$bytes" ] || { echo "nord-compare: Nord's server did not say how long the installer is" >&2; exit 1; }
today="$(date -u +%F)"

if [ "${1:-}" = files ]; then
    curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 -o "$work/installer.exe" "$url"
    if [ "$(sha256sum "$work/installer.exe" | cut -d' ' -f1)" != "$sha" ]; then
        echo "nord-compare: the installer fetched is not the file winget names" >&2
        exit 1
    fi
    inno="$("$repo/scripts/fetch-innoextract.sh" "$work/innoextract")"
    # Two files of one name (one per kind of processor, say) are both
    # kept, each under a name that says which.
    "$inno" --silent --extract --collisions rename-all --output-dir "$work/files" "$work/installer.exe"
    echo "=== nord files: begin $version"
    summarise "$work/files" \
        "NordVPN $version (released ${released:-unknown}): installer $bytes bytes ($(mb "$bytes") MB), SHA-256 $sha" \
        "unpacked $today on a GitHub runner by innoextract at $(git -C "$work/innoextract/src" rev-parse --short=12 HEAD); nothing of it was run"
    echo "=== nord files: end"
    # What Nord's app asks of libtelio, as shipped: each name in its
    # settings file, and the value. After the summary's end, so that
    # `keep` leaves it in the run's log: the file is Nord's, and what the
    # repository says of it is said in our own words. The runner is told
    # to take nothing printed here for a command (the token is the way
    # back), and scripts/settings.py prints no line that could be one,
    # which is tested first.
    python="$(command -v python3 || command -v python)"
    "$python" -I -B "$repo/scripts/settings.py" self-test
    settings="$work/files/commonappdata/NordVPN/FeatureConfigs/LibTelio.json"
    resume="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
    echo "::group::LibTelio.json (each name and its value)"
    echo "::stop-commands::$resume"
    if [ -f "$settings" ]; then
        "$python" -I -B "$repo/scripts/settings.py" "$settings" || echo "(not read)"
    else
        echo "(this version has no such file)"
    fi
    echo "::$resume::"
    echo "::endgroup::"
    echo "::group::every file (bytes, path)"
    (cd "$work/files" && find . -type f -printf '%12s  %P\n' | LC_ALL=C sort -k2)
    echo "::endgroup::"
    exit 0
fi

ours="$repo/built/winhttp"
programs=0
for exe in smuga-service.exe smuga-tray.exe smuga.exe smuga-setup.exe; do
    [ -f "$ours/$exe" ] || { echo "nord-compare: $ours/$exe is not there (scripts/build.sh winhttp)" >&2; exit 1; }
    programs=$((programs + $(stat -c %s "$ours/$exe")))
done
driver="$(stat -c %s "$ours/wireguard.dll")"
commit="$(git -C "$repo" rev-parse --short HEAD)"

echo "NordVPN $version (released ${released:-unknown}): installer $bytes bytes ($(mb "$bytes") MB), SHA-256 $sha"
echo "smuga at $commit: four programs $programs bytes ($(mb "$programs") MB); with wireguard.dll $((programs + driver)) bytes ($(mb $((programs + driver))) MB)"
echo "Nord's installer is $(awk -v a="$bytes" -v b="$((programs + driver))" 'BEGIN { printf "%.0f", a / b }') times what we install"

if [ "${1:-}" = record ]; then
    echo "| $today | $version | ${released:-unknown} | $bytes | \`${sha:0:16}\` | $programs | $((programs + driver)) | \`$commit\` |" >>"$record"
    echo "added to ${record#"$repo"/}"
fi

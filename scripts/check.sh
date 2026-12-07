#!/usr/bin/env bash
# The checks, in one place. Run by hand, and run by GitHub on every push
# (.github/workflows/checks.yml), which holds no checks of its own: it
# installs the tools and calls this script. So there is one definition
# of "the checks pass", and what passes here passes there.
#
#   scripts/check.sh deps       where crates come from, advisories, licences,
#                         and that every crate is reviewed or listed
#                         (works on any system; builds nothing)
#   scripts/check.sh test       the service's tests (Windows; builds)
#   scripts/check.sh programs   advisories against the dependency list inside
#                         each built program, and what each can ask
#                         Windows for against the recorded list (after
#                         scripts/build.sh winhttp)
#   scripts/check.sh updates    is there a newer libtelio, NepTUN or wrapper
#                         than the one pinned? (asks GitHub; not part
#                         of "all", since a new release upstream is not
#                         a fault in what we have)
#   scripts/check.sh            the first three
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/.." && pwd)"
"$here/fetch-libtelio.sh"
"$here/fetch-neptun.sh"

deps() {
    # The lock file describes libtelio as built, that is, with the
    # changes in crates/rules.toml (some of which remove a dependency). So the
    # changes go on for these checks too, and come off after.
    local python
    python="$(command -v python || command -v python3)"
    "$python" -I "$here/slim.py" apply
    trap "'$python' -I '$here/slim.py' revert" EXIT
    cd "$repo/crates"
    cargo deny check
    # crates/deny.toml sets two advisories against serde_json aside
    # (RUSTSEC-2026-0649 and -0650) because the code they are in is
    # compiled only with the feature `raw_value`, which no build of ours
    # has. That is held here: with every feature of ours on and for
    # every target, nothing in the tree may ask serde_json for it.
    local features
    features="$(cargo tree --locked --workspace --all-features --target all -e features -i serde_json)"
    if grep -q 'serde_json feature "raw_value"' <<<"$features"; then
        echo "serde_json is built with the feature raw_value: RUSTSEC-2026-0649 and -0650 apply (crates/deny.toml)" >&2
        exit 1
    fi
    grep -q 'serde_json feature "default"' <<<"$features" || { echo "check.sh: could not read serde_json's features from cargo tree" >&2; exit 1; }
    # --locked: against the reviews already imported, fetching nothing.
    cargo vet --locked
    # Experiment 023's hostile-resolver test lets a test authority's
    # chain through when built with the feature `hostile-lab`
    # (shared/http.rs, `hostile_lab`). No manifest of the product may
    # declare it, so that no build of the product can turn it on.
    if grep -n 'hostile-lab' "$repo"/crates/Cargo.toml "$repo"/crates/*/Cargo.toml; then
        echo "a manifest of the product declares the hostile-resolver test's feature" >&2
        exit 1
    fi
}
programs() {
    local python
    python="$(command -v python || command -v python3)"
    # The advisories crates/deny.toml lists as looked at and decided
    # about are passed over here too, so that the decision and its
    # reason are written in that one place.
    local decided=()
    while read -r id; do
        decided+=(--ignore "$id")
    done < <("$python" -I -c 'import sys, tomllib; [print(entry["id"]) for entry in tomllib.load(open(sys.argv[1], "rb"))["advisories"]["ignore"]]' "$repo/crates/deny.toml" | tr -d '\r')
    cargo audit "${decided[@]}" bin "$repo"/built/winhttp/*.exe
    # What each program can ask Windows for, against the recorded list
    # (scripts/imports.py says what this does and does not show).
    "$python" -I "$here/imports.py" check "$repo/built/winhttp/smuga-service.exe" "$repo/crates/imports-service.txt"
    "$python" -I "$here/imports.py" check "$repo/built/winhttp/smuga-tray.exe" "$repo/crates/imports-tray.txt"
    "$python" -I "$here/imports.py" check "$repo/built/winhttp/smuga-setup.exe" "$repo/crates/imports-setup.txt"
    "$python" -I "$here/imports.py" check "$repo/built/winhttp/smuga.exe" "$repo/crates/imports-cli.txt"
    # scripts/inside.py (which says whether the wireguard.dll inside
    # another maker's file is WireGuard's own) still finds a signed
    # program whole inside another file, and still tells one changed
    # byte.
    "$python" -I -B "$here/inside.py" self-test "$repo/built/winhttp/wireguard.dll"
    # The standard library is compiled into the programs (scripts/build.sh), and
    # has dependencies of its own that are in no lock file of ours and
    # so not in the list inside each program. Advisories against them,
    # from the lock file that comes with the compiler's source.
    cargo audit --file "$(cd "$repo/crates" && rustc --print sysroot)/lib/rustlib/src/rust/library/Cargo.lock"
}

case "${1:-all}" in
deps) deps ;;
test) "$here/build.sh" test ;;
programs) programs ;;
updates) "$here/updates.sh" ;;
all)
    (deps)
    "$here/build.sh" test
    programs
    ;;
*)
    echo "unknown: $1" >&2
    exit 2
    ;;
esac

#!/usr/bin/env bash
# The checks, in one place. Run by hand, and run by GitHub on every push
# (.github/workflows/checks.yml), which holds no checks of its own: it
# installs the tools and calls this script. So there is one definition
# of "the checks pass", and what passes here passes there.
#
#   ./check.sh deps       where crates come from, advisories, licences,
#                         and that every crate is reviewed or listed
#                         (works on any system; builds nothing)
#   ./check.sh test       the service's tests (Windows; builds)
#   ./check.sh programs   advisories against the dependency list inside
#                         each built program, and what each can ask
#                         Windows for against the recorded list (after
#                         ./build.sh winhttp)
#   ./check.sh updates    is there a newer libtelio, NepTUN or wrapper
#                         than the one pinned? (asks GitHub; not part
#                         of "all", since a new release upstream is not
#                         a fault in what we have)
#   ./check.sh            the first three
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
"$here/scripts/fetch-libtelio.sh"
"$here/scripts/fetch-neptun.sh"

deps() {
    # The lock file describes libtelio as built, that is, with the
    # changes in rules.toml (some of which remove a dependency). So the
    # changes go on for these checks too, and come off after.
    local python
    python="$(command -v python || command -v python3)"
    "$python" -I "$here/slim.py" apply
    trap "'$python' -I '$here/slim.py' revert" EXIT
    cd "$here/harness"
    cargo deny check
    # --locked: against the reviews already imported, fetching nothing.
    cargo vet --locked
    # Experiment 023's hostile-resolver test lets a test authority's
    # chain through when built with the feature `hostile-lab`
    # (shared/http.rs, `hostile_lab`). No manifest of the product may
    # declare it, so that no build of the product can turn it on.
    if grep -n 'hostile-lab' "$here"/harness/Cargo.toml "$here"/harness/*/Cargo.toml; then
        echo "a manifest of the product declares the hostile-resolver test's feature" >&2
        exit 1
    fi
}
programs() {
    local python
    python="$(command -v python || command -v python3)"
    # The advisories harness/deny.toml lists as looked at and decided
    # about are passed over here too, so that the decision and its
    # reason are written in that one place.
    local decided=()
    while read -r id; do
        decided+=(--ignore "$id")
    done < <("$python" -I -c 'import sys, tomllib; [print(entry["id"]) for entry in tomllib.load(open(sys.argv[1], "rb"))["advisories"]["ignore"]]' "$here/harness/deny.toml" | tr -d '\r')
    cargo audit "${decided[@]}" bin "$here"/built/winhttp/*.exe
    # What each program can ask Windows for, against the recorded list
    # (scripts/imports.py says what this does and does not show).
    "$python" -I "$here/scripts/imports.py" check "$here/built/winhttp/smuga-service.exe" "$here/harness/imports-service.txt"
    "$python" -I "$here/scripts/imports.py" check "$here/built/winhttp/smuga-tray.exe" "$here/harness/imports-tray.txt"
    "$python" -I "$here/scripts/imports.py" check "$here/built/winhttp/smuga-setup.exe" "$here/harness/imports-setup.txt"
    "$python" -I "$here/scripts/imports.py" check "$here/built/winhttp/smuga.exe" "$here/harness/imports-cli.txt"
    # The standard library is compiled into the programs (build.sh), and
    # has dependencies of its own that are in no lock file of ours and
    # so not in the list inside each program. Advisories against them,
    # from the lock file that comes with the compiler's source.
    cargo audit --file "$(cd "$here/harness" && rustc --print sysroot)/lib/rustlib/src/rust/library/Cargo.lock"
}

case "${1:-all}" in
deps) deps ;;
test) "$here/build.sh" test ;;
programs) programs ;;
updates) "$here/scripts/updates.sh" ;;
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

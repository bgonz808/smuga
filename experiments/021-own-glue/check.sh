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
#   ./check.sh            all three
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
}
programs() {
    cargo audit bin "$here"/built/winhttp/*.exe
    # What each program can ask Windows for, against the recorded list
    # (scripts/imports.py says what this does and does not show).
    local python
    python="$(command -v python || command -v python3)"
    "$python" -I "$here/scripts/imports.py" check "$here/built/winhttp/smuga-service.exe" "$here/harness/imports-service.txt"
    "$python" -I "$here/scripts/imports.py" check "$here/built/winhttp/smuga-tray.exe" "$here/harness/imports-tray.txt"
    "$python" -I "$here/scripts/imports.py" check "$here/built/winhttp/smuga-setup.exe" "$here/harness/imports-setup.txt"
}

case "${1:-all}" in
deps) deps ;;
test) "$here/build.sh" test ;;
programs) programs ;;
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

#!/usr/bin/env bash
# The repository's GitHub Actions files (.github/: workflows and the
# Dependabot file) checked, by a script of ours and then by zizmor.
# Both only read them: nothing in them is run. Run by hand, and by
# checks.yml on every push, which installs zizmor by checksum and calls
# this script, so there is one definition of "the workflows pass".
#
#   scripts/check-workflows.sh
#
# Ours (scripts/tool_installs.py, which says why): every step that
# installs tools takes them from the action's own list alone, each file
# held to its recorded SHA-256. It needs nothing installed, so it is
# first, and runs where zizmor is not to be had.
#
# Offline on purpose. zizmor's online audits (a pinned commit that is
# not really the action's, actions with known advisories) need a GitHub
# token, and no tool here is handed the workflow's token. (That token
# reads only what anyone can, the repository being public since
# 2026-12-07; the online audits have not been weighed again since.)
#
# Any finding fails the check (zizmor's exit codes 11 to 14).
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"

# First, that it can fail: an example of known faults must be refused
# at each line marked, and its two sound steps passed.
python="$(command -v python || command -v python3)"
"$python" -I -B "$here/scripts/tool_installs.py" must-fail "$here/scripts/testdata/tool-installs-must-fail.yml"
"$python" -I -B "$here/scripts/tool_installs.py" "$here/.github"

command -v zizmor >/dev/null || { echo "zizmor is not installed (checks.yml installs it by checksum)" >&2; exit 2; }
zizmor --version

# First, that it can fail: a workflow with three known faults must be
# refused, each fault named. Otherwise a pass below means nothing.
set +e
refused="$(zizmor --offline --color=never "$here/scripts/testdata/zizmor-must-fail.yml" 2>&1)"
code=$?
set -e
missing=""
for audit in template-injection unpinned-uses artipacked; do
    grep -q "$audit" <<<"$refused" || missing="$missing $audit"
done
if [ "$code" -lt 11 ] || [ "$code" -gt 14 ] || [ -n "$missing" ]; then
    echo "zizmor did not refuse scripts/testdata/zizmor-must-fail.yml as it should (exit $code; not named:${missing:- none})" >&2
    echo "$refused" >&2
    exit 1
fi
echo "the faulty example was refused (exit $code), all three faults named"

zizmor --offline "$here/.github"

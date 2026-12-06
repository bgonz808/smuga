#!/usr/bin/env bash
# The repository's GitHub Actions files (.github/: workflows and the
# Dependabot file) checked by zizmor. zizmor only reads them: nothing in
# them is run. Run by hand, and by checks.yml on every push, which
# installs zizmor by checksum and calls this script, so there is one
# definition of "the workflows pass".
#
#   scripts/check-workflows.sh
#
# Offline on purpose. zizmor's online audits (a pinned commit that is
# not really the action's, actions with known advisories) need a GitHub
# token, and the only one a workflow has here can read this private
# repository; it is not handed to a tool for that.
#
# Any finding fails the check (zizmor's exit codes 11 to 14).
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
command -v zizmor >/dev/null || { echo "zizmor is not installed (checks.yml installs it by checksum)" >&2; exit 2; }
zizmor --version
zizmor --offline "$here/.github"

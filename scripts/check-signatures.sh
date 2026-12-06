#!/usr/bin/env bash
# Every commit is signed: by one of the owner's keys in
# .github/allowed_signers, or, for a commit GitHub itself made (a pull
# request merged on the website, Dependabot's own commits), by GitHub,
# which GitHub must then show as verified. Run by hand and by checks.yml.
#
#   scripts/check-signatures.sh [revision]   default HEAD: every commit
#                                             reachable from it
#
# SIGNERS=<file> checks against another list instead; the CI job runs it
# once with an empty list first, to see every commit refused, so that a
# pass here is known to mean something.
#
# Asking GitHub needs `gh` and a token that can read this repository
# (GH_TOKEN in CI); only commits GitHub made are asked about.
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
signers="${SIGNERS:-$repo/.github/allowed_signers}"
rev="${1:-HEAD}"
total=0
bad=0
by_github=0
while read -r sha status committer; do
    total=$((total + 1))
    [ "$status" = G ] && continue
    if [ "$committer" = "noreply@github.com" ] && [ -z "${SIGNERS:-}" ]; then
        slug="${GITHUB_REPOSITORY:-$(gh repo view --json nameWithOwner --jq .nameWithOwner)}"
        if [ "$(gh api "repos/$slug/commits/$sha" --jq '.commit.verification.verified')" = true ]; then
            by_github=$((by_github + 1))
            continue
        fi
    fi
    echo "  not signed by an allowed key: ${sha:0:12} (git says $status)"
    bad=$((bad + 1))
done < <(git -C "$repo" -c gpg.ssh.allowedSignersFile="$signers" log --format='%H %G? %ce' "$rev")
if [ "$bad" -gt 0 ]; then
    echo "signatures: $bad of $total commits not signed by an allowed key" >&2
    exit 1
fi
echo "signatures: all $total commits signed ($((total - by_github)) by an allowed key, $by_github by GitHub and verified there)"

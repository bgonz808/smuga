#!/usr/bin/env bash
# Every commit on the main line is signed by one of the owner's keys.
# Run by hand, and by checks.yml on every push to main.
#
#   scripts/check-signatures.sh [revision]     default HEAD
#
# What is checked: the revision's first-parent chain, that is, what main
# itself has been, commit by commit. Each must carry a good signature by
# a key in .github/allowed_signers.
#
# - A commit that came in through a merge (Dependabot's, say) is not
#   itself checked: the owner's signature on the merge commit is what
#   vouches for it. So a pull request is merged here, not with the
#   button on the website:
#       git fetch origin pull/<number>/head
#       git merge --no-ff FETCH_HEAD
#       git push
# - GitHub's own signature does not count. GitHub signs whatever is made
#   through its website or its API by anyone holding a token for this
#   repository, so its signature says where a commit was made, not who
#   meant it. (The first version of this script, fd2c2d1, let such
#   commits through.)
# - The list of signers is itself protected by signatures: a commit is
#   checked against the list as it stood BEFORE that commit. A commit
#   that adds a key must be signed by a key already there, so a key
#   cannot be added by whoever holds it. The list's first version is
#   taken on trust (fd2c2d1 here).
# - The one way past is written down, never inferred: a commit named in
#   .github/vouched_commits (its full hash, then why) passes without a
#   signature of ours. If a pull request does get merged on the website,
#   name that merge commit there, in a signed commit, and say so.
#
# What this is worth. It catches mistakes: a commit from a computer
# where signing is not set up, a merge made on the website, a key that
# is not ours. It does not stop someone who holds the owner's GitHub
# token: they can change this script or the workflow in the same push.
# What holds then is the owner's own computer, refusing to pull what is
# not signed (git config merge.verifySignatures true, with the list of
# signers kept outside the repository).
#
# SIGNERS=<file> checks every commit against that list instead; the CI
# job first runs it with an empty one, to see every commit refused.
set -euo pipefail
repo="$(cd "$(dirname "$0")/.." && pwd)"
rev="${1:-HEAD}"
list=.github/allowed_signers
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# git and ssh-keygen here may be Windows programs: give them a path
# they can open.
if command -v cygpath >/dev/null 2>&1; then work="$(cygpath -m "$work")"; fi

vouched="$work/vouched"
git -C "$repo" show "$rev:.github/vouched_commits" 2>/dev/null | grep -oE '^[0-9a-f]{40}' >"$vouched" || true

total=0
bad=0
named=0
# The first-parent commits of a range, each against one list of signers.
check() {
    local signers="$1" out sha status
    shift
    out="$(git -C "$repo" -c gpg.ssh.allowedSignersFile="$signers" log --first-parent --format='%H %G?' "$@")"
    while read -r sha status; do
        [ -n "$sha" ] || continue
        total=$((total + 1))
        [ "$status" = G ] && continue
        if grep -qx "$sha" "$vouched"; then
            named=$((named + 1))
            continue
        fi
        echo "  not signed by a key on the list: ${sha:0:12} (git says $status)"
        bad=$((bad + 1))
    done <<<"$out"
}

if [ -n "${SIGNERS:-}" ]; then
    check "$SIGNERS" "$rev"
else
    # The commits that changed the list, newest first. Between two of
    # them the list is the older one's; the oldest (the list's first
    # version) and everything before it are checked against that first
    # version.
    changes="$(git -C "$repo" log --first-parent --format=%H "$rev" -- "$list")"
    [ -n "$changes" ] || { echo "signatures: no $list in the history of $rev" >&2; exit 1; }
    upper="$rev"
    n=0
    for change in $changes; do
        n=$((n + 1))
        git -C "$repo" show "$change:$list" >"$work/signers.$n"
        check "$work/signers.$n" "$change..$upper"
        upper="$change"
    done
    check "$work/signers.$n" "$upper"
fi

if [ "$total" -eq 0 ]; then
    echo "signatures: no commits were read from $rev; nothing was checked" >&2
    exit 1
fi
if [ "$bad" -gt 0 ]; then
    echo "signatures: $bad of $total commits on the main line not signed by a key on the list" >&2
    exit 1
fi
echo "signatures: all $total commits on the main line signed by a key on the list ($named of them passed by name in .github/vouched_commits)"

#!/usr/bin/env bash
# What check-signatures.sh must pass and must refuse, tried on a
# repository and three keys made here and thrown away afterwards. Run by
# hand, and by checks.yml before the real check, so that a pass there is
# known to mean something.
#
#   scripts/check-signatures-test.sh
#
# CHECK=<another copy of the script> tries that copy instead: how the
# first version (fd2c2d1) was seen to get five of the ten wrong.
set -euo pipefail
script="${CHECK:-$(cd "$(dirname "$0")" && pwd)/check-signatures.sh}"
t="$(mktemp -d)"
trap 'rm -rf "$t"' EXIT
if command -v cygpath >/dev/null 2>&1; then t="$(cygpath -m "$t")"; fi
r="$t/repo"
mkdir -p "$r/scripts" "$r/.github"
cp "$script" "$r/scripts/check-signatures.sh"
# The same ssh-keygen that git here is set to sign and verify with, if
# one is named (on the owner's Windows, the one that comes with Git
# cannot start from every shell; Windows' own can).
keygen="$(git config gpg.ssh.program || echo ssh-keygen)"
for key in owner other next; do
    "$keygen" -q -t ed25519 -N '' -C "$key" -f "$t/$key"
done
git -C "$r" init -q -b main
git -C "$r" config user.name test
git -C "$r" config user.email test@example.invalid
git -C "$r" config gpg.format ssh
git -C "$r" config gpg.ssh.program "$keygen"
git -C "$r" config commit.gpgsign true
git -C "$r" config core.autocrlf false

# One commit: by whom (a key's name, or "nobody" for unsigned), and what for.
made=0
commit() {
    # A file of its own each time, so that two branches never touch the same one.
    made=$((made + 1))
    echo "$2" >"$r/file$made"
    git -C "$r" add -A
    if [ "$1" = nobody ]; then
        git -C "$r" -c commit.gpgsign=false commit -q -m "$2"
    else
        git -C "$r" -c user.signingkey="$t/$1" commit -q -m "$2"
    fi
}
# The list of signers: the keys named.
signers() {
    for key in "$@"; do
        echo "test@example.invalid namespaces=\"git\" $(cat "$t/$key.pub")"
    done >"$r/.github/allowed_signers"
}
failed=0
# expect pass|fail "what is being shown" [arguments to the script]
expect() {
    local want="$1" what="$2" got out
    shift 2
    if out="$(bash "$r/scripts/check-signatures.sh" "$@" 2>&1)"; then got=pass; else got=fail; fi
    if [ "$got" = "$want" ]; then
        echo "  ok: $what"
    else
        echo "  WRONG: $what (wanted $want, got $got)"
        echo "$out" | sed 's/^/      | /'
        failed=1
    fi
}

signers owner
commit owner "the list of signers"
commit owner "work"
commit owner "more work"
expect pass "a line of commits signed by the owner passes"
start="$(git -C "$r" rev-parse HEAD)"

commit nobody "unsigned"
unsigned="$(git -C "$r" rev-parse HEAD)"
expect fail "an unsigned commit on the main line is refused"
echo "$unsigned  unsigned by mistake" >"$r/.github/vouched_commits"
commit nobody "vouching without a signature"
expect fail "an unsigned commit cannot vouch for another"
echo "$(git -C "$r" rev-parse HEAD)  that one too" >>"$r/.github/vouched_commits"
commit owner "the owner names both"
expect pass "commits the owner names in vouched_commits pass"
git -C "$r" reset -q --hard "$start"

git -C "$r" switch -q -c bot
commit nobody "a bot's change"
git -C "$r" switch -q main
commit owner "meanwhile"
git -C "$r" -c user.signingkey="$t/owner" merge -q --no-ff -m "merge the bot's change" bot
expect pass "a merge signed by the owner vouches for the unsigned commit it brings"
git -C "$r" reset -q --hard "$start"
git -C "$r" merge -q --ff-only bot
expect fail "the same commit fast-forwarded onto the main line is refused"
git -C "$r" reset -q --hard "$start"

signers owner other
commit other "adds its own key"
commit other "then signs with it"
expect fail "a key added to the list by its own holder is refused"
git -C "$r" reset -q --hard "$start"

signers next
commit owner "hands over to a new key"
commit next "signed by the new key"
expect pass "a key handed over by the old one passes, and the old commits still do"

: >"$t/nobody"
SIGNERS="$t/nobody" expect fail "with nobody allowed, every commit is refused"
expect fail "a revision that does not exist is not a pass" no-such-revision

if [ "$failed" -ne 0 ]; then
    echo "check-signatures-test: some of the above went wrong" >&2
    exit 1
fi
echo "check-signatures-test: all as expected"

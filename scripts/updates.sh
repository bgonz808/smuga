#!/usr/bin/env bash
# Is there something newer than what we build from? Reports; changes
# nothing. Run by hand, and weekly by GitHub (checks.yml), where a
# failure is what tells us.
#
#   scripts/check.sh updates
#
# Fails (exit 1) when something newer exists that nobody has looked at:
# a tag of libtelio, NepTUN or Nord's WireGuard-NT wrapper, or a release
# of WireGuard-NT itself (the kernel driver and its library). Those are
# the parts that run as SYSTEM or in the kernel, and a new one may be a
# security fix. What to do then is a person's decision: read what
# changed, and either move the pin (see which rules of rules.toml still
# match, run the tests) or decide to stay.
#
# "Looked at" is written down in crates/updates-seen.txt: a release
# named there, with what was decided, no longer fails this check. So a
# decision to stay behind is recorded, and the check goes back to
# telling us about the next one. (The first version of this script
# missed WireGuard-NT 1.1 altogether: only Nord's tags were asked for.)
#
# The same for the tools the workflows install (cargo-deny, cargo-audit
# and the others, each named with its version in a `tool:` line): the
# checks are only as good as they are, and two of them read the
# advisory database, one every day. The versions on offer are those in
# the list of the action that installs them, at the commit we pin. That
# commit has been out its 7 days when we take it (decision 0011), so
# every version it lists has too. Until 2026-12-30 nothing watched
# these: four of the five were behind, two by about five months.
# cargo-auditable is among them though no `tool:` line names it: the
# workflows build it from its source, and scripts/fetch-auditable.sh
# names the version.
#
# Crates from crates.io that have newer versions are counted and do not
# fail the check: there are always some, and advisories against the
# versions we have are caught by `scripts/check.sh deps`.
#
# Not watched here: the compiler (a pinned nightly, moved by hand), and
# what is on WireGuard-NT's main branch but in no release.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
newer=0

# Say what is known about one part: its name, what we build from, the
# newest there is. (A fourth word or two, where "we build from" is not
# how we have it.)
report() {
    local name="$1" have="$2" latest="$3" ours="${4:-we build from}"
    if [ -z "$latest" ]; then
        echo "updates: $name: the newest release could not be read" >&2
        newer=1
    elif [ "$latest" = "$have" ]; then
        echo "updates: $name: $have is the newest"
    elif [ "$(printf '%s\n%s\n' "$have" "$latest" | sort -V | tail -1)" != "$latest" ]; then
        echo "updates: $name: $ours $have, the newest listed is $latest (older?)"
    elif awk -v n="$name" -v v="$latest" '$1 == n && $2 == v { found = 1 } END { exit !found }' "$here/crates/updates-seen.txt"; then
        echo "updates: $name: $latest exists ($ours $have); looked at, see crates/updates-seen.txt"
    else
        echo "updates: $name: NEWER, NOT LOOKED AT: $latest ($ours $have)"
        newer=1
    fi
}

# name, repository, the tag we build from
pinned=(
    "libtelio https://github.com/NordSecurity/libtelio.git v8.1.3"
    "NepTUN https://github.com/NordSecurity/neptun.git v3.0.8"
    "wireguard-nt-wrapper https://github.com/NordSecurity/wireguard-nt-rust-wrapper.git v1.5.0"
)
for entry in "${pinned[@]}"; do
    read -r name repo have <<<"$entry"
    # Tags of the form v1.2.3 only: no release candidates, no other names.
    report "$name" "$have" "$(git ls-remote --tags --refs "$repo" 'v*' | sed 's|.*refs/tags/||' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -1)"
done

# WireGuard-NT: its download page names the archives on offer. The
# version we use is the one fetch-wireguard.sh asks for.
have="$(sed -n 's/^version=//p' "$here/scripts/fetch-wireguard.sh")"
page="$(curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 https://download.wireguard.com/wireguard-nt/ || true)"
report "WireGuard-NT" "$have" "$(printf '%s' "$page" | grep -oE 'wireguard-nt-[0-9]+(\.[0-9]+)+\.zip' | sed 's/wireguard-nt-//; s/\.zip//' | sort -uV | tail -1)"

# The tools the workflows install. Which action installs them, at which
# commit, and which versions we name, are read from the workflows; what
# that commit's list holds for each is asked of GitHub, one small file a
# tool. Only a version's own letters are taken from the answer.
python="$(command -v python || command -v python3)"
pins="$(grep -ohE 'taiki-e/install-action@[0-9a-f]{40}' "$here"/.github/workflows/*.yml | sort -u)"
named="$(sed -nE 's/^[[:space:]]*tool:[[:space:]]*([^#]*).*/\1/p' "$here"/.github/workflows/*.yml | tr ', ' '\n\n' | grep -E '^[a-z0-9-]+@[0-9]+(\.[0-9]+)*$' | sort -u)"
# The one the workflows build themselves; the action's list still says
# which version is the newest.
built="$(sed -nE 's/^version=([0-9]+(\.[0-9]+)*)$/\1/p' "$here/scripts/fetch-auditable.sh")"
tools="$(printf '%s\n' "$named" "${built:+cargo-auditable@$built}" | grep . | sort -u || true)"
if [ "$(printf '%s\n' "$pins" | grep -c .)" != 1 ] || [ -z "$named" ]; then
    echo "updates: the tools: the workflows do not name one commit of the action and a version for each tool; not read" >&2
    newer=1
elif [ "$(printf '%s\n' "$built" | grep -c .)" != 1 ]; then
    echo "updates: the tools: scripts/fetch-auditable.sh does not name one version of cargo-auditable; not read" >&2
    newer=1
elif [ "$(printf '%s\n' "$tools" | cut -d@ -f1 | sort | uniq -d | grep -c .)" != 0 ]; then
    echo "updates: the tools: one is named at two versions, in the workflows or in scripts/fetch-auditable.sh: $(printf '%s\n' "$tools" | cut -d@ -f1 | sort | uniq -d | tr '\n' ' ')" >&2
    newer=1
else
    commit="${pins#*@}"
    for tool in $tools; do
        list="$(curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 "https://raw.githubusercontent.com/taiki-e/install-action/$commit/manifests/${tool%@*}.json" || true)"
        latest="$(printf '%s' "$list" | "$python" -I -c 'import json, re, sys
try:
    version = json.load(sys.stdin)["latest"]["version"]
except Exception:
    version = ""
print(version if isinstance(version, str) and re.fullmatch(r"[0-9]+(\.[0-9]+){1,3}", version) else "")' || true)"
        report "${tool%@*}" "${tool#*@}" "$latest" "the workflows install"
    done
fi

# Nord's own Windows app. Nothing of ours is built from it; but what we
# say of its size is a dated record (docs/dev/nord-compare.md), and a
# record of an older version than Nord now ships is a claim gone stale.
measured="$(grep -E '^\| [0-9]{4}-[0-9]{2}-[0-9]{2} \|' "$here/docs/dev/nord-compare.md" | tail -1 | awk -F' *[|] *' '{ print $3 }')"
latest="$("$here/scripts/nord-compare.sh" version || true)"
if [ -z "$latest" ]; then
    echo "updates: NordVPN (Nord's app): the newest version could not be read" >&2
    newer=1
elif [ "$latest" = "$measured" ]; then
    echo "updates: NordVPN (Nord's app): $latest is the newest, and the one docs/dev/nord-compare.md measures"
else
    echo "updates: NordVPN (Nord's app): NEWER THAN OUR RECORD: $latest (docs/dev/nord-compare.md measures ${measured:-none}); scripts/nord-compare.sh record"
    newer=1
fi

# Under the rules, like everything that reads the lock file.
python="$(command -v python || command -v python3)"
"$python" -I "$here/scripts/slim.py" apply >/dev/null
trap "'$python' -I '$here/scripts/slim.py' revert >/dev/null" EXIT
count="$(cd "$here/crates" && cargo update --dry-run 2>&1 | grep -cE '^\s+(Updating|Adding|Removing) ' || true)"
echo "updates: $count changes to the lock file are on offer from crates.io (cargo update --dry-run, in crates/, lists them)"
exit $newer

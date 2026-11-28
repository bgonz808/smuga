#!/usr/bin/env bash
# Is there something newer than what we build from? Reports; changes
# nothing. Run by hand, and weekly by GitHub (checks.yml), where a
# failure is what tells the owner.
#
#   ./check.sh updates
#
# Fails (exit 1) when Nord has published a newer tag of libtelio, NepTUN
# or the WireGuard-NT wrapper than the one pinned here: those are the
# parts that run as SYSTEM, and a new tag may be a security fix. What
# to do then is a person's decision: read what changed, move the pin,
# see which rules of rules.toml still match, run the tests.
#
# Crates from crates.io that have newer versions are listed and do not
# fail the check: there are always some, and advisories against the
# versions we have are caught by `./check.sh deps`.
#
# Not watched here: the compiler (a pinned nightly, moved by hand) and
# wireguard.dll (taken from Nord's installer; no feed to ask).
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"

# name, repository, the tag we build from
pinned=(
    "libtelio https://github.com/NordSecurity/libtelio.git v8.1.1"
    "NepTUN https://github.com/NordSecurity/neptun.git v3.0.6"
    "wireguard-nt-wrapper https://github.com/NordSecurity/wireguard-nt-rust-wrapper.git v1.5.0"
)
newer=0
for entry in "${pinned[@]}"; do
    read -r name repo have <<<"$entry"
    # Tags of the form v1.2.3 only: no release candidates, no other names.
    latest="$(git ls-remote --tags --refs "$repo" 'v*' | sed 's|.*refs/tags/||' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -1)"
    if [ -z "$latest" ]; then
        echo "updates: $name: could not read the tags of $repo" >&2
        newer=1
    elif [ "$latest" = "$have" ]; then
        echo "updates: $name: $have is the newest tag"
    elif [ "$(printf '%s\n%s\n' "$have" "$latest" | sort -V | tail -1)" = "$latest" ]; then
        echo "updates: $name: NEWER TAG $latest (we build from $have)"
        newer=1
    else
        echo "updates: $name: we build from $have, newest tag is $latest (older?)"
    fi
done

# Under the rules, like everything that reads the lock file.
python="$(command -v python || command -v python3)"
"$python" -I "$here/slim.py" apply >/dev/null
trap "'$python' -I '$here/slim.py' revert >/dev/null" EXIT
count="$(cd "$here/harness" && cargo update --dry-run 2>&1 | grep -cE '^\s+(Updating|Adding|Removing) ' || true)"
echo "updates: $count changes to the lock file are on offer from crates.io (cargo update --dry-run, in harness/, lists them)"
exit $newer

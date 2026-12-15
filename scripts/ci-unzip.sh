#!/usr/bin/env bash
# For GitHub's Windows runner, before the action that installs the
# build's tools (cargo-auditable, cargo-audit).
#
# That action unpacks a .zip with `unzip`, and on Windows only warns if
# there is none. GitHub's Windows image of 2026-12-07 has none where
# the action's shell looks; the image before it had, under the same
# name. The job failed there on 2026-12-14, at "unzip: command not
# found", before anything of ours was built.
#
# Windows' own tar reads a .zip. So where `unzip` is missing, a stand-in
# of that name is put on PATH for the steps that follow: it knows the
# one form the action uses (`unzip -q ARCHIVE`) and hands the archive to
# tar. Where there is an `unzip`, nothing is done: when the image has
# one again this script does nothing, and can go.
#
# The archive itself is checked by the action before it is unpacked
# (its SHA-256, against the action's own record); that is not changed.
set -euo pipefail
if type -P unzip >/dev/null; then
    echo "unzip is here: $(type -P unzip)"
    exit 0
fi
: "${RUNNER_TEMP:?this is for a GitHub runner}" "${GITHUB_PATH:?this is for a GitHub runner}"
tar="$(cygpath -u "$SYSTEMROOT")/System32/tar.exe"
[ -x "$tar" ] || { echo "ci-unzip.sh: no unzip, and Windows' tar is not at $tar" >&2; exit 1; }
dir="$RUNNER_TEMP/stand-in"
mkdir -p "$dir"
cat >"$dir/unzip" <<STANDIN
#!/usr/bin/env bash
# unzip -q ARCHIVE, by Windows' own tar, which reads a .zip.
[ "\$#" -eq 2 ] && [ "\$1" = -q ] || { echo "stand-in unzip: only -q ARCHIVE is known" >&2; exit 2; }
exec "$tar" -xf "\$2"
STANDIN
chmod +x "$dir/unzip"
cygpath -w "$dir" >>"$GITHUB_PATH"
echo "no unzip on this image: a stand-in is put on PATH for the steps that follow ($dir)"

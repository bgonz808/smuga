#!/usr/bin/env bash
# Experiment 009: run the DLL search matrix. No elevation, no network.
# Build first (see README.md). Writes out/result.txt.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
rel="$here/harness/target/x86_64-pc-windows-msvc/release"
stage="$here/harness/target/stage"
[ -f "$stage/genuine.dll" ] && [ -f "$stage/planted.dll" ] && [ -x "$rel/loader.exe" ] || {
  echo "build first (see README.md)"; exit 1; }

out="$here/out/result.txt"; mkdir -p "$here/out"; : > "$out"

# case NAME BESIDE_EXE(yes|no) EXPECT ARGS...
#   A planted copy is always in the working directory and on PATH.
#   The genuine copy for --preload lives in lib/, which is on no search path.
case_() {
  local name="$1" beside="$2" expect="$3"; shift 3
  local d="$stage/run"; rm -rf "$d"; mkdir -p "$d/app" "$d/cwd" "$d/onpath" "$d/lib"
  cp "$rel/loader.exe" "$d/app/"
  cp "$stage/planted.dll" "$d/cwd/probe.dll"
  cp "$stage/planted.dll" "$d/onpath/probe.dll"
  cp "$stage/genuine.dll" "$d/lib/probe.dll"
  [ "$beside" = yes ] && cp "$stage/genuine.dll" "$d/app/probe.dll"
  local args=()
  for a in "$@"; do
    [ "$a" = PRELOAD ] && args+=(--preload "$(cygpath -w "$d/lib/probe.dll")") || args+=("$a")
  done
  local got
  got="$(cd "$d/cwd" && PATH="$d/onpath:$PATH" "$d/app/loader.exe" "${args[@]}" | tr -d '\r')"
  local verdict="${got%% |*}" where="${got#*| }"
  [ "$where" = "$got" ] && where="-" || where="$(basename "$(dirname "$(cygpath -u "$where")")")/"
  local mark="as expected"; [ "$verdict" = "$expect" ] || mark="UNEXPECTED (wanted: $expect)"
  printf '%s | beside exe: %s | got: %s | from: %s | %s\n' "$name" "$beside" "$verdict" "$where" "$mark" | tee -a "$out"
}

case_ "1 no defence, DLL missing"            no  "PLANTED"
case_ "2 no defence, DLL present"            yes "genuine"
case_ "3 restrict, DLL missing"              no  "not loaded (error 126)" --restrict
case_ "4 restrict, DLL present"              yes "genuine" --restrict
case_ "5 preload, DLL missing beside exe"    no  "genuine" PRELOAD
case_ "6 restrict + preload"                 no  "genuine" --restrict PRELOAD

# Which of the two planted locations wins in case 1? Remove one at a time.
only() {
  local name="$1" keep="$2"
  local d="$stage/run"; rm -rf "$d"; mkdir -p "$d/app" "$d/cwd" "$d/onpath"
  cp "$rel/loader.exe" "$d/app/"; cp "$stage/planted.dll" "$d/$keep/probe.dll"
  local got; got="$(cd "$d/cwd" && PATH="$d/onpath:$PATH" "$d/app/loader.exe" | tr -d '\r')"
  printf '%s | got: %s\n' "$name" "${got%% |*}" | tee -a "$out"
}
only "1a no defence, planted in working directory only" cwd
only "1b no defence, planted on PATH only" onpath

{
  echo "--- provenance"
  echo "run finished (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "loader sha256: $(sha256sum "$rel/loader.exe" | cut -c1-64)"
  repo="$(cd "$here/../.." && pwd)"
  echo "smuga commit: $(git -C "$repo" rev-parse HEAD)"
  if [ -n "$(git -C "$repo" status --porcelain -- experiments/009-dll-search/harness experiments/009-dll-search/scripts)" ]; then
    echo "source: MODIFIED since that commit"; else echo "source: clean at that commit"; fi
  echo "windows: $(cmd //c ver | tr -d '\r' | grep -v '^$')"
} >> "$out"

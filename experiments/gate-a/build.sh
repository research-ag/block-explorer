#!/usr/bin/env bash
# Builds Gate A's canisters with moc 1.16.x and legacy persistence (wasm32).
#
#   MOC=/path/to/moc-1.16.2 ./build.sh [--check FILE]
#
# The packages are the repo's (`mops sources` at the repo root, after
# `mops install`), but for sha2: the root's `sha2@0.3` (0.3.4) as `sha2`,
# since 0.4 is made for wasm64 (on wasm32 it boxes and allocates more).
# Output: out/gate.wasm, out/stub.wasm (wasm-opt -O3 when wasm-opt is on
# the PATH).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
: "${MOC:?set MOC to a moc 1.16.x binary}"
pkgs=()
sha2=""
while read -r flag name path; do
  [ "$flag" = "--package" ] || continue
  case "$path" in /*) ;; *) path="$root/$path" ;; esac
  case "$name" in
    sha2) ;;
    sha2@0.3) sha2=$path ;;
    *) pkgs+=(--package "$name" "$path") ;;
  esac
done < <(cd "$root" && { mops sources 2>/dev/null | tr '\n' ' ' | sed 's/--package/\n--package/g'; echo; })
case "$sha2" in */sha2@0.3.4/src) ;; *) echo "build.sh: no sha2 0.3.4 among the root's packages (sha2@0.3: '$sha2')" >&2; exit 1 ;; esac
pkgs+=(--package sha2 "$sha2")
flags=(--legacy-persistence --incremental-gc --max-stable-pages 4194304)
if [ "${1:-}" = "--check" ]; then
  exec "$MOC" --check "${flags[@]}" "${pkgs[@]}" "$2"
fi
mkdir -p "$here/out"
# Optimized builds only from this build: without wasm-opt, none (the
# harnesses take the plain .wasm then), never an earlier build's.
rm -f "$here"/out/*.opt.wasm
"$MOC" "${flags[@]}" "${pkgs[@]}" -c "$here/src/Gate.mo" -o "$here/out/gate.wasm"
"$MOC" "${flags[@]}" "${pkgs[@]}" -c "$here/src/VerifierStub.mo" -o "$here/out/stub.wasm"
"$MOC" "${flags[@]}" "${pkgs[@]}" -c "$here/src/TableTest.mo" -o "$here/out/tabletest.wasm"
"$MOC" "${flags[@]}" "${pkgs[@]}" -c "$here/src/ClusterTest.mo" -o "$here/out/clustertest.wasm"
# For the heap's size only: a collection after every update message.
"$MOC" "${flags[@]}" --force-gc "${pkgs[@]}" -c "$here/src/Gate.mo" -o "$here/out/gate-forcegc.wasm"
if command -v wasm-opt >/dev/null; then
  for w in gate stub tabletest clustertest gate-forcegc; do
    wasm-opt -O3 --enable-bulk-memory --enable-multivalue --enable-mutable-globals --enable-sign-ext --enable-nontrapping-float-to-int \
      "$here/out/$w.wasm" -o "$here/out/$w.opt.wasm"
  done
fi
ls -la "$here/out"

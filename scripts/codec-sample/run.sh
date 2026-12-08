#!/usr/bin/env bash
# The codec check: the transaction JSON block_explorer serves (the esplora
# package's Json.tx on bitcoin-primitives' Tx.parse) against
# blockstream.info's /tx/:txid, byte for byte, for a sample of mainnet
# blocks: per block its first page of transactions, one from the middle,
# and the pages with unusual scripts (scan.py).
#
#   scripts/codec-sample/run.sh WORK [HEIGHTS]
#
# WORK: a directory outside the repository, for the fetched data (about
# 2 MB a block, cached) and the generated Motoko. HEIGHTS: comma-separated;
# by default 26 blocks from 100,000 to 978,403, through the eras of P2SH,
# segwit, taproot, inscriptions and anchors. Prints each batch's count of
# differences, and for each difference where it starts.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
mkdir -p "$1"
work="$(cd "$1" && pwd)"
heights="${2:-100000,170000,200000,227836,250000,300000,350000,400000,450000,481824,500000,550000,600000,650000,700000,709635,750000,767430,780000,800000,830000,850000,880000,900000,930000,978403}"
mkdir -p "$work/data" "$work/gen" "$work/run"
python3 -I "$here/fetch.py" "$work/data" "$heights"
rm -f "$work/gen"/Batch*.mo
python3 -I "$here/gen.py" "$work/data" "$work/gen" 250
cd "$root"
moc="$(mops toolchain bin moc)"
wasmtime="$(mops toolchain bin wasmtime)"
for b in "$work/gen"/Batch*.mo; do
  k="$(basename "$b" .mo)"
  sed "s/BATCH/$k/g" "$here/Runner.mo.in" > "$work/run/Run$k.mo"
  # A failed compile leaves an earlier run's wasm in place: remove it
  # first, and stop on the compiler's own status.
  rm -f "$work/run/$k.wasm"
  if ! "$moc" $(mops sources) -wasi-system-api -o "$work/run/$k.wasm" "$work/run/Run$k.mo" > "$work/run/$k.log" 2>&1; then
    grep -v 'warning' "$work/run/$k.log" >&2 || true
    echo "$k: compilation failed (all of it in $work/run/$k.log)" >&2
    exit 1
  fi
  "$wasmtime" "$work/run/$k.wasm"
done

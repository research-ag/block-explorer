#!/usr/bin/env python3
"""UtxoPages against a reference map (src/TableTest.mo) on a PocketIC server:
random operations, then the cases of full groups (`scenarios`).

  python3 table_test.py URL [random|scenarios]

PocketIC's memory grows with every page a message writes: on a server with
little memory, run the two parts on fresh servers, one at a time.
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "page-cost"))
import pic  # noqa: E402

parts = sys.argv[2:] or ["random", "scenarios"]
if len(sys.argv) < 2 or any(m not in ("random", "scenarios") for m in parts):
    sys.exit("usage: table_test.py URL [random|scenarios]")

OUT = os.path.join(HERE, "..", "out")
# wasm-opt's build if there is one (build.sh makes it when wasm-opt is on the PATH).
WASM = next((w for w in (os.path.join(OUT, "tabletest.opt.wasm"), os.path.join(OUT, "tabletest.wasm")) if os.path.exists(w)), None)
if WASM is None:
    sys.exit("no out/tabletest.wasm: run build.sh first")
failed = 0
p = pic.PocketIC(url=sys.argv[1])
try:
    c = p.create_canister()
    p.install(c, open(WASM, "rb").read())
    for seed, ops, buckets in [] if "random" not in parts else [(1, 3000, 1), (2, 4000, 2), (3, 8000, 8), (4, 20000, 64), (5, 5000, 4), (6, 12000, 32)]:
        try:
            (r,) = pic.decode(p.update(c, "run", pic.encode(["nat64", "nat", "nat"], [seed, ops, buckets])))
        except pic.Rejected as e:
            r = "FAILED: " + e.message
            failed += 1
        print("seed %d, %d ops, %d buckets: %s" % (seed, ops, buckets, r), flush=True)
    for seed in [] if "scenarios" not in parts else [1, 2, 3]:
        try:
            (r,) = pic.decode(p.update(c, "scenarios", pic.encode(["nat64"], [seed])))
        except pic.Rejected as e:
            r = "FAILED: " + e.message
            failed += 1
        print("scenarios, seed %d: %s" % (seed, r), flush=True)
finally:
    p.close()
sys.exit(1 if failed else 0)

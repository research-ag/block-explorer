#!/usr/bin/env python3
"""UtxoPages against a reference map (src/TableTest.mo) on a PocketIC server.

  python3 table_test.py URL
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "page-cost"))
import pic  # noqa: E402

p = pic.PocketIC(url=sys.argv[1])
try:
    c = p.create_canister()
    p.install(c, open(os.path.join(HERE, "..", "out", "tabletest.opt.wasm"), "rb").read())
    for seed, ops, buckets in [(1, 3000, 1), (2, 4000, 2), (3, 8000, 8), (4, 20000, 64), (5, 5000, 4), (6, 12000, 32)]:
        try:
            (r,) = pic.decode(p.update(c, "run", pic.encode(["nat64", "nat", "nat"], [seed, ops, buckets])))
        except pic.Rejected as e:
            r = "FAILED: " + e.message
        print("seed %d, %d ops, %d buckets: %s" % (seed, ops, buckets, r), flush=True)
finally:
    p.close()

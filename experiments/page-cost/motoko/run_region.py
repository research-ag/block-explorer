#!/usr/bin/env python3
"""Runs RegionBench.mo, built for wasm32 and wasm64, on a PocketIC server.

  python3 run_region.py URL WASM32 WASM64

Prints the median instructions per access, net of the LCG baseline, for
k = 1, 10 and 100 accesses in one message.
"""
import os, statistics, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import pic  # noqa: E402

KINDS = {1: "loadNat64, random page", 2: "storeNat64, random page", 3: "loadBlob 32 B, random page",
         4: "storeBlob 32 B, random page", 5: "loadNat64, one page", 6: "loadBlob 32 B, one page",
         7: "probe: loadBlob 32 B + 4 byte compares, random page"}
KS = [1, 10, 100]
REPS = 7


def op(p, c, kind, k, seed):
    (v,) = pic.decode(p.update(c, "op", pic.encode(["nat", "nat", "nat64"], [kind, k, seed])))
    return v


def main(url, w32, w64):
    res = {}
    for name, path in (("wasm32", w32), ("wasm64", w64)):
        p = pic.PocketIC(url=url)
        try:
            c = p.create_canister()
            p.install(c, open(path, "rb").read())
            p.update(c, "setup", pic.encode([], []))
            r = {}
            for k in KS:
                base = statistics.median(op(p, c, 0, k, 1000 + s) for s in range(REPS))
                for kind in KINDS:
                    v = statistics.median(op(p, c, kind, k, 1000 + s) for s in range(REPS))
                    r[(kind, k)] = (v - base) / k
            res[name] = r
        finally:
            p.close()
    print("%-52s" % "instructions per access (net of the LCG)" + "".join("%12s" % ("%s k=%d" % (n[4:], k)) for n in res for k in KS))
    for kind, label in KINDS.items():
        print("%-52s" % label + "".join("%12.0f" % res[n][(kind, k)] for n in res for k in KS))


if __name__ == "__main__":
    main(*sys.argv[1:4])

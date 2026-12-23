#!/usr/bin/env python3
"""Runs HashBench.mo, built for wasm32 and wasm64, on a PocketIC server.

  python3 run_hash.py URL WASM32 WASM64
"""
import os, statistics, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import pic  # noqa: E402


def call(p, c, m, types=(), vals=()):
    out = pic.decode(p.update(c, m, pic.encode(list(types), list(vals))))
    return out[0] if out else None


def main(url, w32, w64):
    rows = {}
    for name, path in (("wasm32", w32), ("wasm64", w64)):
        p = pic.PocketIC(url=url)
        try:
            c = p.create_canister()
            p.install(c, open(path, "rb").read())
            r = {}
            for n in (600, 65536):
                call(p, c, "setup", ["nat"], [n])
                r["sha256d %d B, per byte" % n] = statistics.median(call(p, c, "sha256d") for _ in range(5)) / n
            r["siphash-1-3, 36 B, each"] = statistics.median(call(p, c, "siphash", ["nat"], [1000]) for _ in range(5)) / 1000
            rows[name] = r
        finally:
            p.close()
    print("%-28s%12s%12s%8s" % ("instructions", "wasm32", "wasm64", "ratio"))
    for k in rows["wasm32"]:
        a, b = rows["wasm32"][k], rows["wasm64"][k]
        print("%-28s%12.1f%12.1f%8.2f" % (k, a, b, b / a))


if __name__ == "__main__":
    main(*sys.argv[1:4])

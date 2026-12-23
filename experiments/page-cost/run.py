#!/usr/bin/env python3
"""Measures the page-cost canisters on a PocketIC server.

  python3 run.py URL [out.json]

For each of page32.wasm and page64.wasm: a fresh canister, `setup`, then
every method at n = 0, 1, 10, 100 and 1000 pages:
- instructions: the method's own reply (performance counter around the loop);
- cycles: the balance drop over CALLS ingress calls, per call.
Queries (`q_*`) give instructions only.
"""
import json, os, statistics, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import pic  # noqa: E402

NS = [0, 1, 10, 100, 1000]
UPDATES = ["loop", "heap_read", "heap_write", "heap_read_fresh",
           "stable_read", "stable_write", "stable_read_fresh"]
QUERIES = ["q_loop", "q_heap_read", "q_heap_read_fresh", "q_stable_read", "q_stable_read_fresh"]
CALLS = 5


def arg(n):
    return pic.encode(["nat32"], [n])


def run(url):
    out = {}
    for bits in (32, 64):
        p = pic.PocketIC(url=url)
        try:
            c = p.create_canister()
            p.install(c, open(os.path.join(HERE, "page%d.wasm" % bits), "rb").read())
            (setup,) = pic.decode(p.update(c, "setup", pic.encode([], [])))
            res = {"setup": setup, "update": {}, "query": {}}
            for m in UPDATES:
                res["update"][m] = {}
                for n in NS:
                    ins, cyc = [], []
                    for _ in range(CALLS):
                        b0 = p.cycles(c)
                        (i,) = pic.decode(p.update(c, m, arg(n)))
                        b1 = p.cycles(c)
                        ins.append(i)
                        cyc.append(b0 - b1)
                    res["update"][m][n] = {"instructions": statistics.median(ins),
                                           "cycles": statistics.median(cyc),
                                           "all": ins, "all_cycles": cyc}
            for m in QUERIES:
                res["query"][m] = {}
                for n in NS:
                    ins = [pic.decode(p.query(c, m, arg(n)))[0] for _ in range(3)]
                    res["query"][m][n] = {"instructions": statistics.median(ins), "all": ins}
            out["wasm%d" % bits] = res
        finally:
            p.close()
    return out


def table(out):
    lines = []
    for kind in ("update", "query"):
        for bits in ("wasm32", "wasm64"):
            r = out[bits][kind]
            lines.append("%s %s: instructions (and cycles per call for updates)" % (bits, kind))
            lines.append("  %-18s" % "method" + "".join("%22s" % ("n=%d" % n) for n in NS))
            for m, row in r.items():
                cells = []
                for n in NS:
                    x = row[str(n)] if str(n) in row else row[n]
                    s = "%d" % x["instructions"]
                    if "cycles" in x:
                        s += " / %d" % x["cycles"]
                    cells.append("%22s" % s)
                lines.append("  %-18s" % m + "".join(cells))
    return "\n".join(lines)


if __name__ == "__main__":
    url = sys.argv[1]
    dest = sys.argv[2] if len(sys.argv) > 2 else os.path.join(HERE, "results-pocketic.json")
    out = run(url)
    json.dump(out, open(dest, "w"), indent=1)
    print(table(json.load(open(dest))))

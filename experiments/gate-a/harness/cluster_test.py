#!/usr/bin/env python3
"""Core's cluster limits, and the parent its child pays for, in Gate's
mempool (src/ClusterTest.mo) on a PocketIC server: the named cases, random
transactions against the limits worked out from the definition, random
batches of such pairs, and what chains cost.

  python3 cluster_test.py URL [SEEDS]

SEEDS: how many random seeds of each, from 1 on (10).
"""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "page-cost"))
import pic  # noqa: E402

OUT = os.path.join(HERE, "..", "out")
# wasm-opt's build if there is one (build.sh makes it when wasm-opt is on the PATH).
WASM = next(w for w in (os.path.join(OUT, "clustertest.opt.wasm"), os.path.join(OUT, "clustertest.wasm")) if os.path.exists(w))
URL = sys.argv[1]
SEEDS = int(sys.argv[2]) if len(sys.argv) > 2 else 10
# Of 10 seeds, at least this many admitted, over the cluster limit, over the
# family's 100, and evicted: else they don't try the limits. (Seeds 1 to 10
# give 2,014, 58, 31 and 1,141.)
LEAST = {0: 1500, 1: 50, 2: 15, 5: 400}

failed = 0


def fresh(do):
    """`do(p, c)` on an instance and a canister of its own, closed after it:
    a heap never shrinks, and each canister keeps a process."""
    p = pic.PocketIC(url=URL)
    try:
        c = p.create_canister()
        p.install(c, open(WASM, "rb").read())
        return do(p, c)
    finally:
        p.close()


def call(what, *args, whole=False):
    global failed

    def do(p, c):
        r = pic.decode(p.update(c, *args))
        return r, pic.decode(p.query(c, "memory", pic.encode([], [])))

    try:
        r, (size, allocated) = fresh(do)
        print("%s: ok%s (%d MB of memory, %d MB allocated)" % (what, " %s" % (r if whole else r[0],) if r else "", size, allocated), flush=True)
        return r if whole else r[0] if r else None
    except pic.Rejected as e:
        failed += 1
        print("%s: FAILED: %s" % (what, e.message), flush=True)


(names,) = fresh(lambda p, c: pic.decode(p.query(c, "tests", pic.encode([], []))))
assert len(names) >= 30, names
for name in names:
    call(name, "run", pic.encode(["text"], [name]))
tally = [0] * 7
for seed in range(1, SEEDS + 1):
    t = call("random, seed %d" % seed, "random", pic.encode(["nat"], [seed]))
    tally = [a + b for a, b in zip(tally, t or [0] * 7)]
print("random, in all: %d admitted, %d over the cluster limit, %d over a family's 100, %d refused otherwise, %d left, %d evicted, %d ended early" % tuple(tally), flush=True)
for k, n in LEAST.items():
    if tally[k] * 10 < n * SEEDS:
        failed += 1
        print("FAILED: too few of tally %d" % k)
both = [0, 0]
for seed in range(1, SEEDS + 1):
    t = call("random pairs, seed %d" % seed, "randomPairs", pic.encode(["nat"], [seed]), whole=True)
    both = [a + b for a, b in zip(both, t or (0, 0))]
print("random pairs, in all: %d that could come in, %d that couldn't" % tuple(both), flush=True)
if min(both) < 10 * SEEDS:
    failed += 1
    print("FAILED: too few of them")
groups = [0] * 4
for seed in range(1, SEEDS + 1):
    t = call("random pairs among conflicts, seed %d" % seed, "randomGroups", pic.encode(["nat"], [seed]), whole=True)
    groups = [a + b for a, b in zip(groups, t or [0] * 4)]
print("random pairs among conflicts, in all: %d in, %d of them in others' place, %d refused, %d of them not by the first look" % tuple(groups), flush=True)
if min(groups[:3]) < SEEDS:
    failed += 1
    print("FAILED: too few of them")
for n in (24, 63):
    call("a chain of %d in one batch, then 8 fee bumps of its last" % n, "cost", pic.encode(["nat"], [n]))
# A batch full of pairs: what a transaction of it takes doesn't grow with
# the batch, and stays far below the estimate, which holds the batch to what
# the callback may spend.
each = []
for n, same in ((50, True), (500, True), (500, False)):
    t = call("%d parents that their children pay for, in one batch, over %s set" % (n, "the same" if same else "another"),
             "costPairs", pic.encode(["nat", "bool"], [n, same]))
    if t:
        a, e = t[pic.field_hash("admit")] / 2 / n, t[pic.field_hash("estimate")] / 2 / n
        print("  a transaction: %.3fM to admit, estimated at %.3fM for all" % (a / 1e6, e / 1e6), flush=True)
        each.append(a)
        if a > 1.5 * each[0] or 4 * a > e:
            failed += 1
            print("FAILED: too much")
print("%d failed" % failed if failed else "ok, all passed")
sys.exit(1 if failed else 0)

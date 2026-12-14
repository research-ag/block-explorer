"""Page charges by structure: two replays of the same data, one on Linux
PocketIC and one on macOS PocketIC, with Gate.mo's profiler (Prof.mo).

    python3 pages.py linux.json mac.json

Both count every instruction alike but a page charge: Linux charges 80K
instructions the first time a message touches a 64 KiB chunk and 80K more
the first time it writes one, as mainnet does; macOS charges exactly a
quarter of that (see the README). So, for each bucket of the profiler:

    page charges (Linux) = 4/3 x (Linux - macOS)
    the rest (compute)   = Linux - page charges

A "chunk" below is 80K of page charges: one chunk read, or half of one
written. The Region columns are the profiler's own count of Region pages
touched and written, the charge model, which the Region buckets' measured
charges match on Linux PocketIC 16.1.0.
"""
import json
import sys

NAMES = ["other", "profiler", "parse", "table", "table pages", "arena pages", "undo pages", "header pages",
         "records", "record pages", "mempool logic", "hi: txs", "hi: spentBy", "hi: spentOuts", "hi: byScript",
         "hi: journaled", "hi: gone etc.", "ranking", "orders", "settle", "address maps", "dirty/regroup"]
REGION = {4, 5, 6, 7, 9}
CHUNK = 80_000


def sub(a, b):
    return {k: [x - y for x, y in zip(a[k], b[k])] for k in a}


def add(a, b):
    return {k: [x + y for x, y in zip(a[k], b[k])] for k in a}


def zero():
    return {k: [0] * len(NAMES) for k in ("acc", "touched", "dirtied")}


def mempool_sums(run):
    """first + callback over every push (the blocks' and the live mempool's)."""
    end = run["pushes"][-1]["prof"]
    start = run["prof_start"]
    return add(sub(end["first"], start["first"]), sub(end["callback"], start["callback"]))


def block_sums(run):
    """Per block: its push_block message."""
    out, prev = [], run["prof_start"]["block"]
    for b in run["blocks"]:
        cur = b["prof"]["block"]
        out.append(sub(cur, prev))
        prev = cur
    return out


def check(L, M):
    bad = []
    for x, y in zip(L["blocks"], M["blocks"]):
        for k in ("digest", "mempool_removed", "heap", "groups", "mempool_txs", "inputs", "outputs"):
            if x.get(k) != y.get(k):
                bad.append("block %d: %s %r vs %r" % (x["height"], k, x.get(k), y.get(k)))
    for x, y in zip(L["pushes"], M["pushes"]):
        if x["counts"] != y["counts"]:
            bad.append("%s: %r vs %r" % (x["label"], x["counts"], y["counts"]))
        for k in ("heap", "allocated", "mempool_txs"):
            if x["end"][k] != y["end"][k]:
                bad.append("%s: %s %r vs %r" % (x["label"], k, x["end"][k], y["end"][k]))
    if L.get("parts") != M.get("parts"):
        bad.append("the batches differ")
    if L.get("final_digest") != M.get("final_digest"):
        bad.append("final digest differs")
    return bad


GC = ("gc_first", "gc_callback", "gc_block", "gc_other")


def gc_window(run):
    """The collector's instructions from the first push to the end of the
    live mempool's."""
    return sum(run["after_mempool"][k] for k in GC) - sum(run["pushes"][0]["start"][k] for k in GC)


def rows(Ls, Ms, per):
    """(name, Linux instr, page charges, chunks, compute, touched, dirtied), each divided by `per`."""
    out = []
    for i, name in enumerate(NAMES):
        lin, mac = Ls["acc"][i], Ms["acc"][i]
        charges = 4 * (lin - mac) / 3
        out.append((name, lin / per, charges / per, charges / CHUNK / per, (lin - charges) / per,
                    Ls["touched"][i] / per, Ls["dirtied"][i] / per))
    return out


def table(title, rs, unit):
    print("\n" + title)
    print("%-15s %12s %12s %8s %12s %9s %9s" % ("bucket", "instr", "pages", "chunks", "compute", "R touch", "R dirty"))
    tot = [0] * 6
    for r in sorted(rs, key=lambda r: -r[2]):
        if r[1] == 0 and r[5] == 0:
            continue
        print("%-15s %12s %12s %8.1f %12s %9.1f %9.1f" % (r[0], unit(r[1]), unit(r[2]), r[3], unit(r[4]), r[5], r[6]))
        for j in range(6):
            tot[j] += r[j + 1]
    print("%-15s %12s %12s %8.1f %12s %9.1f %9.1f" % ("total", unit(tot[0]), unit(tot[1]), tot[2], unit(tot[3]), tot[4], tot[5]))
    heap = sum(r[2] for r in rs if NAMES.index(r[0]) not in REGION)
    reg = sum(r[2] for r in rs if NAMES.index(r[0]) in REGION)
    print("page charges: heap buckets %s, Region buckets %s; Region model (80K a page touched, 80K more written) %s"
          % (unit(heap), unit(reg), unit(CHUNK * (tot[4] + tot[5]))))


def whole(L, M):
    """Page charges of whole messages, from the canister's own counters
    (the profiler on or off)."""
    def w(run):
        s0, s1 = run["pushes"][0]["start"], run["after_mempool"]
        return (s1["first_instructions"] + s1["callback_instructions"] - s0["first_instructions"] - s0["callback_instructions"],
                sum(b["instructions"] for b in run["blocks"]), gc_window(run), s1["admitted"] - s0["admitted"])
    (pl, bl, gl, adm), (pm, bm, gm, _) = w(L), w(M)
    n = len(L["blocks"])
    print("whole messages: per admitted tx %.0fK, page charges %.0fK (%.1f chunks); per block %.3fG, page charges %.3fG "
          "(%.0f chunks); GC %.2fG, page charges %.2fG"
          % (pl / adm / 1e3, 4 * (pl - pm) / 3 / adm / 1e3, 4 * (pl - pm) / 3 / adm / CHUNK, bl / n / 1e9,
             4 * (bl - bm) / 3 / n / 1e9, 4 * (bl - bm) / 3 / n / CHUNK, gl / 1e9, 4 * (gl - gm) / 3 / 1e9))


def main():
    L = json.load(open(sys.argv[1]))
    M = json.load(open(sys.argv[2]))
    bad = check(L, M)
    print("runs identical apart from instructions:", "yes" if not bad else "NO")
    for b in bad[:20]:
        print("  " + b)
    whole(L, M)
    if not L["pushes"][-1].get("prof") or not any(L["pushes"][-1]["prof"]["first"]["acc"]):
        return

    admitted = sum(p["counts"]["admitted"] for p in L["pushes"])
    mL, mM = mempool_sums(L), mempool_sums(M)
    table("Per admitted transaction (%d admitted), first message and callback" % admitted,
          rows(mL, mM, admitted), lambda x: "%.0fK" % (x / 1e3))
    gcL, gcM = gc_window(L), gc_window(M)
    if gcL == 0:
        print("\nGC: not read with the profiler on (see the runs without it)")
    else:
        print("\nGC, %d blocks and their pushes and the live mempool's: %.2fG, of it page charges %.2fG (%.0f chunks); "
              "per admitted tx %.0fK, of it page charges %.0fK"
              % (len(L["blocks"]), gcL / 1e9, 4 * (gcL - gcM) / 3 / 1e9, 4 * (gcL - gcM) / 3 / CHUNK,
                 gcL / admitted / 1e3, 4 * (gcL - gcM) / 3 / admitted / 1e3))

    bL, bM = block_sums(L), block_sums(M)
    n = len(bL)
    sL, sM = zero(), zero()
    for x, y in zip(bL, bM):
        sL, sM = add(sL, x), add(sM, y)
    table("Per block, mean of %d (push_block)" % n, rows(sL, sM, n), lambda x: "%.3fG" % (x / 1e9))

    uL = sub(L["undo"]["prof"]["undo"], L["pushes"][-1]["prof"]["undo"])
    uM = sub(M["undo"]["prof"]["undo"], M["pushes"][-1]["prof"]["undo"])
    table("The undo of block %d (undo_block)" % L["blocks"][-1]["height"], rows(uL, uM, 1), lambda x: "%.3fG" % (x / 1e9))

    print("\nPer block: page charges by group (G)")
    groups = {"table pages": [4, 5], "undo+headers": [6, 7], "records": [8, 9], "parse": [2], "table (heap)": [3],
              "mempool": [10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21], "other": [0, 1]}
    print("%-8s " % "height" + " ".join("%12s" % g for g in groups) + " %10s %10s" % ("all", "instr"))
    for b, x, y in zip(L["blocks"], bL, bM):
        cells = []
        for g, idx in groups.items():
            cells.append("%12.3f" % (sum(4 * (x["acc"][i] - y["acc"][i]) / 3 for i in idx) / 1e9))
        allc = sum(4 * (x["acc"][i] - y["acc"][i]) / 3 for i in range(len(NAMES))) / 1e9
        print("%-8d " % b["height"] + " ".join(cells) + " %10.3f %10.3f" % (allc, sum(x["acc"]) / 1e9))


if __name__ == "__main__":
    main()

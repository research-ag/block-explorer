#!/usr/bin/env python3
"""Gate A's figures from a replay's OUT.json (replay.py), against the go
criteria of docs/mempool-canister-plan.md.

  python3 report.py OUT.json [--json]

wasm32 runs at 1 cycle an instruction on a 13-node subnet, so
"execution" is instructions: the message's own and its garbage
collection's. The cycles columns are what PocketIC took from the
canister's balance, fees included.
"""
import json, statistics, sys

CAP = 100_000_000  # Mempool.CAP_BYTES


def mempool_part(d, pushes):
    calls = [c for c in d["calls"] if c["label"] in {p["label"] for p in pushes} and "txs" in c and not c.get("split")]
    split_cycles = sum(c["cycles"] for c in d["calls"] if c["label"] in {p["label"] for p in pushes} and c.get("split"))
    r = {"calls": len(calls), "txs": sum(c["txs"] for c in calls), "admitted": sum(c["admitted"] for c in calls),
         "first": sum(c["first"] for c in calls), "callback": sum(c["callback"] for c in calls),
         "gc": sum((p["end"]["gc_first"] + p["end"]["gc_callback"]) - (p["start"]["gc_first"] + p["start"]["gc_callback"]) for p in pushes),
         # The collections the settling noops ran: the pushes' garbage.
         "cycles": sum(c["cycles"] for c in calls) + split_cycles + sum(p["end"].get("gc_noops", 0) for p in pushes),
         "bytes": sum(c["bytes"] for c in calls),
         "rejected": {}}
    for p in pushes:
        for k, v in p["reasons"].items():
            r["rejected"][k] = r["rejected"].get(k, 0) + v
    r["per_call"] = [(c["first"] + c["callback"]) / c["admitted"] for c in calls if c["admitted"] >= 10]
    return r


def show(name, r):
    a = max(1, r["admitted"])
    print("%s: %d calls, %d txs, %d admitted, %d B a tx; rejected %r"
          % (name, r["calls"], r["txs"], r["admitted"], r["bytes"] // max(1, r["txs"]), r["rejected"]))
    ex = (r["first"] + r["callback"] + r["gc"]) / a
    print("  per admitted tx: first %.2fM + callback %.2fM + GC %.2fM = execution %.2fM instructions (criterion 1: <= 4.5M)"
          % (r["first"] / a / 1e6, r["callback"] / a / 1e6, r["gc"] / a / 1e6, ex / 1e6))
    # The collection runs inside the message: its cycles are in the balance's
    # drop; the settling noops' collections are added.
    print("  per admitted tx at the canister, all-in but the verifier: %.2fM cycles" % (r["cycles"] / a / 1e6))
    if len(r["per_call"]) >= 10:
        q = statistics.quantiles(r["per_call"], n=10)
        print("  per call (>= 10 admitted), instructions a tx without GC: median %.2fM, p10 %.2fM, p90 %.2fM"
              % (statistics.median(r["per_call"]) / 1e6, q[0] / 1e6, q[-1] / 1e6))
    return ex


def main(path):
    if not json.load(open(path)).get("complete"):
        print("NOTE: the run didn't finish: the figures below are partial")
    d = json.load(open(path))
    print("blocks %d..%d, %s buckets, %s groups a filled page, batches of %s"
          % (d["first"], d["last"], d["args"]["buckets"], d["args"]["per"], d["args"]["batch"]))
    if "filled_pages" in d:
        print("synthetic fill: %d pages (%.2f GB); after it: %d groups, %d overflow pages"
              % (d["filled_pages"], d["filled_pages"] * 65536 / 1e9, d["after_fill"]["groups"], d["after_fill"]["overflow_pages"]))
    print("block transactions dropped as nonstandard: %s" % d.get("nonstandard_dropped"))
    pushes = d.get("pushes", [])
    print()
    blocks_part = mempool_part(d, [p for p in pushes if p["label"] != "mempool"])
    show("block transactions as mempool ones", blocks_part)
    live = [p for p in pushes if p["label"] == "mempool"]
    if live:
        print()
        show("the live mempool at the last block", mempool_part(d, live))
    print()
    print("all mempool pushes:")
    show("  all", mempool_part(d, pushes))
    # The heap against the mempool's bytes, settled after each push.
    pts = [(p["end"]["mempool_bytes"], p["end"]["heap"], p["end"]["memory"]) for p in pushes]
    base = d["after_fill"]
    print()
    print("heap, settled: after the fill %.1f MB; " % (base["heap"] / 1e6)
          + ", ".join("%.1f MB at %.2f MB of mempool" % (h / 1e6, b / 1e6) for b, h, _ in pts))
    big = max(pts) if pts else (0, 0, 0)
    if big[0]:
        per = (big[1] - base["heap"]) / big[0]
        print("  heap per mempool byte %.1f -> ~%.0f MB at the %d MB cap (criterion 5: <= 1 GB); wasm memory %.0f MB now"
              % (per, (base["heap"] + per * CAP) / 1e6, CAP // 10**6, big[2] / 1e6))
    if d.get("blocks"):
        print()
        print("%-8s %6s %6s %6s %8s %7s %7s %7s %7s %6s %8s %7s %5s" % (
            "block", "txs", "ins", "outs", "bytes", "instr", "parse", "table", "mpool", "GC", "cycles", "removed", "bad"))
        for r in d["blocks"]:
            print("%-8d %6d %6d %6d %8d %6.2fG %6.2fG %6.2fG %6.2fG %5.2fG %7.2fG %7d %5d" % (
                r["height"], r["txs"], r["inputs"], r["outputs"], r["bytes"], r["instructions"] / 1e9, r["parse"] / 1e9,
                r["table"] / 1e9, r["mempool"] / 1e9, r["gc"] / 1e9, r["cycles"] / 1e9, r["mempool_removed"], r.get("check_bad", -1)))
        if "mempool_by_event" in d["blocks"][0]:
            print("the mempool's share by event (#spend, #tx, #finish): "
                  + ", ".join("%d: %s" % (r["height"], "/".join("%.2f" % (x / 1e9) for x in r["mempool_by_event"])) for r in d["blocks"]))
        n = len(d["blocks"])
        # The block's cycles have the collection at its own end; the
        # later messages' collections of its garbage come on top.
        cyc = sum(r["cycles"] + r["gc"] - r.get("gc_own", 0) for r in d["blocks"]) / n
        ins = sum(r["inputs"] for r in d["blocks"]) / n
        feed = sum(1_200_000 + 2_000 * r["bytes"] for r in d["blocks"]) / n
        print("mean a block: %.2fG cycles (feed %.2fG + apply %.2fG), %.0f inputs (criterion 3: <= 5G)"
              % (cyc / 1e9, feed / 1e9, (cyc - feed) / 1e9, ins))
    if "undo" in d:
        u = d["undo"]
        print()
        # Since Gate undoes by itself, the cycles are the reorg's: the
        # header call that switched the chain and the undo together.
        cyc, what = (u["reorg_cycles"], "the reorg (header call and undo)") if "reorg_cycles" in u else (u["cycles"], "the undo call")
        print("undo of the last block: %.2fG instructions; %s %.2fG cycles; %d bad checks, groups %s; redo %.2fG, same set: %s"
              % (u["instructions"] / 1e9, what, cyc / 1e9, u["check_bad"], u["groups"], d["redo"]["instructions"] / 1e9, d["redo"]["same"]))
    if "upgrade_cycles" in d:
        print("upgrade: %.3fG cycles (criterion 5: <= 30B instructions)" % (d["upgrade_cycles"] / 1e9))
    if "bench_table" in d:
        b = d["bench_table"]
        print("table bench, a coin (%d): hash %.1fK, lookup %.1fK, spend and restore %.1fK instructions"
              % (b["n"], b["hash"] / 1e3, b["get"] / 1e3, b["spend_restore"] / 1e3))
    print("checks: coins %s bad of 300" % d.get("coin_check_bad"))


if __name__ == "__main__":
    main(sys.argv[1])

#!/usr/bin/env python3
"""The size estimates of docs/history-store-spec.md, from sample.py's two runs.

Usage:  estimate.py LOSSLESS.json PRUNED.json
Prints the raw chain by field, both compactions, the indexes, the three variants'
totals at three script-reuse rates, and the growth over the newest era.
"""
import json, sys
from collections import Counter

# Facts of 2026-12-18 (see the spec's "Method").
TXCOUNT = 1_498_746_119            # getchaintxstats at height 980,664
ON_DISK = 901_864_413_221          # getblockchaininfo size_on_disk (blk + rev files)
LIVE_GB = 83.5                     # block_explorer's live state: 165.9 GB memory less the 76.7 GiB snapshot
TRIE_NODES = 16.8e9 / 1_491_717_910  # root and internal nodes per key: the live txid trie, 2026-12-05
TXID_TRIE_LEAF = 35                # txid trie leaf: 32-byte txid + 3-byte height
CYCLES_GIB_DAY = 318_000 * 86_400  # storage on a 13-node subnet
REUSE = (0.40, 0.55, 0.65)         # share of outputs (OP_RETURN aside) whose script appeared before
G, GiB = 1e9, 2 ** 30
STRIPPED_SIZE = 2                  # bytes a transaction: its non-witness size (VARINT), pruned variants

L, P = (json.load(open(p)) for p in sys.argv[1:3])
if L["mode"] != "lossless" or P["mode"] != "pruned":
    sys.exit(f"want a lossless and a pruned run, in that order; got {L['mode']} and {P['mode']}")
for k in ("step", "off", "tip"):
    if L[k] != P[k]: sys.exit(f"the runs sampled different blocks: {k} {L[k]} vs {P[k]}")
if L["C"]["blocks"] != P["C"]["blocks"] or sorted(L["era"]) != sorted(P["era"]):
    sys.exit("the runs sampled different blocks: block counts or eras differ")
cnt = lambda d, k: Counter(d[k])
ps = lambda k: k.startswith("per_script")


def model(lC, lB, lK, pC, pK, pOT, pOTB, sc, r):
    """Bytes of every part, scaled by sc, at reuse r. Returns dicts in GB."""
    n_tx, n_in, n_out, n_ref = (lC[k] * sc for k in ("txs", "ins", "outs", "outs_ref"))
    n_spend = n_in - lC["blocks"] * sc          # inputs less one coinbase a block
    n_scripts = (1 - r) * n_ref
    full = Counter({k: v * sc for k, v in lK.items() if not ps(k)})  # a part a small sample lacks is 0
    full["headers"] = 80 * lC["blocks"] * sc
    full["input_body"] -= n_spend               # the input class goes into the sequence byte
    pr = Counter({k: v * sc for k, v in pK.items() if not ps(k)})
    pr["headers"] = 80 * pC["blocks"] * sc
    pr["input_body"] -= 65 * pC["sig_ecdsa"] * sc + n_spend   # signatures dropped; class into the sequence byte
    pr["out_inline"] -= pOTB["op_return"] * sc  # OP_RETURN: its data goes, its type byte and length stay
    pr["stripped_size"] = STRIPPED_SIZE * n_tx
    table_full = (1 - r) * (lK["per_script_out"] + lK["per_script_in"]) * sc
    table_pr = (1 - r) * (pK["per_script_out"] + pK["per_script_in"]) * sc
    idx = {
        "tx -> offset (5 B)": 5 * n_tx,
        "script -> record offset (5 B)": 5 * n_scripts,
        "tx -> first output (5 B)": 5 * n_tx,
        "output -> spending tx (5 B)": 5 * n_out,
        "history: outputs, spends, heads (5 B each)": 5 * (n_ref + n_spend + n_scripts),
        "blocks: hash -> height, first tx": 120 * lC["blocks"] * sc,
    }
    hashmap, trie = 6 * n_scripts, TRIE_NODES * n_scripts
    txids = 38 * n_tx                            # standalone: txids 32 B + txid -> tx 6 B
    gb = lambda d: {k: v / G for k, v in d.items()}
    return {"full": gb(full), "pruned": gb(pr), "table_full": table_full / G, "table_pr": table_pr / G,
            "idx": gb(idx), "hashmap": hashmap / G, "trie": trie / G, "txids": txids / G,
            "txid_trie": (TXID_TRIE_LEAF + TRIE_NODES) * n_tx / G, "n": (n_tx, n_in, n_out, n_ref, n_scripts)}


def variants(m):
    common = sum(m["idx"].values())
    data_pr = sum(m["pruned"].values()) + m["table_pr"]
    data_full = sum(m["full"].values()) + m["table_full"]
    return {"1. pruned": data_pr + common + m["hashmap"],
            "2. pruned, address trie instead of hash map": data_pr + common + m["trie"],
            "3. lossless, trie and hash map": data_full + common + m["trie"] + m["hashmap"]}


lC, lB, lK = cnt(L, "C"), cnt(L, "B"), cnt(L, "K")
pC, pK, pOT, pOTB = cnt(P, "C"), cnt(P, "K"), cnt(P, "OT"), cnt(P, "OTB")
sc = (L["tip"] + 1) / lC["blocks"]
m = model(lC, lB, lK, pC, pK, pOT, pOTB, sc, 0.55)
n_tx, n_in, n_out, n_ref, _ = m["n"]
g = lambda x: x * sc / G

print(f"## Sample\n{lC['blocks']} blocks of {L['tip'] + 1} (every {L['step']}th from {L['off']}), scale {sc:.2f}")
print(f"transactions {n_tx/1e9:.3f}B (node: {TXCOUNT/1e9:.3f}B, {n_tx/TXCOUNT-1:+.1%}), inputs {n_in/1e9:.3f}B, outputs {n_out/1e9:.3f}B, with a script number {n_ref/1e9:.3f}B")
print(f"\n## Raw chain: {g(lB['block_total']):.1f} GB (blk + rev on disk {ON_DISK/G:.1f} GB)")
for k in ("prevout", "sequence", "scriptsig_len", "scriptsig", "witness", "marker_flag", "value", "spk_len", "spk", "version", "counts", "locktime", "header"):
    print(f"  {k:14s} {g(lB[k]):6.1f} GB {lB[k]/lB['block_total']:6.1%}")
print(f"  ECDSA signatures {lC['sig_ecdsa']*sc/1e9:.2f}B ({g(lB['sig_ecdsa_raw']):.1f} GB raw); in scriptSigs {pC['sig_ecdsa']*sc/1e9:.2f}B")
zr = f"{lB['insc_z_out']/lB['insc_z_in']:.0%}" if lB["insc_z_in"] else "n/a (no compression sample)"
print(f"  inscriptions {lC['insc']*sc/1e6:.0f}M reveals, {g(lB['insc_tapscript']):.1f} GB of tapscripts, zlib to {zr}")
print("\n## Input classes (lossless run): count, raw scriptSig + witness")
for k, v in sorted(L["CLS"].items(), key=lambda kv: -L["CLSB"].get(kv[0], 0)):
    print(f"  {k:17s} {v*sc/1e6:6.0f}M {g(L['CLSB'].get(k, 0)):6.1f} GB")
print("## Output types: count, raw script bytes")
for k, v in sorted(L["OT"].items(), key=lambda kv: -kv[1]):
    print(f"  {k:10s} {v*sc/1e6:6.0f}M {g(L['OTB'][k]):6.1f} GB")
print("\n## Compacted, without the script table (GB): lossless | pruned")
for k in sorted(set(m["full"]) | set(m["pruned"]), key=lambda k: -m["full"].get(k, 0)):
    print(f"  {k:18s} {m['full'].get(k, 0):6.1f} | {m['pruned'].get(k, 0):6.1f}")
print(f"  {'sum':18s} {sum(m['full'].values()):6.1f} | {sum(m['pruned'].values()):6.1f}")
print(f"script table before dedup: records {g(lK['per_script_out']):.1f}; revealed data lossless {g(lK['per_script_in']):.1f}, pruned {g(pK['per_script_in']):.1f}")
print("pruned input classes: count, body GB, per-script GB before dedup")
for k, v in sorted(P["CLS"].items(), key=lambda kv: -P["KC"].get(kv[0], 0)):
    print(f"  {k:15s} {v*sc/1e6:6.0f}M {g(P['KC'].get(k, 0)):6.1f} {g(P['KS'].get(k, 0)):6.1f}")

for r in REUSE:
    m = model(lC, lB, lK, pC, pK, pOT, pOTB, sc, r)
    print(f"\n## Reuse {r:.2f}: {m['n'][4]/1e9:.2f}B distinct scripts; tables lossless {m['table_full']:.1f}, pruned {m['table_pr']:.1f}; "
          f"hash map {m['hashmap']:.1f}, trie {m['trie']:.1f}; standalone txids {m['txids']:.1f}")
    for k, v in m["idx"].items(): print(f"    {k:44s} {v:6.1f} GB")
    for name, add in variants(m).items():
        std, live = add + m["txids"], LIVE_GB + add
        print(f"  {name:45s} standalone {std:6.1f} GB ({std*G/GiB:4.0f} GiB) | added {add:6.1f} GB | "
              f"block_explorer {live:6.1f} GB ({live*G/GiB:4.0f} GiB), {live*G/GiB*CYCLES_GIB_DAY/1e12:4.1f}T/day")

newest = max(L["era"], key=int)
le, pe = L["era"][newest], P["era"][newest]
blocks = le["C"]["blocks"] * L["step"]
year = 144 * 365 / blocks
m = model(cnt(le, "C"), cnt(le, "B"), cnt(le, "K"), cnt(pe, "C"), cnt(pe, "K"), cnt(pe, "OT"), cnt(pe, "OTB"), L["step"] * year, 0.55)
print(f"\n## Growth a year, from heights {newest}+ ({blocks} blocks), reuse 0.55")
print(f"  raw {le['B']['block_total']*L['step']*year/G:.1f} GB, transactions {m['n'][0]/1e6:.0f}M, txid trie {m['txid_trie']:.1f} GB")
for name, add in variants(m).items():
    print(f"  {name:45s} +{add:5.1f} GB added, +{add + m['txid_trie']:5.1f} GB with the txid trie")
for e in sorted(L["era"], key=int):
    print(f"  era {int(e):>7,}: raw {L['era'][e]['B']['block_total']*L['step']/G:6.1f} GB, transactions {L['era'][e]['C']['txs']*L['step']/1e6:5.0f}M")

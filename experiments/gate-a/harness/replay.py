#!/usr/bin/env python3
"""Gate A's replay on a PocketIC server (Linux PocketIC: chain-pic).

  python3 replay.py URL BLOCKS.json MEMPOOL.json OUT.json [options]

BLOCKS.json and MEMPOOL.json come from capture.py (`blocks H N`, and
`mempool N` taken at the blocks' last height). The replay:

1. installs the verifier stub and the Gate canister (B buckets);
2. sets the tip to H-1;
3. fills every bucket the replay will touch with made-up groups (`--per`
   a page, the full table's mean), so each page it reads or writes is as
   full as in the real set;
4. adds the real coins: the blocks' prevouts made before H, and the
   mempool's;
5. per block: pushes its transactions (not its coinbase, nor any that
   bitcoind's mempool couldn't have held: dust outputs, which miners took
   straight into these blocks, and their descendants) as mempool
   transactions at the tip before it, in block order, `--batch` a call;
6. then applies the block (stripped of witnesses, as the feed sends it),
   which takes them out of the mempool;
7. pushes the mempool captured at the last block;
8. checks lookups, spends and creations against the data, undoes the
   last block and applies it again, and upgrades the canister.

Gate takes a block only under a header it verified (HeaderChain.mo), and
undoes blocks by itself when another branch's headers are heavier. So the
blocks go under made-up headers at regtest's difficulty (easychain.py), on
a made-up seed with the real times, and `--wasm` is an easy build
(gate-easy, the default): the undos come from mined branches.

With `--old-wasm W` steps 1-7 run on W (the live build, say), which is
then upgraded to `--wasm` before step 8: the upgrade must keep the set's
counters and coins, and step 8's undos and redos run on the pages W wrote.
A W without headers gets its window's seed after the upgrade.

It measures each call's cycles (the canister's balance, PocketIC prices a
13-node subnet) and the canister's own counters (instructions by part,
the garbage collector's, heap), and writes them to OUT.json.
"""
import argparse, hashlib, json, os, random, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "page-cost"))
import pic  # noqa: E402

sys.path.insert(0, HERE)
import easychain  # noqa: E402


def built(name):
    """build.sh's wasm `name`: the optimized one if there is one (it makes
    them when wasm-opt is on the PATH), else the plain one."""
    opt = os.path.join(HERE, "..", "out", name + ".opt.wasm")
    return opt if os.path.exists(opt) else os.path.join(HERE, "..", "out", name + ".wasm")


GATE = built("gate")
GATE_EASY = built("gate-easy")
STUB = built("stub")

# ---------------------------------------------------------------------------
# Transactions and blocks.
# ---------------------------------------------------------------------------


def dsha(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def varint(b, i):
    x = b[i]
    if x < 0xFD:
        return x, i + 1
    n = {0xFD: 2, 0xFE: 4, 0xFF: 8}[x]
    return int.from_bytes(b[i + 1:i + 1 + n], "little"), i + 1 + n


class Tx:
    def __init__(self, b, i=0):
        start = i
        ver = b[i:i + 4]
        i += 4
        segwit = b[i] == 0 and b[i + 1] == 1
        if segwit:
            i += 2
        s0 = i
        n, i = varint(b, i)
        self.inputs = []  # (prev txid, vout, sequence)
        for _ in range(n):
            prev, vout = b[i:i + 32], int.from_bytes(b[i + 32:i + 36], "little")
            i += 36
            l, i = varint(b, i)
            i += l
            self.inputs.append((prev, vout, int.from_bytes(b[i:i + 4], "little")))
            i += 4
        n, i = varint(b, i)
        self.outputs = []  # (value, script)
        for _ in range(n):
            v = int.from_bytes(b[i:i + 8], "little")
            l, i = varint(b, i + 8)
            self.outputs.append((v, b[i:i + l]))
            i += l
        s1 = i
        if segwit:
            for _ in self.inputs:
                k, i = varint(b, i)
                for _ in range(k):
                    l, i = varint(b, i)
                    i += l
        lock = b[i:i + 4]
        i += 4
        self.raw = b[start:i]
        self.stripped = ver + b[s0:s1] + lock
        self.txid = dsha(self.stripped)
        self.end = i


def parse_block(raw):
    n, i = varint(raw, 80)
    txs = []
    for _ in range(n):
        t = Tx(raw, i)
        i = t.end
        txs.append(t)
    assert i == len(raw)
    return raw[:80], txs


def unhex_id(h):
    return bytes.fromhex(h)[::-1]


def spendable(script):
    return len(script) <= 10_000 and not (len(script) > 0 and script[0] == 0x6A)


def witness_program(s):
    return 4 <= len(s) <= 42 and (s[0] == 0 or 0x51 <= s[0] <= 0x60) and s[1] + 2 == len(s)


def dust(value, script):
    """Policy.isDust: Core's IsDust at 3,000 sat/kvB."""
    if not spendable(script):
        return False
    n = len(script)
    size = 8 + (1 if n < 0xFD else 3 if n <= 0xFFFF else 5) + n
    spend = 32 + 4 + 1 + 107 // 4 + 4 if witness_program(script) else 32 + 4 + 1 + 107 + 4
    return value < 3 * (size + spend)


def standard(blocks, across=False):
    """The blocks' transactions bitcoind's mempool could have held: none
    with a dust output (miners took many such straight into these blocks),
    nor a descendant of one in its block. A parent in an earlier block is
    applied before the child is pushed, so its outputs are coins by then;
    with `across` (--heap, where no block is applied) a descendant in any
    later block is left out too."""
    out, gone, dropped = [], set(), 0
    for _, _, txs in blocks:
        if not across:
            gone = set()
        keep = []
        for t in txs[1:]:
            if any(v < 0 or dust(v, sc) for v, sc in t.outputs) or any(p in gone for p, _, _ in t.inputs):
                gone.add(t.txid)
                dropped += 1
            else:
                keep.append(t)
        out.append(keep)
    return out, dropped


# ---------------------------------------------------------------------------
# Candid.
# ---------------------------------------------------------------------------

KEY = ("record", [(0, "blob"), (1, "nat32")])
COIN = ("record", [(0, "blob"), (1, "nat32"), (2, "nat64"), (3, "blob"), (4, "nat32"), (5, "bool")])
HEADERS = ("vec", ("record", [(0, "nat"), (1, "blob"), (2, "nat32")]))  # height, hash, median time past
H = pic.field_hash
OUTCOMES = {H("ok"): "ok", H("admitted"): "admitted", H("known"): "known", H("rejected"): "rejected"}
STATS = ["push_calls", "push_txs", "admitted", "known", "rejected", "first_instructions", "callback_instructions",
         "gc_first", "gc_callback", "gc_block", "gc_other", "verifier_calls", "checks", "signature_checks",
         "checks_trusted", "block_calls",
         "block_instructions", "block_txs", "block_inputs", "block_outputs", "last_first", "last_callback",
         "last_block", "heap", "max_live", "memory", "allocated", "groups", "outputs", "pages", "overflow_pages",
         "compactions", "collisions", "mempool_txs", "mempool_bytes", "mempool_cap", "tip", "tip_mtp",
         "header_tip", "header_low", "header_switches", "header_forks", "headers_seen", "headers_instructions",
         "undos", "undoing", "undo_records", "undo_low", "undo_bytes", "undo_end", "undo_region", "rejections"]


GC_KEYS = ("gc_first", "gc_callback", "gc_block", "gc_other")


def settled(g, n=12):
    """The stats after `n` empty messages, which let a collection in
    progress finish: the lowest heap seen, with the collection's counters
    after the last message (each noop reads the one before it, for the
    source that ran last). `gc_noops`: what the noops collected, read
    after the first (which reads the message before them, whose cycles
    have it); no message's cycles have it."""
    best = s = one = None
    for _ in range(n):
        g.call("noop", [("vec", "blob")], [[]], "settle")
        s = g.stats()
        one = one or s
        if best is None or s["heap"] < best["heap"]:
            best = s
    return dict(best, gc_noops=sum(s[k] - one[k] for k in GC_KEYS), **{k: s[k] for k in GC_KEYS})


def install(p, canister, wasm, arg, mode="install"):
    up = ("opt", ("record", [("skip_pre_upgrade", ("opt", "bool"))]))
    a = pic.encode(
        [("record", [
            ("mode", ("variant", [("install", "null"), ("reinstall", "null"), ("upgrade", up)])),
            ("canister_id", "principal"), ("wasm_module", "blob"), ("arg", "blob"),
        ])],
        [{"mode": (mode, None), "canister_id": canister, "wasm_module": wasm, "arg": arg}],
    )
    p.wait(p.submit(pic.MGMT, "install_code", a, effective=canister))


def set_time_now(p):
    """PocketIC's clock starts in May 2021: the wall clock instead, so that
    real headers' times aren't in its future (Gate checks them)."""
    p.post("/update/set_time", {"nanos_since_epoch": time.time_ns()})


def started(p):
    """Rounds enough for what a canister's start leaves in flight: Gate asks
    `raw_rand` for its indexes' seed, and until the answer some 126G cycles
    are held for it, which would count as the installation's."""
    for _ in range(5):
        p.tick()


class Gate:
    def __init__(self, p, c):
        self.p, self.c = p, c
        self.calls = []

    def call(self, method, types, values, label=None):
        arg = pic.encode(types, values)
        before = self.p.cycles(self.c)
        t = time.time()
        out = pic.decode(self.p.update(self.c, method, arg))
        rec = {"method": method, "label": label, "bytes": len(arg), "cycles": before - self.p.cycles(self.c),
               "seconds": round(time.time() - t, 3)}
        self.calls.append(rec)
        return out, rec

    def query(self, method, types, values):
        return pic.decode(self.p.query(self.c, method, pic.encode(types, values)))

    def stats(self):
        (r,) = self.query("stats", [], [])
        return {k: r.get(H(k)) for k in STATS}

    def chain_state(self):
        (r,) = self.query("chain_state", [], [])
        tip, ht = r[H("tip")], r[H("header_tip")]
        return {"tip": (tip[H("height")], tip[H("hash")]), "header_tip": (ht[H("height")], ht[H("hash")]),
                "next": r[H("next")], "undo_to": r[H("undo_to")], "undo_failed": r[H("undo_failed")]}

    def push_headers(self, raws, label=None):
        """`push_headers`, which must take them all: its reply."""
        (r,), rec = self.call("push_headers", [("vec", "blob")], [raws], label)
        if r[H("refused")]:
            raise SystemExit("push_headers refused header %d: %s" % (r[H("refused")][0][H("index")], r[H("refused")][0][H("why")]))
        return r, rec

    def wait_undos(self, rounds=200):
        """Rounds until Gate's undo, which runs in messages of its own, has
        ended: its stats then."""
        for _ in range(rounds):
            s = self.stats()
            if not s["undoing"]:
                return s
            self.p.tick()
        raise SystemExit("the undo didn't end in %d rounds" % rounds)

    def reorg(self, chain, onto, label=None):
        """A branch on header `onto` (easychain) that outweighs Gate's
        header tip, pushed: where Gate's tip is off that branch, Gate undoes
        its blocks by itself, down to the common ancestor. The last undo
        (new tip height and hash, evicted, instructions; None if there was
        none), and a record of the reorg: the cycles of the header call and
        of the undos together, which the balance can't tell apart."""
        tip = self.chain_state()["header_tip"][1]
        branch = easychain.lift(chain, onto, tip)
        undos = self.stats()["undos"]
        before = self.p.cycles(self.c)
        r, _ = self.push_headers([chain.raw(h) for h in branch], label)
        if r[H("switched")] < 1:
            raise SystemExit("the branch didn't switch the chain: %r" % (r,))
        s = self.wait_undos()
        st = self.chain_state()
        if st["undo_to"] is not None or st["undo_failed"]:
            raise SystemExit("the undo stopped off the chain: %r" % (st,))
        rec = {"method": "reorg", "label": label, "cycles": before - self.p.cycles(self.c), "undos": s["undos"] - undos}
        self.calls.append(rec)
        (lu,) = self.query("last_undo", [], [])
        u = {k: lu[0][H(k)] for k in ("height", "hash", "evicted", "instructions")} if lu and rec["undos"] else None
        return u, rec, branch

    def prof(self):
        """The profiler's sums so far (Prof.mo), by source: per bucket the
        instructions, and the Region pages first touched and written."""
        (r,) = self.query("prof_sums", [], [])
        return {src: {k: [int(x) for x in r[H(src)][H(k)]] for k in ("acc", "touched", "dirtied")}
                for src in ("first", "callback", "block", "undo")}

    def coin(self, txid, vout):
        (r,) = self.query("coin", ["blob", "nat32"], [txid, vout])
        if r is None:
            return None
        c = r[0]
        return (c[H("value")], bytes(c[H("script")]), c[H("height")], c[H("coinbase")])


def chunks(xs, n):
    for i in range(0, len(xs), n):
        yield xs[i:i + n]


# The batches each push was sent in, by label: written with --parts-out,
# replayed with --parts-in, so that two runs send the same messages.
PARTS_OUT, PARTS_IN = {}, None

# The most transactions Gate takes in a call, and the most bytes of them
# (Mempool.MAX_BATCH, Gate's MEMPOOL_ARG_LIMIT).
MAX_BATCH, MAX_BYTES = 1000, 1_900_000


def fitting(part):
    """How many of `part`, from its first on, Gate takes in a call (at least one)."""
    n = size = 0
    for t in part[:MAX_BATCH]:
        size += len(t.raw)
        if n and size > MAX_BYTES:
            break
        n += 1
    return n


def push_mempool(g, txs, batch, label, log):
    counts = {"ok": 0, "admitted": 0, "known": 0, "rejected": 0}
    reasons = {}
    start = g.stats()
    if PARTS_IN is not None:
        todo, at = [], 0
        for n in PARTS_IN[label]:
            todo.append(txs[at:at + n])
            at += n
        assert at == len(txs), "the parts don't cover %s" % label
        todo = todo[::-1]
    else:
        todo = list(chunks(txs, batch))[::-1]
    PARTS_OUT[label] = []
    splits = 0
    carried = None  # the parent last put before its child (below)
    while todo:
        part = todo.pop()
        n = fitting(part)
        if n < len(part) and PARTS_IN is None:
            todo.append(part[n:])
            part = part[:n]
        s0 = g.stats()
        (res,), rec = g.call("push_mempool", [("vec", "blob")], [[t.raw for t in part]], label)
        if res[0] != H("ok"):
            # Over the batch's instruction estimate: halves, as the uploader
            # splits (one transaction always goes).
            if "batch limit" in res[1] and len(part) > 1 and PARTS_IN is None:
                rec["split"] = True
                splits += 1
                # (Not between that parent and its child, unless there's no
                # more: the two can't go then.)
                cut = max(len(part) // 2, 2 if part[0] is carried and len(part) > 2 else 1)
                todo += [part[cut:], part[:cut]]
                continue
            raise SystemExit("push_mempool: %r" % (res,))
        verdicts = res[1]
        # A parent whose child is to pay for it, cut off from it: again, with
        # the next part, which begins with that child.
        last = verdicts[-1][H("outcome")]
        if todo and PARTS_IN is None and part[-1] is not carried and OUTCOMES[last[0]] == "rejected" and "must come right after it" in last[1]:
            carried = part.pop()
            todo.append([carried] + todo.pop())
            verdicts = verdicts[:-1]
        # (Cut off from its child it may have been alone, in a batch of one:
        # no part then, an empty batch is refused.)
        if part:
            PARTS_OUT[label].append(len(part))
        n = {"ok": 0, "admitted": 0, "known": 0, "rejected": 0}
        for v in verdicts:
            o = OUTCOMES[v[H("outcome")][0]]
            n[o] += 1
            if o == "rejected":
                r = v[H("outcome")][1].split(":")[0]
                reasons[r] = reasons.get(r, 0) + 1
        for k in n:
            counts[k] += n[k]
        s1 = g.stats()
        rec.update(txs=len(part), admitted=n["admitted"], rejected=n["rejected"],
                   first=s1["first_instructions"] - s0["first_instructions"],
                   callback=s1["callback_instructions"] - s0["callback_instructions"],
                   gc_prev=(s1["gc_first"] + s1["gc_callback"] + s1["gc_block"] + s1["gc_other"])
                   - (s0["gc_first"] + s0["gc_callback"] + s0["gc_block"] + s0["gc_other"]))
    counts["splits"] = splits
    log("%s: %d txs, %r, rejections %r" % (label, len(txs), counts, reasons))
    return {"counts": counts, "reasons": reasons, "start": start}


def positive(s):
    n = int(s)
    if n <= 0:
        raise argparse.ArgumentTypeError("%s isn't a positive integer" % s)
    return n


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("url")
    ap.add_argument("blocks")
    ap.add_argument("mempool")
    ap.add_argument("out")
    ap.add_argument("--buckets", type=int, default=140_000)
    ap.add_argument("--per", type=int, default=780)
    ap.add_argument("--batch", type=positive, default=40)
    ap.add_argument("--fill-batch", type=positive, default=300)
    ap.add_argument("--no-fill", action="store_true")
    ap.add_argument("--heap", action="store_true",
                    help="the heap's size against the mempool's (use a --force-gc build): every standard transaction "
                         "of the blocks and the live mempool pushed at the last block's height, no blocks applied")
    ap.add_argument("--page-bench", action="store_true",
                    help="with --heap: after each push, a page of the mempool from the order maps and from one scan (Gate.page_bench)")
    ap.add_argument("--wasm", default=GATE_EASY, help="an easy build (gate-easy): the undos come from mined branches")
    ap.add_argument("--old-wasm", help="steps 1-7 on this wasm, then an upgrade to --wasm for step 8")
    ap.add_argument("--no-profile", action="store_true", help="the profiler (Prof.mo) off")
    ap.add_argument("--parts-out", help="write the batches each push was sent in (JSON)")
    ap.add_argument("--parts-in", help="send each push in these batches (from --parts-out), never splitting: "
                                       "two runs, on Linux and on macOS PocketIC, then send the same messages")
    ap.add_argument("--settle-each-input", action="store_true",
                    help="settle the mempool after each input a block spends, as block_explorer does (the default settles once, at the block's end)")
    ap.add_argument("--lookahead", action="store_true",
                    help="before each block, push the next block's transactions too, so that descendants of what "
                         "the block confirms stay in the mempool (to compare --settle-each-input's ranking with the default's)")
    a = ap.parse_args()
    if a.old_wasm and a.heap:
        # --heap applies no block and ends before step 8: it would measure
        # the old wasm alone, with no upgrade.
        ap.error("--old-wasm takes no --heap")
    global PARTS_IN
    if a.parts_in:
        PARTS_IN = json.load(open(a.parts_in))
    t0 = time.time()

    def log(msg):
        print("[%6.0fs] %s" % (time.time() - t0, msg), flush=True)

    B = json.load(open(a.blocks))
    M = json.load(open(a.mempool))
    blocks = []
    for blk in B["blocks"]:
        hdr, txs = parse_block(bytes.fromhex(blk["raw"]))
        assert dsha(hdr) == unhex_id(blk["hash"])
        blocks.append((blk, hdr, txs))
    first = B["blocks"][0]["height"]
    last = B["blocks"][-1]["height"]
    assert M["tip"] == last, "the mempool wasn't taken at the last block"
    assert M["tip_hash"] == B["blocks"][-1]["hash"], "the mempool was taken at another block of that height"
    # The blocks under made-up headers (see above), on a seed whose last 11
    # have the real times: each block's time keeps its median time past.
    chain = easychain.Chain()
    seed_raws, seed_tip = chain.seed(first - 1, B["times"])
    made = {}
    parent = seed_tip
    for i, (blk, hdr, txs) in enumerate(blocks):
        parent = chain.reheader(parent, hdr)
        made[blk["height"]] = parent
        blocks[i] = (blk, chain.raw(parent), txs)
    last_hash = parent
    mtxs = [Tx(bytes.fromhex(t["hex"])) for t in M["txs"]]
    log("blocks %d..%d: %s txs; mempool %d txs" % (first, last, [len(t) for _, _, t in blocks], len(mtxs)))

    # The coins the set must have at H-1: the blocks' prevouts made before
    # H, and the mempool's coins made before H (later ones come from the
    # blocks, or with --heap from their transactions in the mempool).
    coins = {}
    for blk, _, _ in blocks:
        for t, v, val, script, h, cb in blk["prevouts"]:
            if h < first:
                coins[(unhex_id(t), v)] = (val, bytes.fromhex(script), h, cb)
    for t, v, val, script, h, cb in M["coins"]:
        if h < first:
            coins[(unhex_id(t), v)] = (val, bytes.fromhex(script), h, cb)
    if a.heap:
        # No block is applied, and the blocks' transactions go in as
        # mempool ones, but not those `standard` leaves out: the coins that
        # the live mempool spends of theirs are there from the start.
        pending, nongo = standard(blocks, across=True)
        pushed = {t.txid for part in pending for t in part}
        left = {(unhex_id(t), v): (val, bytes.fromhex(script), h, cb)
                for t, v, val, script, h, cb in M["coins"] if h >= first and unhex_id(t) not in pushed}
        coins.update(left)
        log("--heap: %d of the mempool's coins made by transactions of the blocks that aren't pushed" % len(left))
    # Every key the replay may hash: inputs, output groups, txids.
    keys = set()
    for _, _, txs in blocks:
        for t in txs:
            for prev, v, _ in t.inputs:
                keys.add((prev, v))
            for c in range(0, max(1, len(t.outputs)), 64):
                keys.add((t.txid, c))
    for t in mtxs:
        for prev, v, _ in t.inputs:
            keys.add((prev, v))
        keys.add((t.txid, 0))
    keys.discard((b"\0" * 32, 0xFFFFFFFF))
    keys = sorted(keys)
    random.Random(1).shuffle(keys)
    log("%d coins to add, %d keys to fill" % (len(coins), len(keys)))

    p = pic.PocketIC(url=a.url)
    out = {"args": vars(a), "first": first, "last": last}
    try:
        set_time_now(p)
        stub = p.create_canister()
        install(p, stub, open(STUB, "rb").read(), pic.encode([], []))
        c = p.create_canister()
        salt = hashlib.sha256(b"gate-a salt").digest()[:16]
        init = pic.encode([("record", [("salt", "blob"), ("buckets", "nat"), ("verifier", "principal")])],
                          [{"salt": salt, "buckets": a.buckets, "verifier": stub}])
        before = p.cycles(c)
        install(p, c, open(a.old_wasm or a.wasm, "rb").read(), init)
        started(p)
        out["install_cycles"] = before - p.cycles(c)
        g = Gate(p, c)
        if a.settle_each_input:
            g.call("set_settle_each_input", ["bool"], [True], "setup")
        if a.no_profile:
            g.call("set_profile", ["bool"], [False], "setup")
        g.call("set_tip", ["nat", "blob", ("vec", "nat32")], [first - 1, seed_tip, B["times"]], "setup")
        # The real hashes, but the made-up ones where the seed and the
        # blocks have them: Gate matches the seed's against them.
        made.update({first - len(seed_raws) + i: dsha(r) for i, r in enumerate(seed_raws)})
        mt = B.get("mtps", []) + M.get("mtps", [])
        if mt:
            g.call("set_headers", ["blob", HEADERS],
                   [b"", [(h, made.get(h, unhex_id(x)), m) for h, x, m in mt]], "setup")
        if not a.old_wasm:
            g.call("set_raw_headers", [("vec", "blob")], [seed_raws], "setup")

        # 3. The synthetic fill.
        if not a.no_fill:
            filled = 0
            for i, part in enumerate(chunks(keys, a.fill_batch)):
                (n,), _ = g.call("fill_synthetic", [("vec", KEY), "nat", "nat64"], [part, a.per, 7], "fill")
                filled += n
                if i % 20 == 0:
                    log("fill: %d/%d keys, %d pages" % (i * a.fill_batch + len(part), len(keys), filled))
            out["filled_pages"] = filled
            log("filled %d pages (%.2f GB)" % (filled, filled * 65536 / 1e9))
        # 4. The real coins.
        items = [(t, v, val, s, h, cb) for (t, v), (val, s, h, cb) in coins.items()]
        for part in chunks(items, 3000):
            g.call("add_coins", [("vec", COIN)], [part], "coins")
        s = g.stats()
        out["after_fill"] = s
        log("after the fill: groups %d, outputs %d, pages %d, overflow %d, heap %d, memory %d"
            % (s["groups"], s["outputs"], s["pages"], s["overflow_pages"], s["heap"], s["memory"]))
        # A check: a sample of the coins reads back.
        bad = 0
        for (t, v), want in random.Random(2).sample(sorted(coins.items()), min(300, len(coins))):
            got = g.coin(t, v)
            if got != (want[0], want[1], want[2], want[3]):
                bad += 1
                if bad < 5:
                    log("coin mismatch %s:%d %r != %r" % (t[::-1].hex(), v, got, want))
        out["coin_check_bad"] = bad
        log("coin check: %d bad of %d" % (bad, min(300, len(coins))))
        # The table's own costs: 500 coins hashed, looked up, spent and
        # restored, in one message each (free first reads, see README).
        sample = [k for k, _ in random.Random(4).sample(sorted(coins.items()), min(500, len(coins)))]
        try:
            # A capture of coinbases alone, with an empty mempool, has no coins.
            if sample:
                r, _ = g.call("bench_table", [("vec", KEY)], [sample], "bench")
                n = len(sample)
                out["bench_table"] = {"n": n, "hash": r[0] / n, "get": r[1] / n, "spend_restore": r[2] / n}
                log("table bench, a coin: hash %.1fK, lookup %.1fK, spend and restore %.1fK instructions"
                    % (r[0] / n / 1e3, r[1] / n / 1e3, r[2] / n / 1e3))
        except pic.Rejected as e:
            log("no table bench: %s" % e.message[:100])

        if a.heap:
            # The coins stay those before the first block (and the few
            # above), the tip moves to the last: the blocks' transactions
            # are all final, and their chains are mempool chains.
            g.call("set_tip", ["nat", "blob", ("vec", "nat32")], [last, last_hash, M["times"]], "setup")
            g.call("set_raw_headers", [("vec", "blob")], [[chain.raw(h) for h in chain.path(last_hash, easychain.seed_from(last, True))]], "setup")
            out["nonstandard_dropped"] = nongo
            out["pushes"], out["heap_points"] = [], []
            for blk, push in list(zip([b[0]["height"] for b in blocks], pending)) + [("mempool", mtxs)]:
                label = "mempool" if blk == "mempool" else "push %s" % blk
                res = push_mempool(g, push, a.batch, label, log)
                s0 = settled(g, 6)
                out["pushes"].append(dict(res, height=blk, label=label, end=s0))
                out["heap_points"].append((s0["mempool_txs"], s0["mempool_bytes"], s0["heap"], s0["max_live"], s0["memory"]))
                if a.page_bench:
                    # A page of 50 from each variant: the order maps' and one
                    # scan of every entry's (Gate.page_bench), and whether
                    # their rows agree.
                    for sort, desc, offset in ((1, True, 0), (2, True, 0), (1, False, 0), (1, True, 1000), (0, True, 0)):
                        (rm, tm) = g.query("page_bench", ["bool", "nat", "bool", "nat", "nat"], [False, sort, desc, offset, 50])
                        (rs, ts) = g.query("page_bench", ["bool", "nat", "bool", "nat", "nat"], [True, sort, desc, offset, 50]) if sort else (None, None)
                        out.setdefault("page_bench", []).append(dict(txs=s0["mempool_txs"], sort=sort, desc=desc, offset=offset,
                                                                     maps=rm, scan=rs, same=(ts == tm) if sort else None, rows=len(tm)))
                        log("  page sort %d desc %s offset %d at %d txs: maps %.2fM, scan %s, rows %d, same %s"
                            % (sort, desc, offset, s0["mempool_txs"], rm / 1e6, "%.2fM" % (rs / 1e6) if sort else "-", len(tm),
                               (ts == tm) if sort else "-"))
                log("after %s: mempool %d txs, %.2f MB; heap %.1f MB, max live %.1f MB, memory %.1f MB"
                    % (blk, s0["mempool_txs"], s0["mempool_bytes"] / 1e6, s0["heap"] / 1e6, (s0["max_live"] or 0) / 1e6, s0["memory"] / 1e6))
            out["complete"] = True
            return

        # 5 and 6. Per block: its standard transactions pushed as mempool
        # ones at the tip before it, then the block, which takes them out.
        pending, nongo = standard(blocks)
        out["nonstandard_dropped"] = nongo
        log("%d block transactions dropped as nonstandard (dust) or their descendants" % nongo)
        out["blocks"] = []
        out["pushes"] = []
        out["prof_start"] = g.prof()
        # Their headers first: Gate takes a block only under one it holds,
        # 2,000 headers a call at most, and 2,016 above its tip.
        out["headers"] = {"n": 0, "cycles": 0}
        hsent = [0]

        def headers_for(i):
            """Headers up to block i's at least, before it is applied."""
            while not a.old_wasm and hsent[0] <= i:
                j = hsent[0]
                part = [hdr for _, hdr, _ in blocks[j:min(len(blocks), j + 2000, i + 2016)]]
                _, rec = g.push_headers(part, "headers")
                out["headers"]["n"] += len(part)
                out["headers"]["cycles"] += rec["cycles"]
                hsent[0] += len(part)
                log("headers of blocks %d..%d: %.2fM cycles each" % (first + j, first + j + len(part) - 1, rec["cycles"] / len(part) / 1e6))
        headers_for(0)
        for i, ((blk, hdr, txs), push) in enumerate(zip(blocks, pending)):
            if a.lookahead and i + 1 < len(pending):
                push = push + pending[i + 1]
            res = push_mempool(g, push, a.batch, "push %d" % blk["height"], log)
            s0 = settled(g)
            out["pushes"].append(dict(res, height=blk["height"], label="push %d" % blk["height"], end=s0, prof=g.prof()))
            log("before block %d: mempool %d txs, %d bytes, heap %.1f MB, memory %.1f MB"
                % (blk["height"], s0["mempool_txs"], s0["mempool_bytes"], s0["heap"] / 1e6, s0["memory"] / 1e6))
            headers_for(i)
            (r,), rec = g.call("push_block", ["blob", ("vec", "blob")], [hdr, [t.stripped for t in txs]], "block")
            (lb,) = g.query("last_block", [], [])
            # The collection at its end shows in the next message (its
            # cycles have it already); what the next messages collect of
            # its garbage, in theirs.
            g.call("noop", [("vec", "blob")], [[]], "noop")
            own = g.stats()["gc_block"] - s0["gc_block"]
            s1 = settled(g, 11)
            rec.update(height=blk["height"], txs=len(txs), instructions=lb[H("instructions")],
                       inputs=r[H("inputs")], outputs=r[H("outputs")], mempool_removed=r[H("mempool_removed")],
                       parse=lb[H("parse")], table=lb[H("table")], mempool=lb[H("mempool")],
                       mempool_by_event=lb[H("mempool_by_event")],
                       digest=[x.hex() if isinstance(x, bytes) else x for x in g.query("mempool_digest", [], [])],
                       gc=s1["gc_block"] - s0["gc_block"], gc_own=own, groups=s1["groups"], mempool_txs=s1["mempool_txs"],
                       mtp=s1["tip_mtp"],
                       heap=s1["heap"], prof=g.prof())
            out["blocks"].append(rec)
            log("block %d: %d txs, %d inputs, %d outputs, %.2fG instr (parse %.2f, table %.2f, mempool %.2f) + GC %.2fG, %.2fG cycles, %d out of the mempool"
                % (blk["height"], len(txs), rec["inputs"], rec["outputs"], rec["instructions"] / 1e9, rec["parse"] / 1e9,
                   rec["table"] / 1e9, rec["mempool"] / 1e9, rec["gc"] / 1e9, rec["cycles"] / 1e9, rec["mempool_removed"]))
            # A check: its outputs are in the set (unless the block spends
            # them), its prevouts are not.
            spent = {(p, v) for t in txs for p, v, _ in t.inputs}
            bad = 0
            rnd = random.Random(blk["height"])
            for t in rnd.sample(txs, min(50, len(txs))):
                for v, (val, script) in enumerate(t.outputs[:3]):
                    got = g.coin(t.txid, v)
                    if (t.txid, v) in spent or not spendable(script):
                        bad += got is not None
                    elif got is None or got[0] != val or got[1] != script or got[2] != blk["height"] or got[3] != (t is txs[0]):
                        bad += 1
                for prev, v, _ in t.inputs[:2]:
                    if t is not txs[0] and g.coin(prev, v) is not None:
                        bad += 1
            rec["check_bad"] = bad
            if bad:
                log("block %d check: %d bad" % (blk["height"], bad))
        s = g.stats()
        out["after_blocks"] = s

        # 7. The mempool at the last block.
        res = push_mempool(g, mtxs, a.batch, "mempool", log)
        out["final_digest"] = [x.hex() if isinstance(x, bytes) else x for x in g.query("mempool_digest", [], [])]
        s = settled(g)
        out["pushes"].append(dict(res, height=last, label="mempool", end=s, prof=g.prof()))
        out["after_mempool"] = s
        log("mempool in: %d txs, %d bytes, heap %d, memory %d, rejections %r"
            % (s["mempool_txs"], s["mempool_bytes"], s["heap"], s["memory"], s["rejections"][:5]))

        if a.old_wasm:
            # The old wasm's pages, upgraded: the same counters, and the
            # same coins (a sample of the keys, and the last block's outputs).
            sample = random.Random(4).sample(keys, min(400, len(keys)))
            sample += [(t.txid, v) for t in blocks[-1][2][:100] for v in range(min(3, len(t.outputs)))]
            was = [g.coin(k, v) for k, v in sample]
            s0 = g.stats()
            install(p, c, open(a.wasm, "rb").read(), init, mode="upgrade")
            started(p)
            # The mempool is transient, its settle mode too (the profiler's
            # switch is stable).
            if a.settle_each_input:
                g.call("set_settle_each_input", ["bool"], [True], "setup")
            # The window's seed, which W didn't have: the made-up chain
            # below the tip, as far down as Gate wants it
            # (HeaderChain.seedFrom), so that the undos' branches find
            # their 11 headers of median time.
            g.call("set_raw_headers", [("vec", "blob")], [[chain.raw(h) for h in chain.path(last_hash, easychain.seed_from(last, True))]], "setup")
            s1 = g.stats()
            now = [g.coin(k, v) for k, v in sample]
            bad = sum(x != y for x, y in zip(was, now))
            same = all(s0[k] == s1[k] for k in ("groups", "outputs", "pages", "overflow_pages", "compactions", "collisions", "tip"))
            out["from_old"] = {"same_counters": same, "coins_checked": len(sample), "coins_bad": bad,
                               "live": sum(x is not None for x in was)}
            log("upgraded from %s: same counters %s; %d coins (%d unspent), %d differ"
                % (os.path.basename(a.old_wasm), same, len(sample), out["from_old"]["live"], bad))
            if not same or bad:
                raise SystemExit("the upgrade from the old wasm changed the set")

        # 8. Undo the last block and apply it again; then upgrade.
        blk, hdr, txs = blocks[-1]
        before = g.stats()
        # A heavier branch on the block before: Gate undoes the last block.
        u, rec, _ = g.reorg(chain, made[last - 1], "undo")
        if u is None or u["height"] != last - 1:
            raise SystemExit("the reorg undid %r, not block %d" % (u, last))
        ui = u["instructions"]
        after = g.stats()
        # What it spent is back as it was, an earlier replayed block's
        # outputs too; what it made itself is gone.
        spent = {(unhex_id(t), v): (val, bytes.fromhex(script), h, cb) if h < blk["height"] else None
                 for t, v, val, script, h, cb in blk["prevouts"]}
        bad = 0
        for t in random.Random(3).sample(txs[1:], min(50, len(txs) - 1)):
            for prev, v, _ in t.inputs[:2]:
                if g.coin(prev, v) != spent[(prev, v)]:
                    bad += 1
            if g.coin(t.txid, 0) is not None:
                bad += 1
        out["undo"] = {"instructions": ui, "reorg_cycles": rec["cycles"], "check_bad": bad, "prof": g.prof(),
                       "groups": (before["groups"], after["groups"]), "outputs": (before["outputs"], after["outputs"]),
                       "mempool_txs": after["mempool_txs"]}
        log("undo: %.2fG instr; the reorg (its header call and the undo) %.2fG cycles; %d bad, groups %d -> %d, mempool %d"
            % (ui / 1e9, rec["cycles"] / 1e9, bad, before["groups"], after["groups"], after["mempool_txs"]))
        # Its own branch heavier again: Gate takes it back.
        u, _, ext = g.reorg(chain, last_hash, "back")
        if u is not None and g.stats()["undos"] != before["undos"] + 1:
            raise SystemExit("the switch back undid a block")
        _, rec = g.call("push_block", ["blob", ("vec", "blob")], [hdr, [t.stripped for t in txs]], "redo")
        (lb,) = g.query("last_block", [], [])
        again = g.stats()
        out["redo"] = {"instructions": lb[H("instructions")], "cycles": rec["cycles"],
                       "same": (again["groups"], again["outputs"]) == (before["groups"], before["outputs"])}
        log("redo: %.2fG instr, same set: %s" % (lb[H("instructions")] / 1e9, out["redo"]["same"]))
        # Two blocks undone, then applied again one by one: each block's
        # median time past as at first (the undos put back the times the
        # window dropped; with one block applied of the two, the window
        # is short without them), and the same set.
        if len(blocks) >= 2:
            undos = g.stats()["undos"]
            g.reorg(chain, made[last - 2], "undo 2")
            if g.stats()["undos"] != undos + 2 or g.stats()["tip"] != last - 2:
                raise SystemExit("the reorg below two blocks undid %d, to %d" % (g.stats()["undos"] - undos, g.stats()["tip"]))
            g.reorg(chain, ext[-1], "back 2")
            mtps = []
            for blk, hdr, txs in blocks[-2:]:
                g.call("push_block", ["blob", ("vec", "blob")], [hdr, [t.stripped for t in txs]], "redo 2")
                mtps.append(g.stats()["tip_mtp"])
            twice = g.stats()
            first_mtps = [r["mtp"] for r in out["blocks"][-2:]]
            out["undo2"] = {"same_set": (twice["groups"], twice["outputs"]) == (before["groups"], before["outputs"]),
                            "same_mtp": mtps == first_mtps, "mtps": (first_mtps, mtps)}
            log("two undone and applied again: same set %s, same median times %s %r"
                % (out["undo2"]["same_set"], out["undo2"]["same_mtp"], out["undo2"]["mtps"]))
        before = p.cycles(c)
        install(p, c, open(a.wasm, "rb").read(), init, mode="upgrade")
        started(p)
        out["upgrade_cycles"] = before - p.cycles(c)
        s = g.stats()
        out["after_upgrade"] = s
        log("upgrade: %.3fG cycles; groups %d, outputs %d" % (out["upgrade_cycles"] / 1e9, s["groups"], s["outputs"]))
        # The mempool is transient: after the upgrade the live mempool's
        # first batch goes in again (the chain's tip restored), as large as
        # the replay's first, which wasn't over a batch's estimate.
        part = mtxs[:PARTS_OUT["mempool"][0]] if mtxs else []
        if part:
            (res,), _ = g.call("push_mempool", [("vec", "blob")], [[t.raw for t in part]], "after upgrade")
            ok = res[0] == H("ok")
            n = sum(OUTCOMES[v[H("outcome")][0]] == "admitted" for v in res[1]) if ok else 0
            out["after_upgrade_push"] = {"ok": ok, "admitted": n, "of": len(part), "err": None if ok else res[1]}
            log("after the upgrade: %s, %d of %d admitted" % ("ok" if ok else "error %r" % (res[1],), n, len(part)))
        else:
            out["after_upgrade_push"] = {"skipped": "the mempool's capture is empty"}
            log("after the upgrade: no push, the mempool's capture is empty")
        out["complete"] = True
    finally:
        try:
            out["calls"] = g.calls if "g" in locals() else []
            out["parts"] = PARTS_OUT
            # The report first: a bad --parts-out loses only itself.
            json.dump(out, open(a.out, "w"), default=str)
            if a.parts_out:
                json.dump(PARTS_OUT, open(a.parts_out, "w"))
        finally:
            p.close()


if __name__ == "__main__":
    main()

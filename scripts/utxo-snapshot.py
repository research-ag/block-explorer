#!/usr/bin/env python3
"""The UTXO snapshot converter (docs/utxo-set-spec.md, "Initial fill").

Turns Bitcoin Core's `dumptxoutset` into the snapshot the canister loads:
records in (F, vout) order, cut into chunks by the cost formula, and the
RFC 6962 root over the chunks that an upgrade pins. Format, tree and cut are
src/block_explorer/Snapshot.mo's.

  F is a transaction's index in the canister's txid trie: its block's first
  index plus its position in the block. First indexes are the cumulative
  transaction counts from the node's headers, less the two blocks that
  repeat an older coinbase txid (BIP30) and take no index: 91,722 and
  91,842. Core holds d5d27987...:0 at 91,842; the trie maps that txid to
  91,812's coinbase, so the coin is keyed by that F.

Subcommands:

  convert DUMP OUT [--heights FILE] [--max-height H] [--extra FILE]
          [--rebase H] [--expected]
      DUMP is Core 26's format (a 40-byte header, then per coin the outpoint
      and the compressed coin). Without --heights, every coin is converted
      (step 1d). With it, only coins at the listed heights (a subset, for
      step 1c), plus --extra coins (outpoints already spent at the dump's
      tip, with their data). Writes OUT/chunks.bin, OUT/index.json.
      --rebase H (the end-to-end harness): F renumbered for a test chain
      rooted at H: the txids below H in F order take 0, 1, ... (written to
      OUT/prelude.bin), and H's first index follows them.
      --expected: OUT/expected.bin, the dump's coins at the listed heights
      and above --max-height: what the harness's set must hold at the tip.

  e2e-prepare OUT --height H --tip T
      For the end-to-end test: the raw blocks H..T (OUT/blocks/<h>.bin);
      the coins blocks H+1..T spend that were created at or below H
      (OUT/extra.txt), from the node's undo data (getblock verbosity 3);
      and each block's fee fields as the record holds them
      (OUT/blockstats.json: the fees, getblockstats' totalfee, and the
      seven fee rates in milli-sat/vB, computed here from the node's
      per-transaction fee and vsize as BlockEngine.percentiles does).

  selftest
      Prints the root of a fixed snapshot, which test/Snapshot.test.mo
      checks too: the two implementations agree on the format and the tree.

The node's RPC: BTC_RPC_HOST, BTC_RPC_PORT, BTC_RPC_USER, BTC_RPC_PASSWORD.
"""

import argparse
import base64
import concurrent.futures
import hashlib
import json
import mmap
import os
import struct
import sys
import time
import urllib.error
import urllib.request
from decimal import Decimal

# Snapshot.mo's constants: the cut is part of the format.
COST_PER_COIN = 780_000
COST_PER_BYTE = 130
LOAD_LIMIT = 1_800_000_000
MAX_CHUNK_BYTES = 1_000_000
MAX_SCRIPT = 10_000
MAX_VOUT = 0xFF_FFFF

# BIP30: the heights that take no index, and where the one live coin of a
# repeated txid is keyed.
NO_INDEX = (91_722, 91_842)
BIP30_COIN = bytes.fromhex("d5d27987d2a3dfc724e359870c6644b40e497bdc0589a033220fe15429d88599")[::-1]
BIP30_HELD_AT = 91_842
BIP30_INDEXED_AT = 91_812

SECP_P = 2**256 - 2**32 - 977


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, file=sys.stderr, flush=True)


# ---------------------------------------------------------------------------
# The node's RPC.
# ---------------------------------------------------------------------------


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Bitcoin Core's RPC never redirects: a redirect is refused, so that the
    credentials go to the configured node only."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, f"the RPC redirected to {newurl}; not followed", headers, fp)


class Rpc:
    """The node's JSON-RPC over HTTP, as Bitcoin Core serves it (it has no
    TLS): run this next to the node, on loopback or a private network. No
    proxy from the environment and no redirect is used, so the Basic
    credentials reach the configured host only."""

    def __init__(self):
        host = os.environ.get("BTC_RPC_HOST", "127.0.0.1")
        port = os.environ.get("BTC_RPC_PORT", "8332")
        self.url = f"http://{host}:{port}/"
        user = os.environ.get("BTC_RPC_USER", "")
        password = os.environ.get("BTC_RPC_PASSWORD", "")
        self.auth = "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)

    def _post(self, body):
        req = urllib.request.Request(self.url, data=json.dumps(body).encode(), headers={"content-type": "application/json", "authorization": self.auth})
        with self.opener.open(req, timeout=600) as r:
            return json.loads(r.read(), parse_float=Decimal)

    def call(self, method, *params):
        r = self._post({"jsonrpc": "1.0", "id": 0, "method": method, "params": list(params)})
        if r.get("error"):
            raise RuntimeError(f"{method}: {r['error']}")
        return r["result"]

    def batch(self, calls):
        out = self._post([{"jsonrpc": "1.0", "id": i, "method": m, "params": list(p)} for i, (m, p) in enumerate(calls)])
        out.sort(key=lambda r: r["id"])
        for r in out:
            if r.get("error"):
                raise RuntimeError(f"batch: {r['error']}")
        return [r["result"] for r in out]


def sats(btc):
    v = Decimal(btc) * 100_000_000
    assert v == v.to_integral_value(), btc
    return int(v)


# ---------------------------------------------------------------------------
# Core's coin compression (compressor.cpp, serialize.h).
# ---------------------------------------------------------------------------


def decompress_amount(x):
    if x == 0:
        return 0
    x -= 1
    e = x % 10
    x //= 10
    if e < 9:
        d = x % 9 + 1
        x //= 9
        n = x * 10 + d
    else:
        n = x + 1
    return n * 10**e


def decompress_script(nsize, data):
    if nsize == 0:
        return b"\x76\xa9\x14" + data + b"\x88\xac"
    if nsize == 1:
        return b"\xa9\x14" + data + b"\x87"
    if nsize in (2, 3):
        return b"\x21" + bytes([nsize]) + data + b"\xac"
    if nsize in (4, 5):
        x = int.from_bytes(data, "big")
        y = pow((pow(x, 3, SECP_P) + 7) % SECP_P, (SECP_P + 1) // 4, SECP_P)
        if y % 2 != nsize - 4:
            y = SECP_P - y
        return b"\x41\x04" + data + y.to_bytes(32, "big") + b"\xac"
    return bytes(data)


def read_dump(path, keep):
    """The dump's base block hash (internal order), its coin count, and an
    iterator over (txid, vout, height, coinbase, amount, script) of the
    coins `keep(height)` holds for."""
    f = open(path, "rb")
    mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    if mm[:5] == b"utxo\xff":
        raise SystemExit("a dump of Core 28 or later: this converter reads Core 26's format")
    base = bytes(mm[0:32])
    count = struct.unpack_from("<Q", mm, 32)[0]

    def coins():
        pos = 40
        size = len(mm)
        t0 = time.time()
        for i in range(count):
            if i % 10_000_000 == 0 and i:
                log(f"  {i:,} of {count:,} coins, {time.time() - t0:.0f} s")
            start = pos
            pos += 36
            # VARINT(height * 2 + coinbase)
            n = 0
            while True:
                b = mm[pos]
                pos += 1
                n = (n << 7) | (b & 0x7F)
                if b & 0x80:
                    n += 1
                else:
                    break
            code = n
            n = 0
            while True:
                b = mm[pos]
                pos += 1
                n = (n << 7) | (b & 0x7F)
                if b & 0x80:
                    n += 1
                else:
                    break
            amount = n
            n = 0
            while True:
                b = mm[pos]
                pos += 1
                n = (n << 7) | (b & 0x7F)
                if b & 0x80:
                    n += 1
                else:
                    break
            nsize = n
            slen = 20 if nsize < 2 else 32 if nsize < 6 else nsize - 6
            spos = pos
            pos += slen
            height = code >> 1
            if keep(height):
                txid = bytes(mm[start : start + 32])
                vout = struct.unpack_from("<I", mm, start + 32)[0]
                yield (txid, vout, height, code & 1, decompress_amount(amount), decompress_script(nsize, bytes(mm[spos:pos])))
        if pos != size:
            raise SystemExit(f"the dump ends at {size}, its coins at {pos}")

    return base, count, coins()


# ---------------------------------------------------------------------------
# The chain: hashes, transaction counts and first indexes.
# ---------------------------------------------------------------------------


def chain_counts(rpc, tip, tip_hash, cache):
    """Block hashes (internal order) and transaction counts for heights
    0..tip of the chain that ends in `tip_hash` (the dump's block, internal
    order), from the node's headers, cached in `cache`.

    The node's active chain must hold `tip_hash` at `tip`. A cached prefix
    is kept as far as it agrees with that chain (a reorg since it was
    written cuts it there), and every header fetched must link to the one
    below, so the result is the dump's chain whatever the cache held.

    The cache is only ever replaced whole: each generation is written to a
    file of its own and renamed over it. So it always holds one linked
    chain from block 0, as the search for where it leaves the active chain
    assumes, even when conversions overlap."""

    def active(h):
        return bytes.fromhex(rpc.call("getblockhash", h))[::-1]

    def save():
        tmp = f"{cache}.{os.getpid()}.tmp"
        with open(tmp, "wb") as f:
            for x, n in zip(hashes, ntx):
                f.write(x + struct.pack("<I", n))
        os.replace(tmp, cache)

    if active(tip) != tip_hash:
        raise SystemExit(f"the node's block {tip:,} is not the dump's {tip_hash[::-1].hex()}: a reorg since the dump; dump again")
    hashes, ntx = [], []
    if os.path.exists(cache):
        with open(cache, "rb") as f:
            data = f.read()
        for i in range(len(data) // 36):
            hashes.append(data[36 * i : 36 * i + 32])
            ntx.append(struct.unpack_from("<I", data, 36 * i + 32)[0])
    if len(hashes) > tip + 1:
        hashes, ntx = hashes[: tip + 1], ntx[: tip + 1]
    if hashes and active(len(hashes) - 1) != hashes[-1]:
        # The first height where the cache leaves the active chain: once
        # two chains part they stay apart, so a binary search finds it.
        lo, hi = -1, len(hashes) - 1  # agrees at lo (or nothing), not at hi
        while hi - lo > 1:
            mid = (lo + hi) // 2
            if active(mid) == hashes[mid]:
                lo = mid
            else:
                hi = mid
        log(f"  the header cache leaves the active chain at {hi:,}: cut there")
        hashes, ntx = hashes[:hi], ntx[:hi]
        save()
    step = 2_000
    for h0 in range(len(hashes), tip + 1, step):
        hs = list(range(h0, min(h0 + step, tip + 1)))
        got = rpc.batch([("getblockhash", [h]) for h in hs])
        heads = rpc.batch([("getblockheader", [x]) for x in got])
        for h, x, head in zip(hs, got, heads):
            if h > 0 and bytes.fromhex(head["previousblockhash"])[::-1] != hashes[h - 1]:
                raise SystemExit(f"block {h:,} doesn't link to the one below: the node reorganized; run again")
            hashes.append(bytes.fromhex(x)[::-1])
            ntx.append(head["nTx"])
        if (h0 // step) % 50 == 0:
            log(f"  headers to {hs[-1]:,}")
            save()  # a linked prefix: an interrupted run keeps it
    if hashes[tip] != tip_hash:
        raise SystemExit(f"the headers end in {hashes[tip][::-1].hex()}, not the dump's block: the node reorganized; run again")
    save()
    for h in NO_INDEX:
        if h <= tip:
            assert ntx[h] == 1, f"block {h} has {ntx[h]} transactions"
    return hashes, ntx


def first_indexes(ntx):
    first = [0] * len(ntx)
    acc = 0
    for h, n in enumerate(ntx):
        first[h] = acc
        if h not in NO_INDEX:
            acc += n
    return first


def positions(rpc, hashes, heights, threads=8):
    """For each height, its block's txids (internal order) -> position."""
    def one(h):
        b = rpc.call("getblock", hashes[h][::-1].hex(), 1)
        return h, {bytes.fromhex(t)[::-1]: i for i, t in enumerate(b["tx"])}

    out = {}
    with concurrent.futures.ThreadPoolExecutor(threads) as ex:
        for i, (h, m) in enumerate(ex.map(one, sorted(heights))):
            out[h] = m
            if i % 2_000 == 0 and i:
                log(f"  {i:,} of {len(heights):,} blocks")
    return out


def f_of(coin, first, pos):
    txid, vout, height = coin[0], coin[1], coin[2]
    if height == BIP30_HELD_AT and txid == BIP30_COIN:
        assert pos[BIP30_INDEXED_AT].get(txid) == 0
        return first[BIP30_INDEXED_AT]
    if height in NO_INDEX:
        raise SystemExit(f"a coin at {height}, which takes no index: {txid[::-1].hex()}:{vout}")
    return first[height] + pos[height][txid]


# ---------------------------------------------------------------------------
# Chunks and the tree.
# ---------------------------------------------------------------------------


def cut(records):
    """Chunks of records (F, txid, vout, amount, script), sorted by (F,
    vout), each within the load limit and MAX_CHUNK_BYTES. A transaction's
    coins may span chunks; each chunk starts a group for it."""
    chunks = []
    buf = bytearray()
    coins = 0
    group = None  # [F, the offset of its count field, its coin count]
    i = 0
    while i < len(records):
        f, txid, vout, amount, script = records[i]
        assert vout <= MAX_VOUT and len(script) <= MAX_SCRIPT
        new_group = group is None or group[0] != f
        add = (39 if new_group else 0) + 13 + len(script)
        if coins > 0 and ((coins + 1) * COST_PER_COIN + (len(buf) + add) * COST_PER_BYTE > LOAD_LIMIT or len(buf) + add > MAX_CHUNK_BYTES):
            fix_count(buf, group)
            chunks.append(bytes(buf))
            buf, coins, group = bytearray(), 0, None
            continue
        if new_group:
            fix_count(buf, group)
            buf += struct.pack("<I", f) + txid
            group = [f, len(buf), 0]
            buf += b"\x00\x00\x00"
        buf += vout.to_bytes(3, "little") + amount.to_bytes(8, "little") + len(script).to_bytes(2, "little") + script
        group[2] += 1
        coins += 1
        i += 1
    if coins:
        fix_count(buf, group)
        chunks.append(bytes(buf))
    return chunks


def fix_count(buf, group):
    if group is not None:
        buf[group[1] : group[1] + 3] = group[2].to_bytes(3, "little")


def leaf_hash(chunk):
    return hashlib.sha256(b"\x00" + chunk).digest()


def node_hash(l, r):
    return hashlib.sha256(b"\x01" + l + r).digest()


def root_of(leaves):
    """MTH (RFC 6962, 2.1) over leaf hashes, level by level: an odd node is
    carried up."""
    level = list(leaves)
    while len(level) > 1:
        level = [node_hash(level[i], level[i + 1]) if i + 1 < len(level) else level[i] for i in range(0, len(level), 2)]
    return level[0]


def encode_groups(groups):
    """Snapshot.encodeChunk."""
    out = bytearray()
    for f, txid, coins in groups:
        out += struct.pack("<I", f) + txid + len(coins).to_bytes(3, "little")
        for vout, amount, script in coins:
            out += vout.to_bytes(3, "little") + amount.to_bytes(8, "little") + len(script).to_bytes(2, "little") + script
    return bytes(out)


# ---------------------------------------------------------------------------
# convert
# ---------------------------------------------------------------------------


def convert(args):
    rpc = Rpc()
    os.makedirs(args.out, exist_ok=True)
    heights = None
    if args.heights:
        with open(args.heights) as f:
            heights = {int(x) for x in f.read().split()}
    max_height = args.max_height

    extra = []
    if args.extra:
        with open(args.extra) as f:
            for line in f:
                line = line.rstrip("\n")
                if not line.strip():
                    continue
                # Five fields; the script's hex is empty for an empty script.
                txid, vout, height, amount, script = line.split(" ")
                extra.append((bytes.fromhex(txid)[::-1], int(vout), int(height), None, int(amount), bytes.fromhex(script)))

    def keep_snapshot(h):
        return h <= max_height and (heights is None or h in heights)

    def keep(h):
        return keep_snapshot(h) or (args.expected and h > max_height)

    log(f"reading {args.dump}")
    base, count, coins = read_dump(args.dump, keep)
    tip_info = rpc.call("getblockheader", base[::-1].hex())
    tip = tip_info["height"]
    log(f"the dump: {count:,} coins at height {tip:,} ({base[::-1].hex()})")
    if max_height is None:
        max_height = tip
    assert max_height <= tip

    snap, expected = [], []
    for c in coins:
        if keep_snapshot(c[2]):
            snap.append(c)
        if args.expected and (keep_snapshot(c[2]) or c[2] > max_height):
            expected.append(c)
    log(f"kept {len(snap):,} coins for the snapshot, {len(expected):,} expected")
    snap += extra

    hashes, ntx = chain_counts(rpc, tip, base, os.path.join(args.out, "..", "chain-counts.bin"))
    first = first_indexes(ntx)
    need = {c[2] for c in snap}
    if any(c[2] == BIP30_HELD_AT and c[0] == BIP30_COIN for c in snap):
        need.add(BIP30_INDEXED_AT)
    log(f"the txid positions of {len(need):,} blocks")
    pos = positions(rpc, hashes, need)

    records = []
    seen = set()
    for c in snap:
        key = (c[0], c[1])
        assert key not in seen, f"a coin twice: {c[0][::-1].hex()}:{c[1]}"
        seen.add(key)
        records.append((f_of(c, first, pos), c[0], c[1], c[4], c[5], c[2]))
    records.sort(key=lambda r: (r[0], r[2]))

    # The (F, txid, height) of every transaction, for the checks and the
    # rebase.
    txs = []
    for r in records:
        if not txs or txs[-1][0] != r[0]:
            # The BIP30 coin's height is the indexed block's.
            txs.append((r[0], r[1], BIP30_INDEXED_AT if (r[1] == BIP30_COIN and r[5] == BIP30_HELD_AT) else r[5]))

    index = {
        "tip_height": tip,
        "tip_hash": base[::-1].hex(),
        "height": max_height,
        "hash": hashes[max_height][::-1].hex(),
        "first_index": first[max_height],
        "coins": len(records),
        "transactions": len(txs),
        "sample": [{"f": f, "txid": t[::-1].hex(), "height": h} for f, t, h in txs[:: max(1, len(txs) // 200)]],
        "first_indexes": {str(h): first[h] for h in sorted(need)[:: max(1, len(need) // 200)]},
    }

    for r in records:
        if r[1] == BIP30_COIN and r[5] == BIP30_HELD_AT:
            index["bip30"] = {"f": r[0], "vout": r[2]}

    if args.rebase is not None:
        h0 = args.rebase
        assert h0 <= max_height
        below = [t for t in txs if t[2] < h0]
        renumber = {f: i for i, (f, _, _) in enumerate(below)}
        offset = first[h0] - len(below)
        with open(os.path.join(args.out, "prelude.bin"), "wb") as f:
            for _, t, h in below:
                f.write(t + struct.pack("<I", h))
        records = [((renumber[r[0]] if r[0] < first[h0] else r[0] - offset),) + r[1:] for r in records]
        index["rebase"] = {"root_height": h0, "prelude": len(below), "offset": offset}
        log(f"rebased at {h0:,}: {len(below):,} txids below it")

    chunks = cut([r[:5] for r in records])
    leaves = [leaf_hash(c) for c in chunks]
    root = root_of(leaves)
    with open(os.path.join(args.out, "chunks.bin"), "wb") as f:
        for c in chunks:
            f.write(c)
    offsets = [0]
    for c in chunks:
        offsets.append(offsets[-1] + len(c))
    index.update({"root": root.hex(), "count": len(chunks), "bytes": offsets[-1], "offsets": offsets})
    if args.expected:
        with open(os.path.join(args.out, "expected.bin"), "wb") as f:
            for c in expected:
                f.write(c[0] + struct.pack("<IQH", c[1], c[4], len(c[5])) + c[5])
        index["expected"] = len(expected)
    with open(os.path.join(args.out, "index.json"), "w") as f:
        json.dump(index, f, indent=1)
    log(f"{len(chunks):,} chunks, {offsets[-1]:,} bytes, root {root.hex()}")


# ---------------------------------------------------------------------------
# e2e-prepare
# ---------------------------------------------------------------------------


def fee_rates(txs):
    """A record's seven fee rates (milli-sat/vB) from (fee, vsize) of the
    non-coinbase transactions: min, 10th to 90th percentile by nearest rank,
    max; as BlockEngine.feeRate and BlockEngine.percentiles."""
    rates = sorted(min(fee * 1000 // max(vsize, 1), 2**32 - 1) for fee, vsize in txs)
    if not rates:
        return [0] * 7
    at = lambda q: rates[max((q * len(rates) + 99) // 100, 1) - 1]
    return [rates[0], at(10), at(25), at(50), at(75), at(90), rates[-1]]


def e2e_prepare(args):
    rpc = Rpc()
    os.makedirs(os.path.join(args.out, "blocks"), exist_ok=True)
    extra = []
    stats = {}
    # One branch: the blocks below the tip's hash, walked back by their
    # parent links, so a reorg during the run can't mix two chains.
    chain = {args.tip: rpc.call("getblockhash", args.tip)}
    for h in range(args.tip, args.height, -1):
        chain[h - 1] = rpc.call("getblockheader", chain[h])["previousblockhash"]
    for h in range(args.height, args.tip + 1):
        bh = chain[h]
        raw = bytes.fromhex(rpc.call("getblock", bh, 0))
        with open(os.path.join(args.out, "blocks", f"{h}.bin"), "wb") as f:
            f.write(raw)
        if h == args.height:
            continue
        b = rpc.call("getblock", bh, 3)
        for tx in b["tx"][1:]:
            for vin in tx["vin"]:
                p = vin["prevout"]
                if p["height"] <= args.height:
                    extra.append(f"{vin['txid']} {vin['vout']} {p['height']} {sats(p['value'])} {p['scriptPubKey']['hex']}")
        fees = [sats(tx["fee"]) for tx in b["tx"][1:]]
        total = rpc.call("getblockstats", bh, ["totalfee"])["totalfee"]
        assert total == sum(fees), (h, total, sum(fees))
        stats[h] = {"fees": total, "fee_rates": fee_rates([(f, tx["vsize"]) for f, tx in zip(fees, b["tx"][1:])])}
        log(f"block {h:,}: {len(b['tx']):,} transactions")
    with open(os.path.join(args.out, "extra.txt"), "w") as f:
        f.write("\n".join(extra) + "\n")
    with open(os.path.join(args.out, "blockstats.json"), "w") as f:
        json.dump(stats, f)
    log(f"{len(extra):,} coins spent from at or below {args.height:,}")


# ---------------------------------------------------------------------------
# selftest
# ---------------------------------------------------------------------------


def selftest(_args):
    assert decompress_amount(0) == 0
    for v in (1, 9, 10, 50 * 10**8, 2_100_000_000_000_000, 123_456_789):
        # CompressAmount, as compressor.cpp
        n, e = v, 0
        if n:
            while n % 10 == 0 and e < 9:
                n //= 10
                e += 1
            x = 1 + (n - 1) * 10 + 9 if e == 9 else 1 + (((n // 10) * 9 + n % 10 - 1) * 10 + e)
            assert decompress_amount(x) == v, v
    # The generator point, compressed and back.
    gx = bytes.fromhex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
    gy = bytes.fromhex("483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8")
    assert decompress_script(4, gx) == b"\x41\x04" + gx + gy + b"\xac"
    # Fee rates by nearest rank, as BlockEngine.percentiles.
    assert fee_rates([]) == [0] * 7
    assert fee_rates([(i, 1) for i in range(100, 0, -1)]) == [1000, 10000, 25000, 50000, 75000, 90000, 100000]
    assert fee_rates([(7, 3)]) == [2333] * 7
    # A fixed snapshot: test/Snapshot.test.mo checks the same root.
    groups = [
        (1, bytes(range(32)), [(0, 5_000_000_000, bytes.fromhex("76a914" + "11" * 20 + "88ac"))]),
        (7, bytes(range(32, 64)), [(0, 1, b""), (2, 2**47, b"\x51"), (0xFF_FFFF, 0, bytes(10_000))]),
    ]
    chunks = [encode_groups(groups[:1]), encode_groups(groups[1:]), encode_groups(groups)]
    root = root_of([leaf_hash(c) for c in chunks])
    # cut() agrees with encode_groups().
    recs = [(f, t, v, a, s) for f, t, cs in groups for v, a, s in cs]
    assert cut(recs) == [encode_groups(groups)]
    assert root.hex() == "f16da504e5a9d6a457cc798a43e15209a8fc4afdb303e4f112fd7d7cea2804ec", root.hex()
    print(root.hex())


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("convert")
    c.add_argument("dump")
    c.add_argument("out")
    c.add_argument("--heights")
    c.add_argument("--max-height", type=int)
    c.add_argument("--extra")
    c.add_argument("--rebase", type=int)
    c.add_argument("--expected", action="store_true")
    e = sub.add_parser("e2e-prepare")
    e.add_argument("out")
    e.add_argument("--height", type=int, required=True)
    e.add_argument("--tip", type=int, required=True)
    sub.add_parser("selftest")
    args = p.parse_args()
    {"convert": convert, "e2e-prepare": e2e_prepare, "selftest": selftest}[args.cmd](args)


if __name__ == "__main__":
    main()

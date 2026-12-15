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
      per-transaction fee and weight as BlockEngine.feeRate and
      BlockEngine.percentiles do, and checked, rounded down to whole
      sat/vB, against getblockstats' minfeerate, feerate_percentiles and
      maxfeerate).

  records DUMP WORK [--workers N] [--span H] [--reuse-buckets]
      Every coin of the dump (step 1d), in (F, vout) order, in
      WORK/records.bin, with WORK/records.json (the dump's block, the coin
      and transaction counts, samples for snapshot-check). Memory stays
      bounded: the coins go to files by height (H heights each, default
      1,000), and N processes (default 6) sort one file each, with the
      positions from the node's getblock (verbosity 1) of every block that
      holds a coin. --reuse-buckets: run again from the files by height of
      a run that stopped while sorting.

  cut WORK [--per-coin X]
      The chunks of WORK/records.bin: WORK/chunks.bin and WORK/index.json
      (records.json's fields, the root, the count and each chunk's offset).
      --per-coin replaces Snapshot.mo's COST_PER_COIN, to see what another
      cut would give; the published cut is Snapshot.mo's.

  sample WORK OUT --every K
      A smaller set for PocketIC (step 1d's measurement): every coin of the
      scripts whose SHA-256 is 0 mod K, so each address keeps all its coins,
      rebased at the dump's height, in the layout set-e2e reads
      (OUT/e2e/chunks.bin, index.json, prelude.bin, expected.bin, and the
      dump's block in OUT/blocks).

  digest DUMP OUT [--list B,B,...]
      The set of a dumptxoutset for the comparison with the canister's
      (step 1d; body-uploader/src/set-compare.ts reads the canister's): per
      bucket of coins by the first 2 bytes of the coin's hash, the count
      and the sum of the hashes, in OUT/digest.json. --list: the coins of
      those buckets too (OUT/listed.bin), to find the ones that differ.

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
import multiprocessing
import os
import resource
import shutil
import struct
import sys
import time
import urllib.error
import urllib.request
from decimal import Decimal

# Snapshot.mo's constants: the cut is part of the format.
COST_PER_COIN = 780_000
COST_PER_BYTE = 130
LOAD_LIMIT = 24_000_000_000
MAX_CHUNK_BYTES = 2_000_000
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


class Cutter:
    """Cuts records (F, txid, vout, amount, script), which come sorted by
    (F, vout), into chunks, each within the load limit and MAX_CHUNK_BYTES,
    and hands each chunk to `emit`. A transaction's coins may span chunks;
    each chunk starts a group for it."""

    def __init__(self, emit, per_coin=COST_PER_COIN):
        self.emit = emit
        self.per_coin = per_coin
        self.buf = bytearray()
        self.coins = 0
        self.group = None  # [F, the offset of its count field, its coin count]
        self.last = None

    def add(self, f, txid, vout, amount, script):
        assert vout <= MAX_VOUT and len(script) <= MAX_SCRIPT
        assert self.last is None or self.last < (f, vout), f"not in (F, vout) order at {f}:{vout}"
        self.last = (f, vout)
        while True:
            new_group = self.group is None or self.group[0] != f
            add = (39 if new_group else 0) + 13 + len(script)
            n = len(self.buf) + add
            if self.coins > 0 and ((self.coins + 1) * self.per_coin + n * COST_PER_BYTE > LOAD_LIMIT or n > MAX_CHUNK_BYTES):
                self._flush()
                continue
            break
        if new_group:
            fix_count(self.buf, self.group)
            self.buf += struct.pack("<I", f) + txid
            self.group = [f, len(self.buf), 0]
            self.buf += b"\x00\x00\x00"
        self.buf += vout.to_bytes(3, "little") + amount.to_bytes(8, "little") + len(script).to_bytes(2, "little") + script
        self.group[2] += 1
        self.coins += 1

    def _flush(self):
        fix_count(self.buf, self.group)
        self.emit(bytes(self.buf))
        self.buf, self.coins, self.group = bytearray(), 0, None

    def finish(self):
        if self.coins:
            self._flush()


def cut(records, per_coin=COST_PER_COIN):
    """The chunks of records (F, txid, vout, amount, script), sorted by (F,
    vout), as a list (see Cutter)."""
    chunks = []
    c = Cutter(chunks.append, per_coin)
    for r in records:
        c.add(*r)
    c.finish()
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
# records, cut, sample: the full set (step 1d)
# ---------------------------------------------------------------------------
#
# A bucket file holds the coins of `span` heights, in the dump's order:
#   height u32, vout u32, amount u64, script length u16, txid (32), script.
# records.bin holds every coin in (F, vout) order:
#   F u32, vout u32, amount u64, height u32, script length u16, txid (32),
#   script.
# Little-endian. The height is the coin's, as Core holds it (BIP30's coin:
# 91,842).

BUCKET = struct.Struct("<IIQH")
RECORD = struct.Struct("<IIQIH")

# Set in the parent before the workers fork: the dump chain's block hashes
# (internal order), transaction counts and first indexes, the work dir.
_CHAIN = {}


def read_records(path):
    """(F, vout, amount, height, txid, script) of a records file, in order."""
    if os.path.getsize(path) == 0:
        return
    with open(path, "rb") as fh:
        mm = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        pos, size, head = 0, len(mm), RECORD.size
        while pos < size:
            if pos + head > size:
                raise SystemExit(f"{path}: a truncated record at byte {pos:,}")
            f, vout, amount, height, slen = RECORD.unpack_from(mm, pos)
            end = pos + head + 32 + slen
            if end > size:
                raise SystemExit(f"{path}: a truncated record at byte {pos:,}")
            txid = mm[pos + head : pos + head + 32]
            script = mm[pos + head + 32 : end]
            pos = end
            yield f, vout, amount, height, txid, script


def bucketize(dump, work, span):
    """The dump's coins into WORK/buckets/<n>.bin by height // span. Returns
    the dump's block hash (internal order) and coin count."""
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (min(hard, max(soft, 4096)), hard))
    d = os.path.join(work, "buckets")
    os.makedirs(d, exist_ok=True)
    base, count, coins = read_dump(dump, lambda h: True)
    files, bufs = {}, {}

    def flush(b):
        files[b].write(bufs[b])
        bufs[b] = bytearray()

    t0 = time.time()
    for txid, vout, height, _cb, amount, script in coins:
        b = height // span
        buf = bufs.get(b)
        if buf is None:
            files[b] = open(os.path.join(d, f"{b}.bin"), "wb")
            buf = bufs[b] = bytearray()
        buf += BUCKET.pack(height, vout, amount, len(script))
        buf += txid
        buf += script
        if len(buf) >= 1 << 20:
            flush(b)
    for b in files:
        flush(b)
        files[b].close()
    log(f"  {count:,} coins in {len(files):,} files by height, {time.time() - t0:.0f} s")
    return base, count


def sort_bucket(b):
    """Worker: bucket `b`'s coins with their F, sorted by (F, vout), into
    WORK/sorted/<b>.bin. Returns (b, coins, transactions, sampled
    transactions, BIP30's coin). A SystemExit would kill the worker and hang
    the pool, so every failure is raised as a RuntimeError."""
    try:
        return _sort_bucket(b)
    except BaseException as e:
        raise RuntimeError(f"file {b}: {e}") from None


def _sort_bucket(b):
    hashes, ntx, first, work = _CHAIN["hashes"], _CHAIN["ntx"], _CHAIN["first"], _CHAIN["work"]
    with open(os.path.join(work, "buckets", f"{b}.bin"), "rb") as fh:
        data = fh.read()
    entries = []  # (F placeholder, vout, offset, height, txid)
    by_height = {}
    pos, n, head = 0, len(data), BUCKET.size
    while pos < n:
        if pos + head > n:
            raise SystemExit(f"bucket {b}: a truncated record at byte {pos:,}")
        height, vout, _amount, slen = BUCKET.unpack_from(data, pos)
        if pos + head + 32 + slen > n:
            raise SystemExit(f"bucket {b}: a truncated record at byte {pos:,}")
        txid = data[pos + head : pos + head + 32]
        entries.append((height, txid, vout, pos))
        by_height.setdefault(height, set()).add(txid)
        pos += head + 32 + slen
    if any(h == BIP30_HELD_AT and t == BIP30_COIN for h, t, _, _ in entries):
        by_height.setdefault(BIP30_INDEXED_AT, set())
    rpc = Rpc()
    pos_of = {}
    for h in sorted(by_height):
        blk = rpc.call("getblock", hashes[h][::-1].hex(), 1)
        if blk["height"] != h or len(blk["tx"]) != ntx[h]:
            raise SystemExit(f"block {h:,}: getblock disagrees with the headers")
        idx = {t: i for i, t in enumerate(blk["tx"])}
        need = by_height[h]
        pos_of[h] = {t: idx[t[::-1].hex()] for t in need}
        if h == BIP30_INDEXED_AT:
            pos_of[h][BIP30_COIN] = idx[BIP30_COIN[::-1].hex()]
    keyed = []
    bip30 = None
    for height, txid, vout, at in entries:
        f = f_of((txid, vout, height), first, pos_of)
        if height == BIP30_HELD_AT and txid == BIP30_COIN:
            bip30 = {"f": f, "vout": vout}
        keyed.append((f, vout, at, height))
    keyed.sort()
    out = bytearray()
    sample = []
    last_f = None
    txs = 0
    with open(os.path.join(work, "sorted", f"{b}.bin"), "wb") as fh:
        for i, (f, vout, at, height) in enumerate(keyed):
            _h, _v, amount, slen = BUCKET.unpack_from(data, at)
            txid = data[at + head : at + head + 32]
            out += RECORD.pack(f, vout, amount, height, slen)
            out += txid
            out += data[at + head + 32 : at + head + 32 + slen]
            if f != last_f:
                txs += 1
                last_f = f
                if txs % 5_000 == 1:
                    tx_height = BIP30_INDEXED_AT if (txid == BIP30_COIN and height == BIP30_HELD_AT) else height
                    sample.append({"f": f, "txid": txid[::-1].hex(), "height": tx_height})
            if len(out) >= 1 << 20:
                fh.write(out)
                out = bytearray()
        fh.write(out)
    return b, len(keyed), txs, sample, bip30


def records_cmd(args):
    rpc = Rpc()
    work = args.work
    if BIP30_INDEXED_AT // args.span != BIP30_HELD_AT // args.span:
        raise SystemExit(f"--span {args.span} parts 91,812 and 91,842, which BIP30's coin needs in one file")
    os.makedirs(os.path.join(work, "sorted"), exist_ok=True)
    t0 = time.time()
    if args.reuse_buckets:
        # A run that stopped after the files by height were written.
        with open(args.dump, "rb") as f:
            head = f.read(40)
        base, count = head[:32], struct.unpack_from("<Q", head, 32)[0]
        log(f"reusing the files by height in {work}/buckets")
    else:
        log(f"reading {args.dump} into files of {args.span:,} heights")
        base, count = bucketize(args.dump, work, args.span)
    t1 = time.time()
    tip = rpc.call("getblockheader", base[::-1].hex())["height"]
    log(f"the dump: {count:,} coins at height {tip:,} ({base[::-1].hex()})")
    hashes, ntx = chain_counts(rpc, tip, base, os.path.join(work, "chain-counts.bin"))
    first = first_indexes(ntx)
    _CHAIN.update(hashes=hashes, ntx=ntx, first=first, work=work)
    buckets = sorted(int(x[:-4]) for x in os.listdir(os.path.join(work, "buckets")))
    log(f"sorting {len(buckets):,} files with {args.workers} processes")
    t2 = time.time()
    coins = txs = 0
    sample, bip30 = [], None
    out = os.path.join(work, "records.bin")
    with open(out, "wb") as dst, multiprocessing.get_context("fork").Pool(args.workers) as pool:
        for k, (b, c, t, s, x) in enumerate(pool.imap(sort_bucket, buckets)):
            src = os.path.join(work, "sorted", f"{b}.bin")
            with open(src, "rb") as fh:
                shutil.copyfileobj(fh, dst, 1 << 24)
            os.remove(src)
            coins += c
            txs += t
            sample += s
            bip30 = bip30 or x
            if k % 50 == 0 or k == len(buckets) - 1:
                log(f"  {k + 1:,} of {len(buckets):,} files, heights to {(b + 1) * args.span - 1:,}: {coins:,} coins, {time.time() - t2:.0f} s")
    if coins != count:
        raise SystemExit(f"sorted {coins:,} coins, the dump has {count:,}")
    shutil.rmtree(os.path.join(work, "buckets"))
    step = max(1, len(sample) // 200)
    meta = {
        "tip_height": tip,
        "tip_hash": base[::-1].hex(),
        "height": tip,
        "hash": base[::-1].hex(),
        "first_index": first[tip],
        "coins": coins,
        "transactions": txs,
        "sample": sample[::step],
        "first_indexes": {str(h): first[h] for h in range(0, tip + 1, max(1, (tip + 1) // 200))},
        "seconds": {"bucket": round(t1 - t0), "sort": round(time.time() - t2)},
    }
    if bip30:
        meta["bip30"] = bip30
    with open(os.path.join(work, "records.json"), "w") as f:
        json.dump(meta, f, indent=1)
    log(f"{coins:,} coins of {txs:,} transactions in {out}, {time.time() - t0:.0f} s")


def write_chunks(records, out, per_coin):
    """Cuts `records` (F, txid, vout, amount, script) into OUT/chunks.bin.
    Returns the root, the count and the offsets."""
    leaves, offsets = [], [0]
    with open(os.path.join(out, "chunks.bin"), "wb") as fh:

        def emit(chunk):
            fh.write(chunk)
            leaves.append(leaf_hash(chunk))
            offsets.append(offsets[-1] + len(chunk))

        c = Cutter(emit, per_coin)
        for r in records:
            c.add(*r)
        c.finish()
    return root_of(leaves), len(leaves), offsets


def cut_cmd(args):
    work = args.work
    with open(os.path.join(work, "records.json")) as f:
        meta = json.load(f)
    t0 = time.time()
    recs = ((f, txid, vout, amount, script) for f, vout, amount, _h, txid, script in read_records(os.path.join(work, "records.bin")))
    root, count, offsets = write_chunks(recs, work, args.per_coin)
    meta.update(
        {
            "root": root.hex(),
            "count": count,
            "bytes": offsets[-1],
            "offsets": offsets,
            "cut": {"per_coin": args.per_coin, "per_byte": COST_PER_BYTE, "limit": LOAD_LIMIT, "max_bytes": MAX_CHUNK_BYTES},
        }
    )
    with open(os.path.join(work, "index.json"), "w") as f:
        json.dump(meta, f)
    log(f"{count:,} chunks, {offsets[-1]:,} bytes, root {root.hex()}, {time.time() - t0:.0f} s")


def sample_cmd(args):
    rpc = Rpc()
    with open(os.path.join(args.work, "records.json")) as f:
        meta = json.load(f)
    s = meta["height"]
    k = args.every
    out = os.path.join(args.out, "e2e")
    os.makedirs(out, exist_ok=True)
    os.makedirs(os.path.join(args.out, "blocks"), exist_ok=True)
    # The dump's block, whose body the harness pushes as its root's.
    with open(os.path.join(args.out, "blocks", f"{s}.bin"), "wb") as f:
        f.write(bytes.fromhex(rpc.call("getblock", meta["hash"], 0)))
    kept = []
    seen = {}
    for f_, vout, amount, height, txid, script in read_records(os.path.join(args.work, "records.bin")):
        key = bytes(script)
        x = seen.get(key)
        if x is None:
            x = int.from_bytes(hashlib.sha256(key).digest()[:8], "little") % k == 0
            if len(seen) < 5_000_000:
                seen[key] = x
        if x:
            kept.append((f_, bytes(txid), vout, amount, key, height))
    log(f"kept {len(kept):,} coins: every coin of 1 in {k} scripts")
    # Rebased at s, as `convert --rebase s`: the txids below s take 0, 1, ...
    below = []
    for r in kept:
        h = BIP30_INDEXED_AT if (r[1] == BIP30_COIN and r[5] == BIP30_HELD_AT) else r[5]
        if h < s and (not below or below[-1][0] != r[0]):
            below.append((r[0], r[1], h))
    renumber = {f_: i for i, (f_, _, _) in enumerate(below)}
    offset = meta["first_index"] - len(below)
    with open(os.path.join(out, "prelude.bin"), "wb") as f:
        for _, t, h in below:
            f.write(t + struct.pack("<I", h))
    recs = [(renumber[r[0]] if r[0] < meta["first_index"] else r[0] - offset, r[1], r[2], r[3], r[4]) for r in kept]
    root, count, offsets = write_chunks(recs, out, COST_PER_COIN)
    with open(os.path.join(out, "expected.bin"), "wb") as f:
        for r in kept:
            f.write(r[1] + struct.pack("<IQH", r[2], r[3], len(r[4])) + r[4])
    index = {
        "tip_height": s,
        "tip_hash": meta["hash"],
        "height": s,
        "hash": meta["hash"],
        "coins": len(kept),
        "every": k,
        "rebase": {"root_height": s, "prelude": len(below), "offset": offset},
        "root": root.hex(),
        "count": count,
        "bytes": offsets[-1],
        "offsets": offsets,
        "expected": len(kept),
    }
    with open(os.path.join(out, "index.json"), "w") as f:
        json.dump(index, f)
    log(f"{count:,} chunks, {offsets[-1]:,} bytes, {len(below):,} txids below {s:,}, root {root.hex()}")


# ---------------------------------------------------------------------------
# digest: the set, for the comparison with the canister's (step 1d)
# ---------------------------------------------------------------------------

DIGEST_BUCKETS = 1 << 16


def coin_hash(txid, vout, amount, script):
    """SHA-256 of txid (internal order), vout (4 LE), amount (8 LE) and the
    script: the coin as set-compare.ts hashes the canister's dump_page."""
    return hashlib.sha256(txid + struct.pack("<IQ", vout, amount) + script).digest()


def digest_cmd(args):
    """Per bucket of coins (the first 2 bytes of the coin's hash): the count
    and the sum of the hashes (little-endian, mod 2^256). Two sets with the
    same digests are the same set, but for a collision. With --list, the
    coins of the given buckets too, to find what differs."""
    os.makedirs(args.out, exist_ok=True)
    base, count, coins = read_dump(args.dump, lambda _h: True)
    wanted = {int(b) for b in args.list.split(",")} if args.list else set()
    listed = open(os.path.join(args.out, "listed.bin"), "wb") if wanted else None
    counts = [0] * DIGEST_BUCKETS
    sums = [0] * DIGEST_BUCKETS
    t0 = time.time()
    for txid, vout, _height, _cb, amount, script in coins:
        h = coin_hash(txid, vout, amount, script)
        b = (h[0] << 8) | h[1]
        counts[b] += 1
        sums[b] += int.from_bytes(h, "little")
        if b in wanted:
            listed.write(txid + struct.pack("<IQH", vout, amount, len(script)) + script)
    if listed:
        listed.close()
    m = 1 << 256
    with open(os.path.join(args.out, "digest.json"), "w") as f:
        json.dump(
            {
                "hash": base[::-1].hex(),
                "coins": count,
                "listed": sorted(wanted),
                "buckets": [f"{c}:{s % m:064x}" for c, s in zip(counts, sums)],
            },
            f,
        )
    log(f"{count:,} coins digested into {DIGEST_BUCKETS:,} buckets, {time.time() - t0:.0f} s")


# ---------------------------------------------------------------------------
# e2e-prepare
# ---------------------------------------------------------------------------


def fee_rates(txs):
    """A record's seven fee rates (milli-sat/vB) from (fee, weight) of the
    non-coinbase transactions, as Core's getblockstats but not rounded to
    whole sat/vB: each rate fee * 4,000 // weight; min, the 10th to 90th
    percentile by weight (CalculatePercentilesByWeight), max; as
    BlockEngine.feeRate and BlockEngine.percentiles."""
    pairs = sorted(((min(fee * 4000 // weight, 2**32 - 1) if weight else 0), weight) for fee, weight in txs)
    if not pairs:
        return [0] * 7
    total = sum(w for _, w in pairs)
    shares = [(1, 10), (1, 4), (1, 2), (3, 4), (9, 10)]
    at, cumulative = [], 0
    for rate, weight in pairs:
        cumulative += weight
        while len(at) < 5 and cumulative * shares[len(at)][1] >= total * shares[len(at)][0]:
            at.append(rate)
    at += [pairs[-1][0]] * (5 - len(at))
    return [pairs[0][0]] + at + [pairs[-1][0]]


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
        bs = rpc.call("getblockstats", bh, ["totalfee", "minfeerate", "feerate_percentiles", "maxfeerate"])
        total = bs["totalfee"]
        assert total == sum(fees), (h, total, sum(fees))
        core = [min(r, (2**32 - 1) // 1000) for r in [bs["minfeerate"]] + bs["feerate_percentiles"] + [bs["maxfeerate"]]]
        rates = fee_rates([(f, tx["weight"]) for f, tx in zip(fees, b["tx"][1:])])
        assert core == [r // 1000 for r in rates], (h, core, rates)
        stats[h] = {"fees": total, "fee_rates": rates}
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
    # Fee rates as Core's getblockstats, as BlockEngine.percentiles.
    assert fee_rates([]) == [0] * 7
    assert fee_rates([(i, 4) for i in range(100, 0, -1)]) == [1000, 10000, 25000, 50000, 75000, 90000, 100000]
    assert fee_rates([(7, 12)]) == [2333] * 7
    # By weight, not by count: one heavy transaction takes the middle.
    assert fee_rates([(25, 100), (50, 100), (50000, 4000), (75, 100), (2250, 100)]) == [1000, 50000, 50000, 50000, 50000, 50000, 90000]
    # Block 759,892 (test/BlockEngine.test.mo): mempool.space's feeRange is
    # [1, 2, 2, 9, 33, 45, 100].
    b759892 = [(19300, 767), (5144, 449), (18418, 2175), (1912, 712), (2223, 984), (852, 437), (895, 564), (643, 442), (355, 609), (409, 708), (380, 755), (289, 573), (205, 806)]
    assert fee_rates(b759892) == [1017, 2013, 2310, 9036, 33872, 45826, 100651]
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
    # A cut by coins: each chunk ends where one more coin would pass the
    # limit, and a transaction's coins span chunks with its header repeated.
    small = cut(recs, per_coin=LOAD_LIMIT // 2)
    t7 = groups[1][1]
    assert small == [encode_groups(groups[:1])] + [encode_groups([(7, t7, [c])]) for c in groups[1][2]], "a cut of one coin a chunk"
    two = cut(recs, per_coin=LOAD_LIMIT // 3)
    assert two == [encode_groups([groups[0], (7, t7, groups[1][2][:1])]), encode_groups([(7, t7, groups[1][2][1:])])], "a cut of two coins a chunk"
    # The records file reads back what was written.
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "records.bin")
        with open(path, "wb") as f:
            for fi, t, v, a, sc in recs:
                f.write(RECORD.pack(fi, v, a, 100 + fi, len(sc)) + t + sc)
        back = [(fi, bytes(t), v, a, bytes(sc)) for fi, v, a, _h, t, sc in read_records(path)]
        assert back == recs, back
        # A file cut short within its last record is refused, not read as a
        # shorter script.
        with open(path, "r+b") as f:
            f.truncate(os.path.getsize(path) - 1)
        try:
            list(read_records(path))
            raise AssertionError("a truncated record was read")
        except SystemExit as e:
            assert "truncated" in str(e), e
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
    r = sub.add_parser("records")
    r.add_argument("dump")
    r.add_argument("work")
    r.add_argument("--workers", type=int, default=6)
    r.add_argument("--span", type=int, default=1_000)
    r.add_argument("--reuse-buckets", action="store_true")
    k = sub.add_parser("cut")
    k.add_argument("work")
    k.add_argument("--per-coin", type=int, default=COST_PER_COIN)
    m = sub.add_parser("sample")
    m.add_argument("work")
    m.add_argument("out")
    m.add_argument("--every", type=int, required=True)
    g = sub.add_parser("digest")
    g.add_argument("dump")
    g.add_argument("out")
    g.add_argument("--list")
    sub.add_parser("selftest")
    args = p.parse_args()
    cmds = {"convert": convert, "e2e-prepare": e2e_prepare, "records": records_cmd, "cut": cut_cmd, "sample": sample_cmd, "digest": digest_cmd, "selftest": selftest}
    cmds[args.cmd](args)


if __name__ == "__main__":
    main()

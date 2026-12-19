#!/usr/bin/env python3
"""Gate A's replay data, read from bitcoind over JSON-RPC (read-only).

Runs on the node, from stdin, with the RPC settings in its environment
(BTC_RPC_HOST, BTC_RPC_PORT, BTC_RPC_USER, BTC_RPC_PASSWORD), and writes
one JSON document to stdout; nothing is written on the node:

  ssh NODE "bash -c 'source <(grep ^export\\ BTC_RPC_ ~/scripts/relay.sh); \
    exec python3 - mempool 4000'" < capture.py > mempool.json
  ssh NODE "... exec python3 - block HEIGHT" < capture.py > block-HEIGHT.json

mempool N: the tip (height, hash, the last 11 blocks' times), the N
  newest mempool transactions with their in-mempool ancestors, parents
  first (raw hex, first-seen time), the confirmed coins they spend
  (gettxout, the UTXO set at the tip), and the median time past at the
  heights their BIP68 time locks ask about.
block H: block H's raw bytes (hex), and the coin each input spends
  (getblock verbosity 3).
blocks H N: blocks H to H+N-1 as `block` gives them, the tip before them
  (H-1: hash, the last 11 blocks' times), and the median time past at the
  heights their inputs' BIP68 time locks ask about.
has HASH...: per block hash, its height, its confirmations (-1 off the
  active chain) and whether bitcoind holds the block itself (a stale one
  it never downloaded has a header only).
reorg HASH: a one-block reorg, for headers_test.py: the stale block HASH
  as `block` gives it, the two blocks of the active chain from its height
  on, and the tip below them (its hash and the last 11 blocks' times).
"""
import base64, decimal, json, os, sys, urllib.error, urllib.request

# The RPC's credentials go over plain HTTP: only to the loopback address,
# unless BTC_RPC_ALLOW_PLAIN_HTTP=1 says the host is on this machine too
# (a container's name, such as bitcoin.dappnode). For a node elsewhere,
# run this on the node, as above, or through an SSH tunnel to its loopback.
HOST = os.environ["BTC_RPC_HOST"]
if HOST not in ("127.0.0.1", "localhost", "::1") and os.environ.get("BTC_RPC_ALLOW_PLAIN_HTTP") != "1":
    raise SystemExit("BTC_RPC_HOST must be the loopback address (or set BTC_RPC_ALLOW_PLAIN_HTTP=1 for a host on this machine)")
URL = f"http://{'[::1]' if HOST == '::1' else HOST}:{os.environ['BTC_RPC_PORT']}/"
AUTH = base64.b64encode(f"{os.environ['BTC_RPC_USER']}:{os.environ['BTC_RPC_PASSWORD']}".encode()).decode()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is an error: the Authorization header goes nowhere else."""
    def redirect_request(self, *args, **kwargs):
        return None


# No proxy from the environment (it would see the Authorization header).
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)


def post(body):
    req = urllib.request.Request(URL, data=json.dumps(body).encode(), headers={"Authorization": "Basic " + AUTH, "Content-Type": "application/json"})
    try:
        with OPENER.open(req, timeout=300) as r:
            return json.loads(r.read(), parse_float=decimal.Decimal)
    except urllib.error.HTTPError as e:
        # A JSON-RPC 1.0 call that fails comes back as HTTP 500 with the
        # error in its body: that reply. Anything else (no JSON reply:
        # authentication, a proxy) stays an error.
        try:
            r = json.loads(e.read(), parse_float=decimal.Decimal)
        except ValueError:
            raise e
        if not isinstance(r, dict) or not r.get("error"):
            raise e
        return r


def rpc(method, *params):
    r = post({"jsonrpc": "1.0", "id": 0, "method": method, "params": list(params)})
    if r.get("error"):
        raise SystemExit(f"{method}: {r['error']}")
    return r["result"]


def batch(calls, size=500):
    out = []
    for i in range(0, len(calls), size):
        part = calls[i:i + size]
        rs = post([{"jsonrpc": "1.0", "id": j, "method": m, "params": list(p)} for j, (m, p) in enumerate(part)])
        rs.sort(key=lambda r: r["id"])
        out += [r["result"] if not r.get("error") else None for r in rs]
    return out


def sats(v):
    return int((decimal.Decimal(v) * 100_000_000).to_integral_value())


def mempool(n):
    tip = rpc("getblockcount")
    tip_hash = rpc("getblockhash", tip)
    hashes = batch([("getblockhash", (h,)) for h in range(tip - 10, tip + 1)])
    hdrs = batch([("getblockheader", (h,)) for h in hashes])
    times = [h["time"] for h in hdrs]
    pool = rpc("getrawmempool", True)
    newest = sorted(pool, key=lambda t: pool[t]["time"])[-n:]
    chosen, stack = set(), list(newest)
    while stack:
        t = stack.pop()
        if t in chosen or t not in pool:
            continue
        chosen.add(t)
        stack += pool[t]["depends"]
    # Parents first, then by first-seen time.
    order, seen = [], set()

    def visit(t):
        if t in seen:
            return
        seen.add(t)
        for p in sorted(pool[t]["depends"], key=lambda p: pool[p]["time"] if p in pool else 0):
            if p in chosen:
                visit(p)
        order.append(t)

    for t in sorted(chosen, key=lambda t: (pool[t]["time"], t)):
        visit(t)
    raws = batch([("getrawtransaction", (t,)) for t in order])
    decoded = batch([("decoderawtransaction", (r,)) for r in raws])
    txs, wanted, locks = [], [], []
    for t, r, d in zip(order, raws, decoded):
        if r is None or d is None:
            continue
        txs.append({"txid": t, "hex": r, "time": pool[t]["time"]})
        for vin in d["vin"]:
            if vin["txid"] not in chosen:
                wanted.append((vin["txid"], vin["vout"]))
                s = vin["sequence"]
                if d["version"] >= 2 and s & 0x8000_0000 == 0 and s & 0x40_0000 != 0:
                    locks.append((vin["txid"], vin["vout"]))
    outs = batch([("gettxout", (t, v, False)) for t, v in wanted])
    coins, heights = [], {}
    for (t, v), o in zip(wanted, outs):
        if o is None:
            continue  # spent meanwhile, or not confirmed: the replay rejects its spender
        if o["bestblock"] != tip_hash:
            raise SystemExit("a block came during the capture: run it again")
        h = tip - o["confirmations"] + 1
        coins.append([t, v, sats(o["value"]), o["scriptPubKey"]["hex"], h, bool(o["coinbase"])])
        heights[(t, v)] = h
    lock_heights = sorted({max(heights[k], 1) - 1 for k in locks if k in heights})
    lh = batch([("getblockhash", (h,)) for h in lock_heights])
    lhd = batch([("getblockheader", (h,)) for h in lh])
    mtps = [[h, hh, d["mediantime"]] for h, hh, d in zip(lock_heights, lh, lhd)]
    return {"tip": tip, "tip_hash": tip_hash, "times": times, "mempool_size": len(pool), "txs": txs, "coins": coins, "mtps": mtps}


def blocks(first, count):
    """Blocks first..first+count-1, and the tip before them: what a replay
    needs to push their transactions as mempool ones at that tip and then
    apply the blocks."""
    tip = first - 1
    hashes = batch([("getblockhash", (h,)) for h in range(tip - 10, tip + 1)])
    hdrs = batch([("getblockheader", (h,)) for h in hashes])
    out = {"tip": tip, "tip_hash": hashes[-1], "times": [h["time"] for h in hdrs], "blocks": []}
    lock_heights = set()
    for height in range(first, first + count):
        b = block(height)
        full = rpc("getblock", b["hash"], 3)
        for tx in full["tx"][1:]:
            for vin in tx["vin"]:
                s = vin["sequence"]
                if tx["version"] >= 2 and s & 0x8000_0000 == 0 and s & 0x40_0000 != 0 and vin["prevout"]["height"] <= tip:
                    lock_heights.add(max(vin["prevout"]["height"], 1) - 1)
        out["blocks"].append(b)
    lh = sorted(lock_heights)
    hh = batch([("getblockhash", (h,)) for h in lh])
    hd = batch([("getblockheader", (h,)) for h in hh])
    out["mtps"] = [[h, x, d["mediantime"]] for h, x, d in zip(lh, hh, hd)]
    return out


def block(height):
    return block_by_hash(rpc("getblockhash", height), height)


def has(hashes):
    out = []
    for h in hashes:
        hdr = rpc("getblockheader", h)
        r = post({"jsonrpc": "1.0", "id": 0, "method": "getblock", "params": [h, 1]})
        err = r.get("error")
        # A header without its block: RPC_MISC_ERROR, "Block not available
        # (...)" or "Block not found on disk". Any other error stops.
        if err and not (err.get("code") == -1 and str(err.get("message", "")).startswith("Block not")):
            raise SystemExit(f"getblock {h}: {err}")
        out.append({"hash": h, "height": hdr["height"], "confirmations": hdr["confirmations"], "block": not err})
    return out


def reorg(stale):
    s = rpc("getblockheader", stale)
    if s["confirmations"] != -1:
        raise SystemExit(f"{stale} is on the active chain: not a stale block")
    height, tip_hash = s["height"], s["previousblockhash"]
    tip = height - 1
    # The tip's last 11 times, down its own links.
    hdrs, h = [], tip_hash
    for _ in range(11):
        hdrs.append(rpc("getblockheader", h))
        h = hdrs[-1].get("previousblockhash")
    hdrs.reverse()
    if hdrs[-1]["confirmations"] < 0:
        raise SystemExit(f"the stale block's parent {tip_hash} left the active chain too: not a one-block reorg")
    stale_block, w, w1 = block_by_hash(stale, height), block(height), block(height + 1)
    parent = lambda b: bytes.fromhex(b["raw"][8:72])[::-1].hex()
    # Two children of the tip, and the second active block on the first:
    # bitcoind's chain didn't move between the reads.
    if parent(stale_block) != tip_hash or w["hash"] == stale or parent(w) != tip_hash or parent(w1) != w["hash"]:
        raise SystemExit("the capture doesn't make a one-block reorg on %s (the active chain moved meanwhile?): stale %s, active %s and %s"
                         % (tip_hash, stale, w["hash"], w1["hash"]))
    return {"tip": tip, "tip_hash": tip_hash, "times": [h["time"] for h in hdrs],
            "stale": [stale_block], "blocks": [w, w1]}


def block_by_hash(h, height):
    raw = rpc("getblock", h, 0)
    full = rpc("getblock", h, 3)
    prevouts = []
    for tx in full["tx"][1:]:
        for vin in tx["vin"]:
            p = vin["prevout"]
            prevouts.append([vin["txid"], vin["vout"], sats(p["value"]), p["scriptPubKey"]["hex"], p["height"], bool(p["generated"])])
    return {"height": height, "hash": h, "raw": raw, "prevouts": prevouts, "tx_count": len(full["tx"])}


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "mempool":
        out = mempool(int(sys.argv[2]))
    elif mode == "blocks":
        out = blocks(int(sys.argv[2]), int(sys.argv[3]))
    elif mode == "has":
        out = has(sys.argv[2:])
    elif mode == "reorg":
        out = reorg(sys.argv[2])
    else:
        out = block(int(sys.argv[2]))
    json.dump(out, sys.stdout, default=str)

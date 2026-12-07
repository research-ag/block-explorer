#!/usr/bin/env python3
"""Read the witness reserved value of mainnet's coinbases from a Bitcoin Core node.

This is the scan behind Coinbases.knownReserved (src/block_explorer/Coinbases.mo):
every committed coinbase has a zero reserved value, except at P2POOL_HEIGHTS.
Run it to extend RESERVED_SCANNED_TO, or to check the table.

Usage:  scan-reserved.py FROM TO [HEIGHT...]
  FROM, TO  the heights to scan, inclusive; TO may be `tip-6` (six blocks
            below the node's tip, out of reach of any real reorg)
  HEIGHT    single heights to read as well, e.g. the known P2Pool ones

Prints `NONZERO height block_hash coinbase_txid reserved` for every coinbase
whose reserved value isn't zero, `ODD ...` for a coinbase witness that isn't
one 32-byte item, and a summary line.

The node is reached with BTC_RPC_HOST (127.0.0.1), BTC_RPC_PORT (8332),
BTC_RPC_USER and BTC_RPC_PASSWORD from the environment. Works without
-txindex: getrawtransaction is given the block hash.
"""
import base64
import http.client
import json
import os
import sys

user = os.environ.get("BTC_RPC_USER", "")
password = os.environ.get("BTC_RPC_PASSWORD", "")
auth = base64.b64encode(f"{user}:{password}".encode()).decode()
conn = http.client.HTTPConnection(
    os.environ.get("BTC_RPC_HOST") or "127.0.0.1",
    int(os.environ.get("BTC_RPC_PORT") or 8332),
    timeout=120,
)


def rpc(method, *params):
    conn.request(
        "POST", "/",
        json.dumps({"jsonrpc": "1.0", "id": 0, "method": method, "params": list(params)}),
        {"Authorization": "Basic " + auth, "Content-Type": "application/json"},
    )
    resp = conn.getresponse()
    body = resp.read()
    if not body:
        raise SystemExit(f"{method}: HTTP {resp.status}")
    r = json.loads(body)
    if r.get("error"):
        raise SystemExit(f"{method}: {r['error']}")
    return r["result"]


def main():
    if len(sys.argv) < 3:
        raise SystemExit(__doc__)
    tip = rpc("getblockcount")
    lo = int(sys.argv[1])
    hi = tip - 6 if sys.argv[2] == "tip-6" else int(sys.argv[2])
    heights = [int(x) for x in sys.argv[3:]] + list(range(lo, hi + 1))
    print(f"tip {tip}; reading {len(heights)} heights, range {lo}..{hi}", flush=True)
    no_witness = nonzero = 0
    for h in heights:
        block_hash = rpc("getblockhash", h)
        txids = rpc("getblock", block_hash, 1)["tx"]
        cb = rpc("getrawtransaction", txids[0], True, block_hash)
        w = cb["vin"][0].get("txinwitness")
        if not w:
            no_witness += 1
            continue
        if len(w) != 1 or len(w[0]) != 64:
            print(f"ODD {h} {block_hash} {cb['txid']} {w}", flush=True)
        elif w[0] != "0" * 64:
            nonzero += 1
            print(f"NONZERO {h} {block_hash} {cb['txid']} {w[0]}", flush=True)
    print(f"done: {len(heights)} heights, {no_witness} without a coinbase witness, {nonzero} non-zero", flush=True)


main()

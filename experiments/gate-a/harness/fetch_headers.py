#!/usr/bin/env python3
"""Real mainnet headers for headers_test.py, from an Esplora API.

  python3 fetch_headers.py FROM TO OUT.json [API]

Reads `/blocks/:start_height` (10 blocks a page, newest first) for heights
FROM..TO and writes {"from": FROM, "headers": [hex, ...]}, each header put
together from its fields and checked against its hash. API is
block_explorer's by default (queries only).
"""
import concurrent.futures
import hashlib
import json
import struct
import sys
import urllib.request

API = "https://5alk6-kyaaa-aaaag-ay2sq-cai.raw.icp0.io/api"


def page(api, start):
    with urllib.request.urlopen("%s/blocks/%d" % (api, start), timeout=60) as r:
        return json.load(r)


def raw_of(b):
    return (struct.pack("<I", b["version"]) + bytes.fromhex(b["previousblockhash"])[::-1]
            + bytes.fromhex(b["merkle_root"])[::-1] + struct.pack("<III", b["timestamp"], b["bits"], b["nonce"]))


def main():
    lo, hi, out = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
    api = sys.argv[4] if len(sys.argv) > 4 else API
    starts = list(range(hi, lo - 1, -10))
    got = {}
    with concurrent.futures.ThreadPoolExecutor(4) as ex:
        for blocks in ex.map(lambda s: page(api, s), starts):
            for b in blocks:
                raw = raw_of(b)
                if hashlib.sha256(hashlib.sha256(raw).digest()).digest()[::-1].hex() != b["id"]:
                    raise SystemExit("block %d: the header doesn't hash to %s" % (b["height"], b["id"]))
                got[b["height"]] = raw.hex()
    missing = [h for h in range(lo, hi + 1) if h not in got]
    if missing:
        raise SystemExit("missing heights: %r" % missing[:10])
    json.dump({"from": lo, "headers": [got[h] for h in range(lo, hi + 1)]}, open(out, "w"))
    print("%d headers, %d..%d" % (hi - lo + 1, lo, hi))


if __name__ == "__main__":
    main()

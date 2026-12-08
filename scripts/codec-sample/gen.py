# The fetched sample as Motoko batches of PER transactions (run.sh): per
# transaction its place (height:index), height, block hash, block time,
# bytes as hex (split from the raw block), each input's prevout (value,
# script hex) from Blockstream's JSON, whether it's a coinbase, and the
# JSON verbatim, as one element of the /block/:hash/txs page.
import json, os, sys, glob
DATA, OUT, PER = sys.argv[1], sys.argv[2], int(sys.argv[3])
MAXJ = int(sys.argv[4]) if len(sys.argv) > 4 else 3_000_000

def varint(b, i):
    x = b[i]
    if x < 0xfd: return x, i + 1
    n = {0xfd: 2, 0xfe: 4, 0xff: 8}[x]
    return int.from_bytes(b[i+1:i+1+n], "little"), i + 1 + n

def split(raw):
    i = 80
    n, i = varint(raw, i)
    txs = []
    for _ in range(n):
        s = i
        i += 4
        seg = raw[i] == 0 and raw[i+1] == 1
        if seg: i += 2
        nin, i = varint(raw, i)
        for _ in range(nin):
            i += 36
            l, i = varint(raw, i); i += l + 4
        nout, i = varint(raw, i)
        for _ in range(nout):
            i += 8
            l, i = varint(raw, i); i += l
        if seg:
            for _ in range(nin):
                k, i = varint(raw, i)
                for _ in range(k):
                    l, i = varint(raw, i); i += l
        i += 4
        txs.append(raw[s:i])
    assert i == len(raw)
    return txs

def spans(text):
    d = json.JSONDecoder()
    out, i = [], 1
    while text[i] != "]":
        obj, j = d.raw_decode(text, i)
        out.append((obj, text[i:j]))
        i = j + 1 if text[j] == "," else j
    return out

def esc(s): return s.replace("\\", "\\\\").replace('"', '\\"')

rows, skipped = [], 0
for f in sorted(glob.glob(os.path.join(DATA, "block-height_*"))):
    h = int(f.rsplit("_", 1)[1])
    hsh = open(f).read().strip()
    blk = json.load(open(os.path.join(DATA, f"block_{hsh}")))
    txs = split(open(os.path.join(DATA, f"block_{hsh}_raw"), "rb").read())
    for p in sorted(glob.glob(os.path.join(DATA, f"block_{hsh}_txs_*"))):
        start = int(p.rsplit("_", 1)[1])
        for k, (obj, text) in enumerate(spans(open(p).read())):
            if len(text) > MAXJ: skipped += 1; continue
            hexs = txs[start + k].hex()
            cb = obj["vin"][0]["is_coinbase"]
            prev = [] if cb else [(v["prevout"]["value"], v["prevout"]["scriptpubkey"]) for v in obj["vin"]]
            rows.append((f"{h}:{start+k}", h, hsh, blk["timestamp"], hexs, prev, cb, text))
os.makedirs(OUT, exist_ok=True)
for b in range(0, len(rows), PER):
    with open(os.path.join(OUT, f"Batch{b // PER}.mo"), "w") as o:
        o.write("module {\n  public let TXS : [(Text, Nat, Text, Nat32, Text, [(Nat, Text)], Bool, Text)] = [\n")
        for (l, h, hsh, t, hexs, prev, cb, text) in rows[b:b+PER]:
            ps = ", ".join(f'({v}, "{s}")' for v, s in prev)
            o.write(f'    ("{l}", {h}, "{hsh}", {t}, "{hexs}", [{ps}], {"true" if cb else "false"}, "{esc(text)}"),\n')
        o.write("  ];\n}\n")
print(len(rows), "transactions,", skipped, "skipped (JSON over", MAXJ, "bytes),", (len(rows) + PER - 1) // PER, "batches")

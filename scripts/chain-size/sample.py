#!/usr/bin/env python3
"""Measure the chain's bytes by field, and the bytes of a compacted form, on a block sample.

The measurement behind docs/history-store-spec.md ("Size estimates"). Reads every
STEP-th block from a Bitcoin Core node (heights OFFSET, OFFSET + STEP, ...), parses
it, and counts:
  - raw bytes by field (B), counts (C), input classes and output types;
  - the bytes of the spec's compacted encoding (K), in one of two modes:
      lossless  every byte kept (the full-coverage variant);
      pruned    witnesses dropped (the pruned variants; signatures and OP_RETURN
                data are taken out afterwards by estimate.py, from the counts here).
Per-script data (script records, revealed pubkeys and redeem scripts) is counted
before deduplication (K["per_script_*"]); estimate.py applies the reuse rate.
Per 50,000-block era it keeps the same counters, for the growth rate.

Usage:  sample.py {lossless|pruned} STEP OFFSET OUT.json [TIP]
TIP, the last height sampled, defaults to the node's tip; the spec's runs used 980664.
The node is reached with BTC_RPC_HOST (127.0.0.1), BTC_RPC_PORT (8332),
BTC_RPC_USER and BTC_RPC_PASSWORD from the environment. The RPC is plain HTTP with
Basic authentication, so only a loopback host is accepted: reach a remote node
through an SSH tunnel to a local port.
Input classes go by the scriptSig and witness shapes alone (no prevouts are read);
the spec's store classifies by the spent output instead, which only nonstandard
spends can tell apart. The pruned mode drops the witness, its pubkeys and witness
scripts included, as the spec's pruned variants do.
Every 100th block (STEP 100) of 980,664 took under 5 minutes on the node.
"""
import base64, http.client, json, os, sys, time, zlib
from collections import Counter

MODE, STEP, OFF, OUT = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
TIP = int(sys.argv[5]) if len(sys.argv) > 5 else None
assert MODE in ("lossless", "pruned"), MODE
PRUNED = MODE == "pruned"
HOST = os.environ.get("BTC_RPC_HOST", "127.0.0.1")
if HOST not in ("127.0.0.1", "localhost", "::1"):
    sys.exit(f"BTC_RPC_HOST={HOST}: the RPC credentials would cross the network in the clear; "
             "use an SSH tunnel to a local port")
AUTH = base64.b64encode(f"{os.environ.get('BTC_RPC_USER', '')}:{os.environ.get('BTC_RPC_PASSWORD', '')}".encode()).decode()
conn = http.client.HTTPConnection(HOST, int(os.environ.get("BTC_RPC_PORT", "8332")), timeout=120)


def rpc(method, *params):
    body = json.dumps({"jsonrpc": "1.0", "id": 1, "method": method, "params": list(params)})
    conn.request("POST", "/", body, {"Authorization": "Basic " + AUTH, "Content-Type": "text/plain"})
    r = json.loads(conn.getresponse().read())
    if r.get("error"): raise RuntimeError(r["error"])
    return r["result"]


def cs(b, i):  # CompactSize at i: (value, next offset)
    x = b[i]
    if x < 0xfd: return x, i + 1
    if x == 0xfd: return int.from_bytes(b[i+1:i+3], "little"), i + 3
    if x == 0xfe: return int.from_bytes(b[i+1:i+5], "little"), i + 5
    return int.from_bytes(b[i+1:i+9], "little"), i + 9


def cslen(n): return 1 if n < 0xfd else 3 if n <= 0xffff else 5 if n <= 0xffffffff else 9


def varint_len(n):  # Bitcoin Core's VARINT
    l = 1
    while n > 0x7f: n = (n >> 7) - 1; l += 1
    return l


def compress_amount(n):  # Bitcoin Core's CompressAmount
    if n == 0: return 0
    e = 0
    while n % 10 == 0 and e < 9: n //= 10; e += 1
    if e < 9:
        d = n % 10; n //= 10
        return 1 + (n * 9 + d - 1) * 10 + e
    return 1 + (n - 1) * 10 + 9


def pushes(s):  # the pushed items, or None unless the script is minimal pushes only
    out, i, n = [], 0, len(s)
    while i < n:
        op = s[i]; i += 1
        if op == 0: out.append(b""); continue
        if op <= 75: L = op
        elif op == 76: L = s[i]; i += 1
        elif op == 77: L = int.from_bytes(s[i:i+2], "little"); i += 2
        elif op == 78: L = int.from_bytes(s[i:i+4], "little"); i += 4
        else: return None
        if i + L > n: return None
        out.append(bytes(s[i:i+L])); i += L
    enc = b"".join((b"\x00" if not x else bytes([len(x)]) + x if len(x) <= 75 else
                    b"\x4c" + bytes([len(x)]) + x if len(x) <= 255 else
                    b"\x4d" + len(x).to_bytes(2, "little") + x) for x in out)
    return out if enc == bytes(s) else None


def der_ok(sig):  # BIP66 strict DER + hashtype, r and s at most 32 bytes of value (33 with a zero sign byte)
    n = len(sig)
    if n < 9 or n > 73 or sig[0] != 0x30 or sig[1] != n - 3 or sig[2] != 2: return False
    lr = sig[3]
    if lr == 0 or 5 + lr >= n: return False
    ls = sig[5 + lr]
    if lr + ls + 7 != n or sig[4 + lr] != 2 or ls == 0: return False
    if sig[4] & 0x80 or (lr > 1 and sig[4] == 0 and not sig[5] & 0x80): return False
    if sig[lr + 6] & 0x80 or (ls > 1 and sig[lr + 6] == 0 and not sig[lr + 7] & 0x80): return False
    return lr <= 33 and ls <= 33 and (lr < 33 or sig[4] == 0) and (ls < 33 or sig[lr + 6] == 0)


def is_pubkey(x): return (len(x) == 33 and x[0] in (2, 3)) or (len(x) == 65 and x[0] == 4)


P_FIELD = 2 ** 256 - 2 ** 32 - 977


def on_curve(k):  # an uncompressed secp256k1 key whose point is valid: only those compress and re-expand
    x, y = int.from_bytes(k[1:33], "big"), int.from_bytes(k[33:65], "big")
    return k[0] == 4 and x < P_FIELD and y < P_FIELD and (y * y - x * x * x - 7) % P_FIELD == 0


C = Counter()                         # counts
B = Counter()                         # raw bytes by field
K = Counter()                         # compacted bytes by part
CLS = Counter(); CLSB = Counter()     # input classes: count, raw bytes
OT = Counter(); OTB = Counter()       # output types: count, raw script bytes
KC = Counter(); KS = Counter()        # pruned: compacted and per-script bytes by input class


def sig_compact(x):  # compacted bytes of one pushed signature: r || s and the hashtype
    if der_ok(x): C["sig_ecdsa"] += 1; B["sig_ecdsa_raw"] += len(x); return 65
    if len(x) in (64, 65): C["sig_schnorr"] += 1; return len(x)
    return 1 + len(x)


def out_script(s):  # (type, bytes of its script record), or (type, None) for OP_RETURN, kept inline
    n = len(s)
    if n == 25 and s[0] == 0x76 and s[1] == 0xa9 and s[2] == 0x14 and s[23] == 0x88 and s[24] == 0xac: return "p2pkh", 21
    if n == 23 and s[0] == 0xa9 and s[1] == 0x14 and s[22] == 0x87: return "p2sh", 21
    if n == 22 and s[0] == 0 and s[1] == 0x14: return "p2wpkh", 21
    if n == 34 and s[0] == 0 and s[1] == 0x20: return "p2wsh", 33
    if n == 34 and s[0] == 0x51 and s[1] == 0x20: return "p2tr", 33
    if n == 35 and s[0] == 0x21 and s[34] == 0xac: return "p2pk33", 34
    if n == 67 and s[0] == 0x41 and s[66] == 0xac and on_curve(s[1:66]): return "p2pk65", 34
    if n == 4 and bytes(s) == b"\x51\x02\x4e\x73": return "p2a", 1
    if n >= 1 and s[0] == 0x6a: return "op_return", None
    if n >= 1 and s[-1] == 0xae: return "multisig", 1 + cslen(n) + n
    return "other", 1 + cslen(n) + n  # nonstandard: a raw record, so it has an S and a history too


def control_block(x): return len(x) >= 33 and (len(x) - 33) % 32 == 0 and x[0] & 0xfe in (0xc0, 0xc2)


def taproot_script_path(w):  # [..., script, control] or, with an annex (0x50 first), [..., script, control, annex]
    if len(w) >= 3 and w[-1][:1] == b"\x50" and control_block(w[-2]): return True
    return len(w) >= 2 and control_block(w[-1])


def input_lossless(b, i, wit_items, coinbase):
    ss_len, j = cs(b, i + 36)
    ss = b[j:j + ss_len]
    seq = int.from_bytes(b[j + ss_len:j + ss_len + 4], "little")
    C["ins"] += 1
    B["prevout"] += 36; B["sequence"] += 4; B["scriptsig_len"] += j - (i + 36); B["scriptsig"] += ss_len
    K["seq"] += 1 if seq in (0xffffffff, 0xfffffffe, 0xfffffffd, 0) else 5
    nxt = j + ss_len + 4
    wraw = sum(cslen(len(x)) + len(x) for x in wit_items) + cslen(len(wit_items)) if wit_items is not None else 0
    if coinbase:
        CLS["coinbase"] += 1; K["coinbase_ss"] += 1 + ss_len + wraw; return nxt
    K["prevout_ref"] += 5
    w = wit_items or []
    p = pushes(ss) if ss_len else []
    cls, comp, per_script = "other", None, 0
    if p is not None:
        if not w:
            if len(p) == 2 and is_pubkey(p[1]) and 9 <= len(p[0]) <= 73:
                cls, comp, per_script = "p2pkh", 1 + sig_compact(p[0]), 33
            elif len(p) == 1 and 9 <= len(p[0]) <= 73 and p[0][0] == 0x30:
                cls, comp = "p2pk", 1 + sig_compact(p[0])
            elif len(p) >= 2 and len(p[-1]) > 0:
                cls = "p2sh"
                comp = 1 + sum(sig_compact(x) if 9 <= len(x) <= 73 and x[:1] == b"\x30" else 1 + len(x) for x in p[:-1]) + cslen(len(p))
                per_script = len(p[-1])
        else:
            nested = len(p) == 1 and len(p[0]) in (22, 34) and p[0][0] == 0
            if len(p) == 0 or nested:
                if len(w) == 2 and is_pubkey(w[1]) and 9 <= len(w[0]) <= 73:
                    cls, comp, per_script = ("p2sh-p2wpkh" if nested else "p2wpkh"), 1 + sig_compact(w[0]), 33
                elif not nested and len(w) in (1, 2) and len(w[0]) in (64, 65) and (len(w) == 1 or w[1][:1] == b"\x50"):
                    cls, comp = "p2tr_key", 1 + len(w[0]) + (cslen(len(w[1])) + len(w[1]) if len(w) == 2 else 0)
                elif not nested and taproot_script_path(w):
                    cls = "p2tr_script"
                    tap = w[-3] if w[-1][:1] == b"\x50" else w[-2]  # an annex is the last item
                    if b"\x00\x63\x03ord" in tap:  # an inscription envelope: OP_FALSE OP_IF "ord"
                        cls = "p2tr_inscription"; C["insc"] += 1; B["insc_tapscript"] += len(tap)
                        if C["insc"] % 10 == 0: B["insc_z_in"] += len(tap); B["insc_z_out"] += len(zlib.compress(tap, 6))
                    comp = 1 + wraw
                elif len(w) >= 2:
                    cls = "p2sh-p2wsh" if nested else "p2wsh"
                    comp = 1 + cslen(len(w)) + sum(sig_compact(x) if 9 <= len(x) <= 73 and x[:1] == b"\x30" else cslen(len(x)) + len(x) for x in w[:-1])
                    per_script = len(w[-1])
    if comp is None: comp = 1 + cslen(ss_len) + ss_len + wraw
    CLS[cls] += 1; CLSB[cls] += cslen(ss_len) + ss_len + wraw
    K["input_body"] += comp; K["per_script_in"] += per_script
    if per_script: C["ins_per_script"] += 1
    return nxt


def input_pruned(b, i, wit_items, coinbase):  # the witness is dropped: only the scriptSig, compacted
    ss_len, j = cs(b, i + 36)
    ss = b[j:j + ss_len]
    seq = int.from_bytes(b[j + ss_len:j + ss_len + 4], "little")
    C["ins"] += 1
    K["seq"] += 1 if seq in (0xffffffff, 0xfffffffe, 0xfffffffd, 0) else 5
    nxt = j + ss_len + 4
    if coinbase:
        CLS["coinbase"] += 1; K["coinbase_ss"] += 1 + ss_len; return nxt
    K["prevout_ref"] += 5
    p = pushes(ss) if ss_len else []
    cls, comp, per_script = "other", None, 0
    if ss_len == 0:
        cls, comp = "native_segwit", 1
    elif p is not None:
        if len(p) == 2 and is_pubkey(p[1]) and 9 <= len(p[0]) <= 73:
            cls, comp, per_script = "p2pkh", 1 + sig_compact(p[0]), 33
        elif len(p) == 1 and 9 <= len(p[0]) <= 73 and p[0][0] == 0x30:
            cls, comp = "p2pk", 1 + sig_compact(p[0])
        elif len(p) == 1 and len(p[0]) in (22, 34) and p[0][0] == 0 and p[0][1] == len(p[0]) - 2:
            cls, comp, per_script = ("p2sh-p2wpkh" if len(p[0]) == 22 else "p2sh-p2wsh"), 1, len(p[0]) - 1
        elif len(p) >= 2 and len(p[-1]) > 0:
            cls = "p2sh"
            comp = 1 + sum(sig_compact(x) if 9 <= len(x) <= 73 and x[:1] == b"\x30" else 1 + len(x) for x in p[:-1]) + cslen(len(p))
            per_script = len(p[-1])
    if comp is None: comp = 1 + cslen(ss_len) + ss_len
    CLS[cls] += 1; CLSB[cls] += cslen(ss_len) + ss_len
    K["input_body"] += comp; K["per_script_in"] += per_script
    KC[cls] += comp; KS[cls] += per_script
    return nxt


do_input = input_pruned if PRUNED else input_lossless


def parse_tx(b, i):
    t0 = i
    ver = int.from_bytes(b[i:i+4], "little")
    C["txs"] += 1; B["version"] += 4; i += 4
    if ver == 3: C["ver3"] += 1
    if ver not in (1, 2, 3): C["ver_other"] += 1
    seg = b[i] == 0 and b[i + 1] == 1
    if seg: C["segwit_txs"] += 1; B["marker_flag"] += 2; i += 2
    nin, j = cs(b, i); B["counts"] += j - i; i = j
    ins = []
    for _ in range(nin):
        ins.append(i)
        sl, j = cs(b, i + 36); i = j + sl + 4
    nout, j = cs(b, i); B["counts"] += j - i; i = j
    for _ in range(nout):
        v = int.from_bytes(b[i:i+8], "little"); sl, j = cs(b, i + 8)
        C["outs"] += 1; B["value"] += 8; B["spk_len"] += j - (i + 8); B["spk"] += sl
        K["value"] += varint_len(compress_amount(v))
        typ, rec = out_script(b[j:j + sl]); OT[typ] += 1; OTB[typ] += sl
        if rec is None: K["out_inline"] += 1 + cslen(sl) + sl
        else: K["out_ref"] += 5; K["per_script_out"] += rec; C["outs_ref"] += 1
        i = j + sl
    wits = [None] * nin
    if seg:
        w0 = i
        for k in range(nin):
            n, j = cs(b, i); items = []; i = j
            for _ in range(n):
                L, j = cs(b, i); items.append(bytes(b[j:j + L])); i = j + L
            wits[k] = items
        B["witness"] += i - w0
        if PRUNED: K["wit_size"] += varint_len(i - w0)
    lock = int.from_bytes(b[i:i+4], "little"); B["locktime"] += 4; i += 4
    K["tx_head"] += 1 + (0 if ver in (1, 2, 3) else 4) + (0 if lock == 0 else 4) + cslen(nin) + cslen(nout)
    coinbase = nin == 1 and b[ins[0]:ins[0] + 32] == bytes(32) and b[ins[0] + 32:ins[0] + 36] == b"\xff\xff\xff\xff"
    for k in range(nin): do_input(b, ins[k], wits[k], coinbase)
    B["tx_total"] += i - t0
    return i


tip = rpc("getblockcount") if TIP is None else TIP
t = time.time()
era = {}
for n, h in enumerate(range(OFF, tip + 1, STEP)):
    b = bytes.fromhex(rpc("getblock", rpc("getblockhash", h), 0))
    c0, b0, k0, o0, ob0 = Counter(C), Counter(B), Counter(K), Counter(OT), Counter(OTB)
    C["blocks"] += 1; B["block_total"] += len(b); B["header"] += 80
    if PRUNED: K["block_size_weight"] += 8
    ntx, i = cs(b, 80); B["counts"] += i - 80
    for _ in range(ntx): i = parse_tx(b, i)
    assert i == len(b), h
    e = era.setdefault(h // 50000 * 50000, {"C": Counter(), "B": Counter(), "K": Counter(), "OT": Counter(), "OTB": Counter()})
    e["C"].update(C - c0); e["B"].update(B - b0); e["K"].update(K - k0); e["OT"].update(OT - o0); e["OTB"].update(OTB - ob0)
    if n % 500 == 0: print(h, round(time.time() - t), flush=True)
json.dump({"mode": MODE, "step": STEP, "off": OFF, "tip": tip, "C": C, "B": B, "K": K, "CLS": CLS, "CLSB": CLSB,
           "OT": OT, "OTB": OTB, "KC": KC, "KS": KS, "era": era, "secs": time.time() - t}, open(OUT, "w"), indent=1)
print("done", round(time.time() - t))

# The transactions of a raw block with unusual scripts, by kind: output
# scripts outside the common templates, and scriptSigs with non-push
# opcodes or a push past their end (the coinbase's aside).
import collections

def varint(b, i):
    x = b[i]
    if x < 0xfd: return x, i + 1
    n = {0xfd: 2, 0xfe: 4, 0xff: 8}[x]
    return int.from_bytes(b[i+1:i+1+n], "little"), i + 1 + n

def ops(s):
    i, out = 0, []
    while i < len(s):
        o = s[i]; i += 1
        if 1 <= o <= 75: n = o
        elif o in (76, 77, 78):
            w = {76: 1, 77: 2, 78: 4}[o]
            if i + w > len(s): return out + ["BAD"]
            n = int.from_bytes(s[i:i+w], "little"); i += w
        else: out.append(o); continue
        if i + n > len(s): return out + ["BAD"]
        out.append(("push", n)); i += n
    return out

def kind(s):
    if len(s) == 25 and s[:3] == b"\x76\xa9\x14" and s[-2:] == b"\x88\xac": return None
    if len(s) == 23 and s[:2] == b"\xa9\x14" and s[-1] == 0x87: return None
    if len(s) == 22 and s[:2] == b"\x00\x14": return None
    if len(s) == 34 and s[:2] in (b"\x00\x20", b"\x51\x20"): return None
    if s[:1] == b"\x6a": return None
    if len(s) == 67 and s[0] == 65 and s[-1] == 0xac: return None
    if len(s) == 35 and s[0] == 33 and s[-1] == 0xac: return "p2pk33"
    if "BAD" in ops(s): return "malformed"
    if s and s[-1] == 0xae and 0x51 <= s[0] <= 0x60: return "baremultisig"
    if s == b"\x51\x02\x4e\x73": return "anchor"
    if len(s) >= 4 and 0x52 <= s[0] <= 0x60 and 2 <= s[1] <= 40 and len(s) == 2 + s[1]: return "witness_vN"
    return "other"

def unusual(raw):
    hits = collections.defaultdict(list)
    i = 80
    n, i = varint(raw, i)
    for t in range(n):
        i += 4
        seg = raw[i] == 0 and raw[i+1] == 1
        if seg: i += 2
        nin, i = varint(raw, i)
        for _ in range(nin):
            i += 36
            l, i = varint(raw, i)
            o = ops(raw[i:i+l]); i += l + 4
            if t > 0 and "BAD" in o: hits["sig_malformed"].append(t)
            elif t > 0 and any(isinstance(x, int) and x > 0x60 for x in o): hits["sig_nonpush"].append(t)
        nout, i = varint(raw, i)
        for _ in range(nout):
            i += 8
            l, i = varint(raw, i)
            k = kind(raw[i:i+l]); i += l
            if k: hits[k].append(t)
        if seg:
            for _ in range(nin):
                k2, i = varint(raw, i)
                for _ in range(k2):
                    l, i = varint(raw, i); i += l
        i += 4
    assert i == len(raw)
    return hits

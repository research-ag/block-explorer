/**
 * gate-fill: Gate B's UTXO set, from a Bitcoin Core `dumptxoutset` (Core
 * 26's format, or version 2 of Core 28 and later) to the canister's
 * buckets.
 *
 *   node dist/gate-fill.js convert DUMP SALT_FILE BUCKETS OUT_DIR
 *     Reads the dump, groups its coins by (txid, vout >> 6), encodes each
 *     group as UtxoPages.mo stores it, and sorts the groups by bucket.
 *     Writes OUT_DIR/fill.bin (the calls' payloads, one after the other),
 *     fill.idx.json (each call's offset, length and buckets),
 *     sample.json (2,000 coins to check the canister by) and
 *     summary.json. SALT_FILE holds the canister's 16-byte salt in hex;
 *     the salt is never logged. summary.json goes first and comes back
 *     last, the others under new names till they're whole: an
 *     interrupted conversion leaves no summary, and nothing reads the
 *     directory without one. One conversion at a time in a directory
 *     (OUT_DIR/convert.lock): two would write the same new files.
 *
 *   CANISTER_ID=… IDENTITY_JSON=… node dist/gate-fill.js upload OUT_DIR
 *     Names the conversion to the canister (`fill_begin`), which takes one
 *     conversion until it's reinstalled, and only one made for its buckets
 *     and its salt. Before that, reads fill.bin through: it must have the
 *     summary's sha256, and each call goes only with the bytes read then
 *     (the canister can't tell: it has the conversion's name, not the
 *     payload). Then sends the calls to `fill_groups`, CONCURRENCY (6)
 *     at a time, but those whose buckets the canister says it has: so a
 *     restart, another cut of the calls or a reinstalled canister each
 *     send what it lacks. The canister skips a bucket it filled before, so
 *     a call sent twice is harmless. Ends well only if the canister then
 *     says it has every bucket. Once it's seeded (gate-feeder), the fill
 *     is closed.
 *
 *   CANISTER_ID=… IDENTITY_JSON=… node dist/gate-fill.js check OUT_DIR
 *     Compares the sample's coins and the totals with the canister.
 *
 * The group format (UtxoPages.mo): fp u64 | len u16 | height×2+coinbase
 * u24 | n u8, then per output vout&63 u8 | Core's compressed amount in
 * LEB128 | script type u8 | payload. Types 0 P2PKH, 1 P2SH, 2 P2WPKH (20
 * bytes), 3 P2WSH, 4 P2TR (32), 5 compressed P2PK (33), 6 other up to 128
 * bytes (LEB128 length, bytes). A script over 128 bytes goes to the
 * canister's arena, so here it is sent as type 7 with its length and
 * bytes inline, and its group's `len` is 0: the canister re-encodes it.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { createHash, randomBytes } from "node:crypto";
import { H, MAX_BUCKETS, bucketOf, fillOf, gateActor, keyOf, saltCheck, sipHash } from "./gate-b.js";
const log = (m) => console.log(`[${new Date().toISOString()}] ${m}`);
// The most a call carries: under the 2 MiB (2,097,152 bytes) ingress limit
// with room for the envelope, so FILL_CALL_BYTES is 2,000,000 at most.
const CALL_BYTES = Number(process.env.FILL_CALL_BYTES ?? 1_950_000);
const MAX_CALL_BYTES = 2_000_000;
const MAX_INLINE = 128;
const SAMPLE = 2_000;
// ---------------------------------------------------------------------------
// The dump.
// ---------------------------------------------------------------------------
const SECP_P = (1n << 256n) - (1n << 32n) - 977n;
function modpow(b, e, m) {
    let r = 1n;
    b %= m;
    while (e > 0n) {
        if (e & 1n)
            r = (r * b) % m;
        b = (b * b) % m;
        e >>= 1n;
    }
    return r;
}
// An uncompressed P2PK script from its compressed form (nSize 4 or 5).
function uncompressedP2pk(nsize, x) {
    const xi = BigInt("0x" + Buffer.from(x).toString("hex"));
    let y = modpow((modpow(xi, 3n, SECP_P) + 7n) % SECP_P, (SECP_P + 1n) / 4n, SECP_P);
    if (Number(y & 1n) !== nsize - 4)
        y = SECP_P - y;
    const out = new Uint8Array(67);
    out[0] = 0x41;
    out[1] = 0x04;
    out.set(x, 2);
    out.set(Buffer.from(y.toString(16).padStart(64, "0"), "hex"), 34);
    out[66] = 0xac;
    return out;
}
// A script's type and payload, as UtxoPages.classify sees it, from the
// dump's nSize and bytes.
function classify(nsize, data) {
    if (nsize === 0)
        return [0, data];
    if (nsize === 1)
        return [1, data];
    if (nsize === 2 || nsize === 3) {
        const p = new Uint8Array(33);
        p[0] = nsize;
        p.set(data, 1);
        return [5, p];
    }
    let s;
    if (nsize === 4 || nsize === 5)
        s = uncompressedP2pk(nsize, data);
    else if (data.length > 10_000)
        s = Uint8Array.of(0x6a); // Core reads it as OP_RETURN
    else
        s = data;
    const n = s.length;
    if (n === 25 && s[0] === 0x76 && s[1] === 0xa9 && s[2] === 0x14 && s[23] === 0x88 && s[24] === 0xac)
        return [0, s.subarray(3, 23)];
    if (n === 23 && s[0] === 0xa9 && s[1] === 0x14 && s[22] === 0x87)
        return [1, s.subarray(2, 22)];
    if (n === 22 && s[0] === 0x00 && s[1] === 0x14)
        return [2, s.subarray(2, 22)];
    if (n === 34 && s[0] === 0x00 && s[1] === 0x20)
        return [3, s.subarray(2, 34)];
    if (n === 34 && s[0] === 0x51 && s[1] === 0x20)
        return [4, s.subarray(2, 34)];
    if (n === 35 && s[0] === 0x21 && (s[1] === 0x02 || s[1] === 0x03) && s[34] === 0xac)
        return [5, s.subarray(1, 34)];
    return [n <= MAX_INLINE ? 6 : 7, s];
}
// The full script of a coin, as the canister returns it.
function fullScript(c) {
    const p = c.script;
    switch (c.type) {
        case 0: return Uint8Array.from([0x76, 0xa9, 0x14, ...p, 0x88, 0xac]);
        case 1: return Uint8Array.from([0xa9, 0x14, ...p, 0x87]);
        case 2: return Uint8Array.from([0x00, 0x14, ...p]);
        case 3: return Uint8Array.from([0x00, 0x20, ...p]);
        case 4: return Uint8Array.from([0x51, 0x20, ...p]);
        case 5: return Uint8Array.from([0x21, ...p, 0xac]);
        default: return p;
    }
}
function decompressAmount(x) {
    if (x === 0)
        return 0;
    x -= 1;
    let e = x % 10;
    x = Math.floor(x / 10);
    let n;
    if (e < 9) {
        const d = (x % 9) + 1;
        x = Math.floor(x / 9);
        n = x * 10 + d;
    }
    else
        n = x + 1;
    while (e > 0) {
        n *= 10;
        e--;
    }
    return n;
}
// Reads the dump in windows: `at` the next byte, `need(n)` makes n bytes
// readable from `at`.
class Reader {
    fd;
    buf = Buffer.allocUnsafe(64 << 20);
    start = 0; // the file offset of buf[0]
    end = 0; // bytes in buf
    at = 0; // in buf
    size;
    constructor(file) {
        this.fd = fs.openSync(file, "r");
        this.size = fs.fstatSync(this.fd).size;
    }
    need(n) {
        if (this.at + n <= this.end)
            return;
        const keep = this.end - this.at;
        this.buf.copy(this.buf, 0, this.at, this.end);
        this.start += this.at;
        this.at = 0;
        this.end = keep;
        while (this.end < this.buf.length && this.start + this.end < this.size) {
            const r = fs.readSync(this.fd, this.buf, this.end, this.buf.length - this.end, this.start + this.end);
            if (r === 0)
                break;
            this.end += r;
        }
        if (this.at + n > this.end)
            throw new Error(`the dump ends at ${this.start + this.end}, inside a coin`);
    }
    varint() {
        let n = 0;
        for (;;) {
            this.need(1);
            const b = this.buf[this.at++];
            n = n * 128 + (b & 0x7f);
            if (b & 0x80)
                n += 1;
            else
                break;
            if (n > Number.MAX_SAFE_INTEGER / 256)
                throw new Error("a VARINT past 2^53");
        }
        return n;
    }
    compactSize() {
        this.need(1);
        const b = this.buf[this.at++];
        if (b < 0xfd)
            return b;
        const n = b === 0xfd ? 2 : b === 0xfe ? 4 : 8;
        this.need(n);
        const x = n === 2 ? this.buf.readUInt16LE(this.at) : n === 4 ? this.buf.readUInt32LE(this.at) : Number(this.buf.readBigUInt64LE(this.at));
        this.at += n;
        return x;
    }
    get offset() {
        return this.start + this.at;
    }
}
// ---------------------------------------------------------------------------
// The groups.
// ---------------------------------------------------------------------------
// Encoded groups, in 1 GiB slabs.
class Arena {
    slabs = [];
    used = 0; // in the last slab
    static SLAB = 1 << 30;
    alloc(n) {
        if (this.slabs.length === 0 || this.used + n > Arena.SLAB) {
            this.slabs.push(Buffer.allocUnsafe(Arena.SLAB));
            this.used = 0;
        }
        const at = this.used;
        this.used += n;
        return [this.slabs.length - 1, at];
    }
}
function lebSize(x) {
    let n = 1;
    while (x >= 128) {
        x = Math.floor(x / 128);
        n++;
    }
    return n;
}
function putLeb(b, at, x) {
    while (x >= 128) {
        b[at++] = (x % 128) | 0x80;
        x = Math.floor(x / 128);
    }
    b[at++] = x;
    return at;
}
function recordSize(c) {
    const s = c.script.length;
    return 1 + lebSize(c.amount) + 1 + (c.type >= 6 ? lebSize(s) + s : s);
}
function convert(dump, saltFile, bucketsArg, out) {
    const salt = Buffer.from(fs.readFileSync(saltFile, "utf8").trim(), "hex");
    const key = keyOf(salt);
    const buckets = Number(bucketsArg);
    if (!Number.isInteger(buckets) || buckets <= 0 || buckets > MAX_BUCKETS)
        throw new Error(`BUCKETS is from 1 to ${MAX_BUCKETS}`);
    if (!Number.isInteger(CALL_BYTES) || CALL_BYTES <= 0 || CALL_BYTES > MAX_CALL_BYTES)
        throw new Error(`FILL_CALL_BYTES is from 1 to ${MAX_CALL_BYTES}, not ${process.env.FILL_CALL_BYTES}`);
    fs.mkdirSync(out, { recursive: true });
    // No summary while the others are rewritten (see the header).
    fs.rmSync(path.join(out, "summary.json"), { force: true });
    const part = (name) => path.join(out, name + ".part");
    const publish = (name) => fs.renameSync(part(name), path.join(out, name));
    const r = new Reader(dump);
    // Core 26: base hash, coin count, then each coin with its outpoint.
    // Core 28 and later: "utxo\xff", version 2, the network's magic, base
    // hash, coin count (51 bytes), then per txid its coins' count and each
    // coin with its vout (CompactSizes).
    r.need(51);
    const v2 = r.buf[0] === 0x75 && r.buf[1] === 0x74 && r.buf[2] === 0x78 && r.buf[3] === 0x6f && r.buf[4] === 0xff;
    if (v2) {
        const version = r.buf.readUInt16LE(5);
        if (version !== 2)
            throw new Error(`a snapshot of version ${version}: this reads version 2`);
        const magic = r.buf.subarray(7, 11).toString("hex");
        if (magic !== "f9beb4d9")
            throw new Error(`a snapshot of network ${magic}, not mainnet's f9beb4d9`);
    }
    const head = v2 ? 11 : 0;
    const base = Buffer.from(r.buf.subarray(head, head + 32));
    const count = Number(r.buf.readBigUInt64LE(head + 32));
    r.at = head + 40;
    log(`dump: base ${Buffer.from(base).reverse().toString("hex")}, ${count.toLocaleString()} coins, ${r.size.toLocaleString()} bytes`);
    const arena = new Arena();
    // Per group: its bucket, slab, offset and length.
    const gBucket = new Uint32Array(count);
    const gSlab = new Uint8Array(count);
    const gOff = new Uint32Array(count);
    const gLen = new Uint32Array(count);
    let groups = 0;
    let outputs = 0;
    let longScripts = 0;
    const types = new Array(8).fill(0);
    const perBucket = new Uint32Array(buckets);
    const sample = [];
    let seen = 0;
    let rnd = 0x9e3779b9;
    const random = () => {
        rnd ^= rnd << 13;
        rnd >>>= 0;
        rnd ^= rnd >>> 17;
        rnd ^= rnd << 5;
        rnd >>>= 0;
        return rnd / 4294967296;
    };
    const sha = createHash("sha256");
    const emit = (txid, chunk, coins) => {
        const code = coins[0].code;
        let size = 14;
        let long = false;
        for (const c of coins) {
            if (c.code !== code)
                throw new Error(`txid ${Buffer.from(txid).reverse().toString("hex")}: coins at two heights`);
            size += recordSize(c);
            if (c.type === 7)
                long = true;
        }
        if (coins.length > 64)
            throw new Error("a group of more than 64 outputs");
        sipHash(key, txid, 0, chunk);
        const b = bucketOf(H[0], H[1], buckets);
        const [slab, at] = arena.alloc(size);
        const buf = arena.slabs[slab];
        buf.writeUInt32LE(H[3], at);
        buf.writeUInt32LE(H[2], at + 4);
        buf.writeUInt16LE(long || size > 0xffff ? 0 : size, at + 8);
        buf[at + 10] = code & 0xff;
        buf[at + 11] = (code >>> 8) & 0xff;
        buf[at + 12] = (code >>> 16) & 0xff;
        if (code >= 1 << 24)
            throw new Error("a height past 2^23");
        buf[at + 13] = coins.length;
        let p = at + 14;
        for (const c of coins) {
            buf[p++] = c.vout & 63;
            p = putLeb(buf, p, c.amount);
            buf[p++] = c.type;
            if (c.type >= 6)
                p = putLeb(buf, p, c.script.length);
            buf.set(c.script, p);
            p += c.script.length;
        }
        if (p !== at + size)
            throw new Error("a group's size");
        gBucket[groups] = b;
        gSlab[groups] = slab;
        gOff[groups] = at;
        gLen[groups] = size;
        perBucket[b]++;
        groups++;
        outputs += coins.length;
    };
    const t0 = Date.now();
    let txid = new Uint8Array(32);
    let run = [];
    const flush = () => {
        if (run.length === 0)
            return;
        const byChunk = new Map();
        for (const c of run) {
            const k = Math.floor(c.vout / 64);
            const l = byChunk.get(k);
            if (l)
                l.push(c);
            else
                byChunk.set(k, [c]);
        }
        for (const [chunk, cs] of byChunk)
            emit(txid, chunk, cs);
        run = [];
    };
    let left = 0; // the current txid's coins still to read (v2)
    for (let i = 0; i < count; i++) {
        if (i % 10_000_000 === 0 && i)
            log(`  ${i.toLocaleString()} of ${count.toLocaleString()} coins, ${groups.toLocaleString()} groups, ${((Date.now() - t0) / 1000).toFixed(0)} s`);
        let vout;
        if (v2) {
            if (left === 0) {
                flush();
                r.need(32);
                txid = Uint8Array.from(r.buf.subarray(r.at, r.at + 32));
                r.at += 32;
                left = r.compactSize();
                if (left === 0)
                    throw new Error(`txid ${Buffer.from(txid).reverse().toString("hex")} with no coins`);
            }
            left--;
            vout = r.compactSize();
        }
        else {
            r.need(36);
            const same = run.length > 0 && Buffer.compare(r.buf.subarray(r.at, r.at + 32), txid) === 0;
            if (!same) {
                flush();
                txid = Uint8Array.from(r.buf.subarray(r.at, r.at + 32));
            }
            vout = r.buf.readUInt32LE(r.at + 32);
            r.at += 36;
        }
        const code = r.varint();
        const amount = r.varint();
        const nsize = r.varint();
        const slen = nsize < 2 ? 20 : nsize < 6 ? 32 : nsize - 6;
        r.need(slen);
        const data = Uint8Array.from(r.buf.subarray(r.at, r.at + slen));
        r.at += slen;
        const [type, script] = classify(nsize, data);
        types[type]++;
        if (type === 7)
            longScripts++;
        const c = { vout, code, amount, type, script };
        run.push(c);
        seen++;
        const pick = sample.length < SAMPLE ? sample.length : Math.floor(random() * seen);
        if (pick < SAMPLE) {
            sample[pick] = {
                txid: Buffer.from(txid).toString("hex"),
                vout,
                value: decompressAmount(amount),
                height: Math.floor(code / 2),
                coinbase: code % 2 === 1,
                script: Buffer.from(fullScript(c)).toString("hex"),
            };
        }
    }
    flush();
    if (left !== 0)
        throw new Error(`the dump's coin count ends inside a txid, ${left} coins short`);
    if (r.offset !== r.size)
        throw new Error(`the dump ends at ${r.size}, its coins at ${r.offset}`);
    log(`read ${count.toLocaleString()} coins into ${groups.toLocaleString()} groups in ${((Date.now() - t0) / 1000).toFixed(0)} s`);
    // Groups by bucket (a counting sort).
    const first = new Float64Array(buckets + 1);
    for (let b = 0; b < buckets; b++)
        first[b + 1] = first[b] + perBucket[b];
    const fill = Float64Array.from(first);
    const order = new Uint32Array(groups);
    for (let g = 0; g < groups; g++)
        order[fill[gBucket[g]]++] = g;
    // The calls: whole buckets, each call under CALL_BYTES.
    const fd = fs.openSync(part("fill.bin"), "w");
    const idx = [];
    const call = Buffer.allocUnsafe(CALL_BYTES);
    let used = 0;
    let callFirst = 0;
    let fileAt = 0;
    let maxBucket = 0;
    let bytes = 0;
    // What the pages will hold: per bucket 16 + 4 per group + its groups.
    let pageBytes = 0;
    let fullBuckets = 0;
    const sendCall = (lastBucket) => {
        if (used === 0)
            return;
        let w = 0;
        while (w < used) {
            const n = fs.writeSync(fd, call, w, used - w);
            if (n <= 0)
                throw new Error(`fill.bin: a write of ${used - w} bytes wrote ${n}`);
            w += n;
        }
        sha.update(call.subarray(0, used));
        idx.push([fileAt, used, callFirst, lastBucket]);
        fileAt += used;
        used = 0;
    };
    for (let b = 0; b < buckets; b++) {
        const n = perBucket[b];
        if (n === 0)
            continue;
        let size = 12;
        // Each group's whole fingerprint once in its bucket: the first low
        // word of each high word, and the rest (rare) in `more`.
        const fps = new Map();
        const more = new Map();
        const collision = () => new Error(`a fingerprint collision in bucket ${b}: convert again with another salt`);
        for (let k = first[b]; k < first[b + 1]; k++) {
            const g = order[k];
            size += gLen[g];
            const s = arena.slabs[gSlab[g]];
            const fpHi = s.readUInt32LE(gOff[g] + 4);
            const fpLo = s.readUInt32LE(gOff[g]);
            const had = fps.get(fpHi);
            if (had === undefined)
                fps.set(fpHi, fpLo);
            else {
                if (had === fpLo)
                    throw collision();
                const los = more.get(fpHi);
                if (los === undefined)
                    more.set(fpHi, [fpLo]);
                else if (los.includes(fpLo))
                    throw collision();
                else
                    los.push(fpLo);
            }
        }
        if (size > CALL_BYTES)
            throw new Error(`bucket ${b} takes ${size} bytes, more than a call`);
        maxBucket = Math.max(maxBucket, size);
        bytes += size;
        const page = 16 + 4 * n + (size - 12);
        pageBytes += page;
        if (page > 65536)
            fullBuckets++;
        if (used + size > CALL_BYTES)
            sendCall(b - 1);
        if (used === 0)
            callFirst = b;
        call.writeUInt32LE(b, used);
        call.writeUInt32LE(n, used + 4);
        call.writeUInt32LE(size - 12, used + 8);
        used += 12;
        for (let k = first[b]; k < first[b + 1]; k++) {
            const g = order[k];
            arena.slabs[gSlab[g]].copy(call, used, gOff[g], gOff[g] + gLen[g]);
            used += gLen[g];
        }
    }
    sendCall(buckets - 1);
    fs.closeSync(fd);
    let empty = 0;
    for (let b = 0; b < buckets; b++)
        if (perBucket[b] === 0)
            empty++;
    const summary = {
        // This conversion's own: two of the same dump are told apart
        // (`converted`).
        id: randomBytes(16).toString("hex"),
        base: Buffer.from(base).reverse().toString("hex"),
        coins: count,
        groups,
        outputs,
        buckets,
        empty_buckets: empty,
        bytes,
        max_bucket_bytes: maxBucket,
        page_fill: Number((pageBytes / (buckets * 65536)).toFixed(4)),
        overflowing_buckets: fullBuckets,
        calls: idx.length,
        long_scripts: longScripts,
        types,
        sha256: sha.digest("hex"),
        salt_check: saltCheck(salt),
    };
    fs.writeFileSync(part("fill.idx.json"), JSON.stringify(idx));
    fs.writeFileSync(part("sample.json"), JSON.stringify(sample));
    fs.writeFileSync(part("summary.json"), JSON.stringify(summary, null, 2));
    for (const name of ["fill.bin", "fill.idx.json", "sample.json", "summary.json"])
        publish(name);
    log(`wrote ${idx.length} calls, ${bytes.toLocaleString()} bytes: ${JSON.stringify(summary)}`);
}
// ---------------------------------------------------------------------------
// The upload and the check.
// ---------------------------------------------------------------------------
// A converted directory: its summary (only a whole conversion has one),
// call index, sample and payload, which must be as long as the index says.
// All four are one conversion's, also with another one running: a
// conversion removes the summary before it renames any file into place,
// and writes it last, each with an id of its own, so the summary still
// there and the same after the rest is read means nothing was replaced
// before that. The payload is the file opened here (`fd`): a rename
// later leaves it as it is.
function converted(dir) {
    const read = (name) => fs.readFileSync(path.join(dir, name), "utf8");
    const whole = () => {
        try {
            return read("summary.json");
        }
        catch (e) {
            if (e.code === "ENOENT")
                throw new Error(`${dir} has no summary.json: convert (again) first`);
            throw e;
        }
    };
    const before = whole();
    const fd = fs.openSync(path.join(dir, "fill.bin"), "r");
    const idxText = read("fill.idx.json");
    const sampleText = read("sample.json");
    if (whole() !== before)
        throw new Error(`${dir} was converted again meanwhile: run this again`);
    const summary = JSON.parse(before);
    const idx = JSON.parse(idxText);
    const sample = JSON.parse(sampleText);
    const size = idx.length ? idx[idx.length - 1][0] + idx[idx.length - 1][1] : 0;
    const has = fs.fstatSync(fd).size;
    if (has !== size)
        throw new Error(`fill.bin holds ${has} bytes, its index ${size}: convert again`);
    return { summary, idx, sample, fd };
}
// The buckets call `i` fills: each bucket's header (bucket u32, groups
// u32, bytes u32), then its bytes.
function bucketsOf(fd, [at, len]) {
    const out = [];
    const h = Buffer.allocUnsafe(12);
    for (let p = 0; p < len;) {
        if (fs.readSync(fd, h, 0, 12, at + p) !== 12)
            throw new Error(`fill.bin ends inside a bucket header at ${at + p}`);
        out.push(h.readUInt32LE(0));
        p += 12 + h.readUInt32LE(8);
    }
    return out;
}
// Call `i`'s bytes.
function readCall(fd, i, [at, len]) {
    const data = Buffer.allocUnsafe(len);
    const got = fs.readSync(fd, data, 0, len, at);
    if (got !== len)
        throw new Error(`fill.bin ends inside call ${i}: ${got} of ${len} bytes at ${at}`);
    return data;
}
const sha256 = (data) => createHash("sha256").update(data).digest("hex");
// Each call's sha256, of a payload whose whole sha256 is the summary's.
function checkedCalls(fd, idx, summary) {
    const whole = createHash("sha256");
    let end = 0;
    const calls = idx.map((call, i) => {
        if (call[0] !== end)
            throw new Error(`fill.idx.json: call ${i} starts at ${call[0]}, the one before ends at ${end}: convert again`);
        end += call[1];
        const data = readCall(fd, i, call);
        whole.update(data);
        return sha256(data);
    });
    const has = whole.digest("hex");
    if (has !== summary.sha256)
        throw new Error(`fill.bin isn't what was converted (sha256 ${has}, not ${summary.sha256}): convert again`);
    return calls;
}
async function upload(dir) {
    const gate = await gateActor(log);
    const { summary, idx, fd } = converted(dir);
    const fill = fillOf(summary);
    const checked = checkedCalls(fd, idx, summary);
    // What the canister has: a call is left when any of its buckets isn't
    // there. An update's answer, so the whole subnet's: a query's may be a
    // replica's from before a reinstall.
    const missing = async () => {
        const bitmap = await gate.fill_begin(fill);
        const has = (b) => (bitmap[b >> 3] & (1 << (b & 7))) !== 0;
        return idx.map((_, i) => i).filter((i) => !bucketsOf(fd, idx[i]).every(has));
    };
    const todo = await missing();
    log(`${idx.length} calls, ${idx.length - todo.length} in the canister already, ${todo.length} to send`);
    const conc = Number(process.env.CONCURRENCY ?? 6);
    if (!Number.isInteger(conc) || conc < 1)
        throw new Error(`CONCURRENCY is a positive integer, not ${process.env.CONCURRENCY}`);
    let next = 0;
    let sent = 0;
    let failed = 0;
    const t0 = Date.now();
    const worker = async () => {
        while (next < todo.length) {
            const i = todo[next++];
            const [, , b0, b1] = idx[i];
            const data = readCall(fd, i, idx[i]);
            if (sha256(data) !== checked[i])
                throw new Error(`fill.bin changed during the upload (call ${i}): convert again`);
            let ok = false;
            for (let attempt = 1; attempt <= 5 && !ok; attempt++) {
                try {
                    const n = await gate.fill_groups(fill.sha256, data);
                    ok = true;
                    sent++;
                    if (sent % 25 === 0 || sent === todo.length) {
                        const s = (Date.now() - t0) / 1000;
                        log(`  ${sent} of ${todo.length} calls (buckets ${b0}–${b1}), ${n} buckets filled, ${(s / sent * (todo.length - sent) / 60).toFixed(0)} min left`);
                    }
                }
                catch (e) {
                    // The canister was reinstalled or seeded, or has another
                    // conversion: no call will go.
                    if (/reinstall|no fill has begun/.test(String(e)))
                        throw e;
                    log(`  call ${i} (buckets ${b0}–${b1}), attempt ${attempt}: ${String(e).slice(0, 300)}`);
                    await new Promise((r) => setTimeout(r, 5_000 * attempt));
                }
            }
            if (!ok)
                failed++;
        }
    };
    await Promise.all(Array.from({ length: conc }, worker));
    const left = await missing();
    log(`sent ${sent}, failed ${failed}; ${left.length ? `the canister lacks buckets of ${left.length} calls: run again` : "the canister has every bucket"}`);
    if (left.length)
        process.exit(1);
}
async function check(dir) {
    const gate = await gateActor(log);
    const { summary, sample } = converted(dir);
    const stats = await gate.stats();
    log(`canister: groups ${stats.groups}, outputs ${stats.outputs}, pages ${stats.pages}, overflow ${stats.overflow_pages}, collisions ${stats.collisions}, memory ${stats.memory}`);
    log(`dump: groups ${summary.groups}, outputs ${summary.outputs}`);
    let bad = 0;
    for (let i = 0; i < sample.length; i += 50) {
        const part = sample.slice(i, i + 50);
        const got = await Promise.all(part.map((s) => gate.coin(Buffer.from(s.txid, "hex"), s.vout)));
        part.forEach((s, k) => {
            const g = got[k];
            const c = g.length ? g[0] : null;
            const same = c && Number(c.value) === s.value && Number(c.height) === s.height && c.coinbase === s.coinbase &&
                Buffer.from(c.script).toString("hex") === s.script;
            if (!same) {
                bad++;
                if (bad <= 10)
                    log(`  differs: ${Buffer.from(s.txid, "hex").reverse().toString("hex")}:${s.vout} ${JSON.stringify(s)} vs ${c ? JSON.stringify({ value: String(c.value), height: String(c.height), coinbase: c.coinbase, script: Buffer.from(c.script).toString("hex") }) : "missing"}`);
            }
        });
    }
    log(`sample: ${sample.length - bad} of ${sample.length} coins match`);
    const totals = BigInt(summary.groups) === stats.groups && BigInt(summary.outputs) === stats.outputs;
    log(`totals ${totals ? "match" : "differ"}`);
    if (bad || !totals)
        process.exit(1);
}
// Runs `run` as the only conversion into `out`: the lock file is made only
// if there's none, before anything else in the directory changes, and goes
// when `run` ends, also if it throws. A conversion killed leaves it, and
// only a person takes it away: two that each took over a dead one's lock
// could both run.
function alone(out, run) {
    fs.mkdirSync(out, { recursive: true });
    const lock = path.join(out, "convert.lock");
    let fd;
    try {
        fd = fs.openSync(lock, "wx");
    }
    catch (e) {
        if (e.code !== "EEXIST")
            throw e;
        throw new Error(`another conversion into ${out} has ${lock} (its pid is in it): wait for it, or remove the file if that process is gone`);
    }
    // Ours from here on, so it goes whatever fails, the pid's write too (a
    // full disk).
    try {
        try {
            fs.writeFileSync(fd, `${process.pid}\n`);
        }
        finally {
            fs.closeSync(fd);
        }
        run();
    }
    finally {
        fs.rmSync(lock, { force: true });
    }
}
const [cmd, ...args] = process.argv.slice(2);
if (cmd === "convert" && args.length === 4)
    alone(args[3], () => convert(args[0], args[1], args[2], args[3]));
else if (cmd === "upload" && args.length === 1)
    await upload(args[0]);
else if (cmd === "check" && args.length === 1)
    await check(args[0]);
else {
    console.error("usage: gate-fill convert DUMP SALT_FILE BUCKETS OUT_DIR | upload OUT_DIR | check OUT_DIR");
    process.exit(2);
}

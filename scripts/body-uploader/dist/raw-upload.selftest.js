/**
 * Self-test for sha256-midstate.ts and raw-upload.ts, on synthetic blocks in
 * Bitcoin's format: the midstates against node:crypto; the block checks;
 * every raw chunk under the cost limit, in the canister's order (a tail
 * last, a middle piece alone, a head first), its pieces chaining midstate to
 * midstate, and all chunks together giving back the block's transactions;
 * the wtxid chunks covering the block, each proof closing.
 *
 *   npm run selftest:raw
 */
import { createHash, randomBytes } from "node:crypto";
import { IDL } from "@icp-sdk/core/candid";
import { idlFactory } from "../block_explorer.did.js";
import { sha256d } from "./chunk-proof.js";
import { midstateAfter, midstateContinue, sha256From } from "./sha256-midstate.js";
import { CHUNK_COST_TARGET, INSPECT_LIMIT, MAX_HELD, NONE_HELD, PIECE, chunkCost, equal, heldOf, parseBlock, rawChunk, rawChunks, sizeAndWeight, wtxidChunk, } from "./raw-upload.js";
let checked = 0;
let failures = 0;
function check(ok, msg) {
    checked += 1;
    if (!ok) {
        failures += 1;
        console.error(`FAIL ${msg}`);
    }
}
function throws(f, msg) {
    try {
        f();
        check(false, `${msg}: no error`);
    }
    catch {
        check(true, msg);
    }
}
const sha256 = (b) => new Uint8Array(createHash("sha256").update(b).digest());
// ---------------------------------------------------------------------------
// Midstates.
// ---------------------------------------------------------------------------
for (const len of [0, 1, 55, 56, 63, 64, 65, 119, 120, 127, 128, 129, 1000, 4096, 100_003]) {
    const data = new Uint8Array(randomBytes(len));
    for (let k = 0; k <= len; k += 64) {
        if (len > 5000 && k % 4096 !== 0)
            continue;
        check(equal(sha256From(midstateAfter(data, k), k, data.subarray(k)), sha256(data)), `sha256 of ${len} bytes from ${k}`);
    }
}
// ---------------------------------------------------------------------------
// Synthetic transactions and blocks.
// ---------------------------------------------------------------------------
function cat(...parts) {
    const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
    let o = 0;
    for (const p of parts) {
        out.set(p, o);
        o += p.length;
    }
    return out;
}
function cs(n) {
    if (n < 0xfd)
        return [n];
    if (n <= 0xffff)
        return [0xfd, n & 0xff, n >> 8];
    return [0xfe, n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, n >>> 24];
}
const u32 = (n) => [n & 0xff, (n >> 8) & 0xff, (n >> 16) & 0xff, n >>> 24];
const VALUE = [0x10, 0x27, 0, 0, 0, 0, 0, 0];
const P2PKH = cat([0x76, 0xa9, 0x14], randomBytes(20), [0x88, 0xac]);
function input() {
    const script = randomBytes(20);
    return cat(randomBytes(32), u32(0), cs(script.length), script, u32(0xffffffff));
}
function output(script = P2PKH) {
    return cat(VALUE, cs(script.length), script);
}
function legacy() {
    return cat(u32(2), [1], input(), [1], output(), u32(0));
}
// A segwit transaction whose one witness item is `witnessLen` bytes.
function segwit(witnessLen) {
    return cat(u32(2), [0, 1], [1], input(), [2], output(), output(), [1], cs(witnessLen), randomBytes(witnessLen), u32(0));
}
function coinbase(commitment, reserved) {
    const script = randomBytes(12);
    const inp = cat(new Uint8Array(32), u32(0xffffffff), cs(script.length), script, u32(0xffffffff));
    if (commitment === null)
        return cat(u32(1), [1], inp, [1], output(), u32(0));
    const commit = cat([0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed], commitment);
    return cat(u32(1), [0, 1], [1], inp, [2], output(), cat(new Uint8Array(8), cs(commit.length), commit), [1, 32], reserved, u32(0));
}
function merkleRoot(leaves) {
    let cur = leaves;
    while (cur.length > 1) {
        const next = [];
        for (let i = 0; i < cur.length; i += 2)
            next.push(sha256d(cat(cur[i], cur[i + 1] ?? cur[i])));
        cur = next;
    }
    return cur[0];
}
// The txid of a transaction we built: segwit ones have one input, so the
// witness is the bytes between the outputs and the locktime.
function txidOf(tx, outputsEnd) {
    if (!(tx[4] === 0 && tx[5] === 1))
        return sha256d(tx);
    return sha256d(cat(tx.subarray(0, 4), tx.subarray(6, outputsEnd), tx.subarray(tx.length - 4)));
}
function block(others, committed) {
    const reserved = new Uint8Array(randomBytes(32));
    let commitment = null;
    if (committed) {
        const w = merkleRoot([new Uint8Array(32), ...others.map(sha256d)]);
        commitment = sha256d(cat(w, reserved));
    }
    const txs = [coinbase(commitment, reserved), ...others];
    // Outputs end: parse just enough (our own shapes).
    const txids = txs.map((t) => txidOf(t, outputsEndOf(t)));
    const header = cat(u32(0x20000000), randomBytes(32), merkleRoot(txids), u32(0), u32(0x1d00ffff), u32(0));
    const raw = cat(header, cs(txs.length), ...txs);
    return { raw, hash: sha256d(header), txs };
}
function outputsEndOf(tx) {
    let p = 4;
    if (tx[4] === 0 && tx[5] === 1)
        p += 2;
    const ins = tx[p];
    p += 1;
    for (let i = 0; i < ins; i += 1) {
        p += 36;
        const l = tx[p];
        p += 1 + l + 4;
    }
    const outs = tx[p];
    p += 1;
    for (let i = 0; i < outs; i += 1) {
        p += 8;
        const l = tx[p];
        p += 1 + l;
    }
    return p;
}
// ---------------------------------------------------------------------------
// The raw upload, replayed as the canister checks it.
// ---------------------------------------------------------------------------
// push_raw's argument, as the agent encodes it, and what Motoko's decoder
// makes of it: it traps past one value a byte plus 1,024. The hash, the
// position and the list are three; a placeholder or a whole transaction is
// two (the variant and what it carries). Measured on PocketIC (moc 2.2.8),
// to the entry. A tail or a middle is a few more, in far more bytes.
const pushRaw = idlFactory({ IDL })._fields.find(([n]) => n === "push_raw")[1];
function decodes(entries) {
    const arg = IDL.encode(pushRaw.argTypes, [new Uint8Array(32), 0n, entries]);
    return 2 * entries.length + 3 <= arg.length + 1_024;
}
function replay(name, s, b, held = NONE_HELD) {
    const chunks = rawChunks(b, CHUNK_COST_TARGET, held);
    const got = s.txs.map(() => new Uint8Array(0));
    const pending = new Map(); // pieces of a split tx, by piece number
    let trusted = null;
    let at = { pos: 0, piece: null };
    for (const [ci, c] of chunks.entries()) {
        const where = `${name} chunk ${ci}`;
        check(c.pos === at.pos && c.piece === at.piece, `${where} starts where the last one ended`);
        check(c.cost <= CHUNK_COST_TARGET && CHUNK_COST_TARGET < INSPECT_LIMIT, `${where} cost ${c.cost} under the uploader's bound`);
        check(c.cost === chunkCost(c.entries), `${where} cost is the canister's estimate`);
        check(decodes(c.entries), `${where} of ${c.entries.length} entries within the canister's decoding limit`);
        // The uploader calls rawChunk with the default limit: the same chunk.
        const direct = rawChunk(b, c.pos, c.piece, CHUNK_COST_TARGET, held);
        check(direct.cost === c.cost && direct.entries.length === c.entries.length && direct.next.pos === c.next.pos && direct.next.piece === c.next.piece, `${where} is rawChunk's chunk with the default bound`);
        let i = c.pos;
        for (const [k, e] of c.entries.entries()) {
            if ("whole" in e) {
                check(e.whole.length <= PIECE, `${where} whole under a piece`);
                check(equal(Uint8Array.from(e.whole), s.txs[i]), `${where} whole is transaction ${i}`);
                check(i === 0 || !held(i), `${where} transaction ${i} whole, not held`);
                got[i] = Uint8Array.from(e.whole);
                i += 1;
            }
            else if ("mempool" in e) {
                // The canister takes the mempool's bytes.
                check(i > 0 && held(i) && s.txs[i].length <= PIECE, `${where} placeholder for held transaction ${i}`);
                got[i] = s.txs[i];
                i += 1;
            }
            else if ("tail" in e) {
                check(k === c.entries.length - 1, `${where} tail last`);
                const L = Number(e.tail.length);
                const n = Math.ceil(L / PIECE);
                const ms = Uint8Array.from(e.tail.midstate);
                const wtxid = sha256(sha256From(ms, (n - 1) * PIECE, Uint8Array.from(e.tail.bytes)));
                check(equal(wtxid, sha256d(s.txs[i])), `${where} tail hashes to the wtxid of ${i}`);
                pending.set(n - 1, [Uint8Array.from(e.tail.bytes)]);
                trusted = ms;
            }
            else if ("middle" in e) {
                check(c.entries.length === 1, `${where} middle alone`);
                const ms = Uint8Array.from(e.middle.midstate);
                const p = c.piece;
                // The canister: resume at the midstate, hash the piece, compare.
                const bytes = Uint8Array.from(e.middle.bytes);
                check(bytes.length === PIECE, `${where} middle is a piece`);
                const after = midstateContinue(ms, bytes);
                check(trusted !== null && equal(after, trusted), `${where} middle ${p} arrives at the trusted midstate`);
                pending.set(p, [bytes]);
                trusted = ms;
            }
            else {
                check(k === 0, `${where} head first`);
                const bytes = Uint8Array.from(e.head);
                check(trusted !== null && equal(midstateAfter(bytes, PIECE), trusted), `${where} head arrives at the trusted midstate`);
                pending.set(0, [bytes]);
                const parts = [...pending.entries()].sort((a, b) => a[0] - b[0]).map(([, v]) => v[0]);
                got[i] = cat(...parts);
                pending.clear();
                trusted = null;
                i += 1;
            }
        }
        at = c.next;
    }
    check(at.pos === s.txs.length && at.piece === null, `${name}: the chunks end after the last transaction`);
    check(got.every((t, i) => equal(t, s.txs[i])), `${name}: the chunks give back every transaction`);
    return chunks;
}
// ---------------------------------------------------------------------------
// Cases.
// ---------------------------------------------------------------------------
{
    // Small transactions only, with a commitment: a few chunks of whole
    // transactions.
    const others = [...Array.from({ length: 600 }, () => segwit(3000)), ...Array.from({ length: 300 }, legacy)];
    const s = block(others, true);
    const b = parseBlock(s.raw, s.hash);
    check(b.w !== null && b.txs.length === 901, "small: parsed with a commitment");
    const chunks = replay("small", s, b);
    check(chunks.length >= 2, `small: ${chunks.length} chunks`);
    // Wtxid chunks of 7.
    let off = 0;
    let first = true;
    while (off < b.txs.length) {
        const c = wtxidChunk(b, off, 7);
        check(c.first === first && c.offset === off && (c.end === b.txs.length) === (c.proof.length === 0), `small: wtxid chunk at ${off}`);
        check(off > 0 || equal(c.wtxids[0], new Uint8Array(32)), "small: the coinbase's wtxid is zero");
        off = c.end;
        first = false;
    }
    const sw = sizeAndWeight(b);
    const stripped = 80 + 3 + s.txs.reduce((sum, t) => sum + (t[4] === 0 && t[5] === 1 ? outputsEndOf(t) - 2 + 4 : t.length), 0);
    check(sw.size === s.raw.length && sw.strippedSize === stripped && sw.weight === 3 * stripped + s.raw.length, "small: size and weight");
}
{
    // Transactions just over 1 MiB, of 2.3 MB, of 4 pieces exactly, of 4
    // pieces and 17 bytes, and with tails of 2 and 3 bytes, between small
    // ones: tails, middle pieces and heads, a head followed by more.
    // (segwit(n) is n + 147 bytes long.)
    const others = [
        segwit(500), segwit(PIECE + 1 - 147), segwit(500), segwit(2_300_000), legacy(),
        segwit(4 * PIECE - 147), segwit(4 * PIECE - 130), segwit(10),
        segwit(PIECE + 2 - 147), segwit(2 * PIECE + 3 - 147),
    ];
    check(others[1].length === PIECE + 1 && others[5].length === 4 * PIECE, "big: the lengths");
    const s = block(others, true);
    const b = parseBlock(s.raw, s.hash);
    const chunks = replay("big", s, b);
    console.log(`big: ${chunks.length} chunks: ${chunks.map((c) => c.entries.map((e) => Object.keys(e)[0][0]).join("")).join(" ")}`);
}
{
    // No commitment: legacy transactions only, hashed by txid.
    const s = block(Array.from({ length: 50 }, legacy), false);
    const b = parseBlock(s.raw, s.hash);
    check(b.w === null && b.wtxidLevels === null, "legacy: no commitment");
    replay("legacy", s, b);
    throws(() => wtxidChunk(b, 0), "legacy: no wtxid upload");
}
{
    // Placeholders for the transactions the mempool holds: never the
    // coinbase, never one over a piece; a block all held goes in chunks of
    // MAX_HELD placeholders.
    const bits = heldOf(Uint8Array.of(0b0001_0111));
    check(!bits(0) && bits(1) && bits(2) && !bits(3) && bits(4) && !bits(5) && !bits(8) && !bits(100), "held: the bitmap's bits, never the coinbase");
    const others = [
        ...Array.from({ length: 200 }, () => segwit(300)), segwit(PIECE + 1 - 147), ...Array.from({ length: 100 }, legacy),
    ];
    const s = block(others, true);
    const b = parseBlock(s.raw, s.hash);
    const everyOther = (i) => i % 2 === 1;
    const mixed = replay("held", s, b, everyOther);
    const kinds = mixed.flatMap((c) => c.entries.map((e) => Object.keys(e)[0]));
    check(kinds.filter((k) => k === "mempool").length === 150 && kinds[0] === "whole", `held: ${kinds.filter((k) => k === "mempool").length} placeholders`);
    // Transaction 201 is over a piece: held, but in pieces.
    check(everyOther(201) && kinds.includes("tail"), "held: one over a piece goes in pieces");
    const all = block(Array.from({ length: 5000 }, legacy), false);
    const ab = parseBlock(all.raw, all.hash);
    const chunks = replay("all held", all, ab, () => true);
    // The coinbase and 1,000 placeholders, then 1,000 a chunk: the bound is
    // theirs, not the cost's.
    check(chunks[0].entries.length === 1 + MAX_HELD && chunks.slice(1).every((c) => c.entries.length === MAX_HELD) && chunks.length === 5, `all held: ${chunks.length} chunks of ${chunks.map((c) => c.entries.length).join(", ")}`);
    // As many as the cost allows trapped on mainnet (block 980,236).
    const placeholders = (n) => Array.from({ length: n }, () => ({ mempool: null }));
    check(decodes(placeholders(1_136)) && !decodes(placeholders(1_137)) && !decodes(placeholders(1_246)), "held: the decoding limit, as measured");
    check(chunkCost(placeholders(1_246)) <= CHUNK_COST_TARGET, "held: the cost alone allows 1,246 placeholders");
}
{
    // Broken blocks are refused.
    const s = block([segwit(100), legacy()], true);
    throws(() => parseBlock(s.raw, new Uint8Array(32)), "another hash");
    const flipped = Uint8Array.from(s.raw);
    flipped[flipped.length - 10] ^= 1; // in the last transaction
    throws(() => parseBlock(flipped, s.hash), "a changed transaction");
    const w = block([segwit(100)], true);
    const wit = Uint8Array.from(w.raw);
    // The witness of the last transaction: its last byte before the locktime.
    wit[wit.length - 5] ^= 1;
    throws(() => parseBlock(wit, w.hash), "a changed witness");
    const noCommit = block([segwit(100)], false);
    throws(() => parseBlock(noCommit.raw, noCommit.hash), "a witness without a commitment");
}
console.log(`${checked} checks, ${failures} failures`);
process.exit(failures === 0 ? 0 : 1);

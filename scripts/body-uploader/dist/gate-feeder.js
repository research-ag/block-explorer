/**
 * gate-feeder: sends Gate B bitcoind's headers and the blocks Gate asks for.
 *
 * Gate decides what the chain is: it checks every header itself (proof of
 * work, the bits and their retargets, the times, the versions) and follows
 * the heaviest chain it knows, over a window of 4,096 headers. When another
 * branch becomes the heaviest, Gate undoes its blocks down to the common
 * ancestor by itself. bitcoind is no source of truth: what it sends counts
 * only as far as Gate can verify it. This only carries.
 *
 *   node dist/gate-feeder.js seed SUMMARY.json
 *     The tip the fill's dump was taken at (gate-fill's summary.json
 *     names its block), once the canister holds every bucket of the dump
 *     and bitcoind confirms that block is still on the active chain. The
 *     headers are the block's ancestry, walked back parent by parent
 *     (whatever the active chain does meanwhile): first `set_headers`,
 *     the hash and median time past of every height whose MTP is within
 *     a BIP68 time lock of the tip's (65,535 × 512 s, ~388 days), and one
 *     more. A coin older than that passes any time lock. Then `set_tip`,
 *     with the hash and the last 11 blocks' times: a canister with a tip
 *     is seeded. The canister takes both only for the conversion that
 *     fills it, and `set_tip` only on the whole fill. Last, the header
 *     window's seed (`set_raw_headers`), as `run` sends it where it's
 *     missing. A seed that stopped before `set_tip` can be run again. The
 *     canister serves from the first block after its seed on.
 *
 *   node dist/gate-feeder.js run
 *     Seeds the header window if the canister has none yet (after an
 *     upgrade from a Gate without headers, say): the raw headers of its
 *     tip's ancestry, from the current difficulty period's first block,
 *     each of which Gate matches against the blocks it holds. Then, every
 *     POLL_MS (5,000): bitcoind's active chain above where it meets
 *     Gate's heaviest chain, as headers (PUSH_HEADERS a call, and no more
 *     than Gate takes ahead of its blocks); and the block Gate asks for
 *     (`chain_state`'s `next`), fetched by its hash, its transactions
 *     stripped of witnesses. While Gate undoes blocks, this waits. If
 *     bitcoind doesn't have the block Gate asks for, this waits too.
 *
 * Env: CANISTER_ID, IDENTITY_JSON (a feeder or controller), IC_URL
 * (https://icp0.io), BTC_RPC_HOST/PORT/USER/PASSWORD.
 */
import * as fs from "node:fs";
import { btcRpcFromEnv } from "./btc-rpc.js";
import { fillOf, gateActor } from "./gate-b.js";
import { displayHex, parseBlock, strippedBytes } from "./raw-upload.js";
const log = (m) => console.log(`[${new Date().toISOString()}] ${m}`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// A call that takes longer fails, and `run` tries again: a whole block
// takes about a second.
const RPC_TIMEOUT_MS = 120_000;
const rpc = btcRpcFromEnv(process.env, RPC_TIMEOUT_MS);
const internal = (display) => Uint8Array.from(Buffer.from(display, "hex").reverse());
// The longest BIP68 time lock, in seconds.
const MAX_TIME_LOCK = 65_535 * 512;
// Headers in one push_headers call (Gate takes 2,000 at most), and how far
// Gate takes them ahead of its blocks (Gate.mo's HEADERS_AHEAD).
const PUSH_HEADERS = Number(process.env.PUSH_HEADERS ?? 500);
const HEADERS_AHEAD = 2016;
// The lowest height of the header window's seed at `tip`: the current
// difficulty period's first block, and the 11 for the median time
// (HeaderChain.seedFrom).
const seedFrom = (tip) => Math.min(Math.max(0, tip - 10), tip - (tip % 2016));
// The raw headers of `tipHash`'s ancestry from height `from` up to it.
async function rawAncestry(tipHash, from) {
    const out = [];
    for (let hash = tipHash; hash !== undefined;) {
        const hdr = await rpc.call("getblockheader", [hash]);
        out.push(Buffer.from(await rpc.call("getblockheader", [hash, false]), "hex"));
        hash = hdr.height > from ? hdr.previousblockhash : undefined;
    }
    return out.reverse();
}
// The header window's seed: Gate's tip's ancestry, raw. Gate takes it only
// if each header hashes to the block it holds at its height.
async function seedHeaders(gate, height, hash) {
    const from = seedFrom(height);
    const t0 = Date.now();
    const raws = await rawAncestry(hash, from);
    await gate.set_raw_headers(raws);
    log(`set_raw_headers ${from}–${height}: ${raws.length} headers, ${((Date.now() - t0) / 1000).toFixed(1)} s`);
}
async function seed(summaryFile) {
    const summary = JSON.parse(fs.readFileSync(summaryFile, "utf8"));
    const base = summary.base;
    const gate = await gateActor(log);
    const [h0, hash0] = await gate.tip();
    if (h0 !== 0n || hash0.length > 0) {
        if (displayHex(hash0) === base) {
            log(`seeded already at ${h0} ${base}`);
            return;
        }
        throw new Error(`the canister's tip is ${h0} ${displayHex(hash0)}, not the snapshot's ${base}`);
    }
    // The fill must be whole: every bucket that has groups (the conversion
    // sends nothing for an empty one, and the canister doesn't count it).
    // A check first is best: gate-fill check.
    const [, filled] = await gate.fill_state(0n);
    const want = summary.buckets - summary.empty_buckets;
    if (Number(filled) !== want)
        throw new Error(`the canister holds ${filled} of the dump's ${want} buckets with coins: upload first`);
    // And it must be this conversion that filled them: the canister refuses
    // another's name.
    const fill = fillOf(summary);
    await gate.fill_begin(fill);
    const tipHdr = await rpc.call("getblockheader", [base]);
    if (tipHdr.confirmations < 1)
        throw new Error(`the snapshot's block ${base} left the active chain: reinstall Gate, dump and fill again`);
    const height = tipHdr.height;
    // The snapshot block's ancestry, one request at a time (bitcoind serves
    // block_explorer's relays too, and hundreds of requests in flight
    // starve them), back to the first header whose MTP is at least
    // MAX_TIME_LOCK before the tip's.
    const cutoff = tipHdr.mediantime - MAX_TIME_LOCK;
    const t0 = Date.now();
    const chain = [tipHdr];
    for (let hdr = tipHdr; hdr.mediantime >= cutoff && hdr.previousblockhash;) {
        hdr = await rpc.call("getblockheader", [hdr.previousblockhash]);
        chain.push(hdr);
    }
    chain.reverse();
    log(`${chain.length} headers, ${chain[0].height}–${height}, read in ${((Date.now() - t0) / 1000).toFixed(1)} s: ${chain[0].height}'s MTP is before ${cutoff}, the tip's ${tipHdr.mediantime} less a time lock`);
    // All but the tip's, which `set_tip` writes.
    for (let a = 0; a < chain.length - 1; a += 20_000) {
        const part = chain.slice(a, Math.min(chain.length - 1, a + 20_000));
        const t1 = Date.now();
        await gate.set_headers(fill.sha256, part.map((h) => [BigInt(h.height), internal(h.hash), h.mediantime]));
        log(`set_headers ${part[0].height}–${part[part.length - 1].height}: sent in ${((Date.now() - t1) / 1000).toFixed(1)} s`);
    }
    const last = chain.slice(-11);
    const now = await rpc.call("getblockheader", [base]);
    if (now.confirmations < 1)
        throw new Error(`the snapshot's block ${base} left the active chain during the seed: reinstall Gate, dump and fill again`);
    await gate.set_tip(BigInt(height), internal(base), last.map((h) => h.time));
    log(`set_tip ${height} ${base}, times ${last.map((h) => h.time).join(" ")}`);
    await seedHeaders(gate, height, base);
    // What `set_tip` took, not what `tip` says: a query may reach a replica
    // that hasn't got there.
    log(`the canister's tip: ${height} ${base}; it serves from the first block after it on`);
}
// Where bitcoind's active chain leaves Gate's heaviest chain: the height
// of their last common header, walked down from Gate's header tip (which
// Gate had from bitcoind, unless someone else sent it).
async function commonWithNode(hash) {
    for (;;) {
        const hdr = await rpc.call("getblockheader", [hash]);
        if (hdr.confirmations >= 0)
            return hdr.height;
        if (!hdr.previousblockhash)
            throw new Error(`no common header with bitcoind's active chain below ${hash}`);
        hash = hdr.previousblockhash;
    }
}
// bitcoind's active chain above Gate's header tip, as far as Gate takes it
// now: the number of headers Gate took (0 when it had them all).
async function pushHeaders(gate, tip, headerTip) {
    const common = await commonWithNode(headerTip);
    const best = await rpc.call("getblockcount");
    const to = Math.min(best, common + PUSH_HEADERS, tip + HEADERS_AHEAD);
    if (to <= common)
        return 0;
    const raws = [];
    for (let h = common + 1; h <= to; h++) {
        const hash = await rpc.call("getblockhash", [h]);
        raws.push(Buffer.from(await rpc.call("getblockheader", [hash, false]), "hex"));
    }
    const r = await gate.push_headers(raws);
    const [refused] = r.refused;
    const what = `headers ${common + 1}–${to}: ${r.taken} new, ${r.known} known${r.switched > 0n ? `, the heaviest chain switched ${r.switched}×` : ""}; Gate's header tip ${r.header_tip}`;
    if (refused !== undefined)
        log(`${what}; refused at ${common + 1 + Number(refused.index)}: ${refused.why}`);
    else
        log(what);
    return Number(r.taken);
}
async function run() {
    const gate = await gateActor(log);
    const poll = Number(process.env.POLL_MS ?? 5_000);
    // The height the canister's own reply (push_block) last gave. A query may
    // reach a replica a round behind, and acting on its stale state would
    // resend the block just applied: until the query shows this height (30 s
    // at most), it waits.
    let known = null;
    let knownAt = 0;
    // What was last logged of a wait, not to log it at every poll.
    let told = "";
    const tell = (m) => {
        if (m !== told)
            log(m);
        told = m;
    };
    for (;;) {
        try {
            const st = await gate.chain_state();
            if (st.tip.hash.length === 0)
                throw new Error("the canister has no tip: seed it first");
            const height = Number(st.tip.height);
            if (known !== null && height !== known && Date.now() - knownAt < 30_000) {
                await sleep(1_000);
                continue;
            }
            known = null;
            if (!st.header_tip.ready) {
                await seedHeaders(gate, height, displayHex(st.tip.hash));
                continue;
            }
            if (await pushHeaders(gate, height, displayHex(st.header_tip.hash)) > 0) {
                told = "";
                continue;
            }
            const [undoTo] = st.undo_to;
            if (undoTo !== undefined) {
                const [failed] = st.undo_failed;
                tell(failed !== undefined
                    ? `Gate's tip ${height} left the heaviest chain, and its undo failed: ${failed}`
                    : `Gate's tip ${height} left the heaviest chain: Gate undoes its blocks down to ${undoTo}`);
                await sleep(poll);
                continue;
            }
            const [next] = st.next;
            if (next === undefined) {
                tell(`at the tip ${height}`);
                await sleep(poll);
                continue;
            }
            const nextHash = displayHex(next.hash);
            let raw;
            try {
                raw = Buffer.from(await rpc.call("getblock", [nextHash, 0]), "hex");
            }
            catch (e) {
                tell(`Gate takes block ${next.height} ${nextHash} next, which bitcoind can't give: ${String(e).slice(0, 200)}`);
                await sleep(poll);
                continue;
            }
            const block = parseBlock(raw, internal(nextHash));
            const txs = block.txs.map(strippedBytes);
            const bytes = txs.reduce((s, t) => s + t.length, 0);
            const t0 = Date.now();
            const r = await gate.push_block(block.header, txs);
            known = Number(r.height);
            knownAt = Date.now();
            told = "";
            log(`block ${r.height} ${nextHash}: ${r.txs} txs, ${r.inputs} inputs, ${r.outputs} outputs, ${r.mempool_removed} out of the mempool, ${bytes.toLocaleString()} bytes, ${((Date.now() - t0) / 1000).toFixed(1)} s`);
        }
        catch (e) {
            log(`error: ${String(e).slice(0, 500)}`);
            known = null;
            told = "";
            await sleep(30_000);
        }
    }
}
const [cmd, ...args] = process.argv.slice(2);
if (cmd === "seed" && args.length === 1)
    await seed(args[0]);
else if (cmd === "run" && args.length === 0)
    await run();
else {
    console.error("usage: gate-feeder seed SUMMARY.json | run");
    process.exit(2);
}

/**
 * gate-feeder: keeps Gate B on bitcoind's active chain.
 *
 *   node dist/gate-feeder.js seed SUMMARY.json
 *     The tip the fill's dump was taken at (gate-fill's summary.json
 *     names its block), once bitcoind confirms that block is still on
 *     the active chain. First `set_headers`: the hash and median time
 *     past of every height whose MTP is within a BIP68 time lock of the
 *     tip's (65,535 × 512 s, ~388 days), and one more. A coin older than
 *     that passes any time lock. Then `set_tip`, last, with the hash and
 *     the last 11 blocks' times: a canister with a tip is seeded. A seed
 *     that stopped before `set_tip` can be run again.
 *
 *   node dist/gate-feeder.js run
 *     Pushes each block after the canister's tip, its transactions
 *     stripped of witnesses; when the tip leaves the active chain (a
 *     reorg), undoes blocks until it is back on it. Polls every
 *     POLL_MS (5,000). If the snapshot's own block leaves the active
 *     chain, nothing can undo it: it stops (exit 3) for a new dump and
 *     fill.
 *
 * Env: CANISTER_ID, IDENTITY_JSON (a feeder or controller), IC_URL
 * (https://icp0.io), BTC_RPC_HOST/PORT/USER/PASSWORD.
 */
import * as fs from "node:fs";
import { btcRpcFromEnv } from "./btc-rpc.js";
import { gateActor } from "./gate-b.js";
import { displayHex, parseBlock, strippedBytes } from "./raw-upload.js";
const log = (m) => console.log(`[${new Date().toISOString()}] ${m}`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const rpc = btcRpcFromEnv();
const internal = (display) => Uint8Array.from(Buffer.from(display, "hex").reverse());
// The headers at heights from..to-1, one request at a time: bitcoind serves
// block_explorer's relays too, and hundreds of requests in flight starve
// them (its work queue is shared). Each header names the next one.
async function headersFrom(from, to) {
    const out = [];
    let hash = await rpc.call("getblockhash", [from]);
    for (let h = from; h < to; h++) {
        const hdr = await rpc.call("getblockheader", [hash]);
        if (hdr.height !== h)
            throw new Error(`header ${hash} is at ${hdr.height}, not ${h}`);
        out.push(hdr);
        if (h + 1 < to) {
            if (!hdr.nextblockhash)
                throw new Error(`header ${h} ${hash} has no successor on the active chain`);
            hash = hdr.nextblockhash;
        }
    }
    return out;
}
// The longest BIP68 time lock, in seconds.
const MAX_TIME_LOCK = 65_535 * 512;
async function seed(summaryFile) {
    const base = JSON.parse(fs.readFileSync(summaryFile, "utf8")).base;
    const gate = await gateActor(log);
    const tipHdr = await rpc.call("getblockheader", [base]);
    if (tipHdr.confirmations < 1)
        throw new Error(`the snapshot's block ${base} left the active chain: dump and fill again`);
    const height = tipHdr.height;
    const [h0, hash0] = await gate.tip();
    if (h0 !== 0n || hash0.length > 0) {
        if (Number(h0) === height && displayHex(hash0) === base) {
            log(`seeded already at ${height} ${base}`);
            return;
        }
        throw new Error(`the canister's tip is ${h0} ${displayHex(hash0)}, not the snapshot's ${height} ${base}`);
    }
    // The heights whose MTP the window needs: back to the first one at
    // least MAX_TIME_LOCK before the tip's MTP.
    const cutoff = tipHdr.mediantime - MAX_TIME_LOCK;
    let from = Math.max(0, height - 60_000);
    for (;;) {
        const [h] = await headersFrom(from, from + 1);
        if (h.mediantime < cutoff || from === 0)
            break;
        from = Math.max(0, from - 5_000);
    }
    log(`headers from ${from}: its MTP is before ${cutoff}, the tip's ${tipHdr.mediantime} less a time lock`);
    for (let a = from; a < height; a += 20_000) {
        const b = Math.min(height, a + 20_000);
        const t0 = Date.now();
        const hs = await headersFrom(a, b);
        const t1 = Date.now();
        await gate.set_headers(hs.map((h) => [BigInt(h.height), internal(h.hash), h.mediantime]));
        log(`set_headers ${a}–${b - 1}: read in ${((t1 - t0) / 1000).toFixed(1)} s, sent in ${((Date.now() - t1) / 1000).toFixed(1)} s`);
    }
    const last = await headersFrom(height - 10, height + 1);
    if (last[10].hash !== base)
        throw new Error(`height ${height} is ${last[10].hash} now, not ${base}: dump and fill again`);
    await gate.set_tip(BigInt(height), internal(base), last.map((h) => h.time));
    log(`set_tip ${height} ${base}, times ${last.map((h) => h.time).join(" ")}`);
    const [h1, hash] = await gate.tip();
    log(`the canister's tip: ${h1} ${displayHex(hash)}`);
}
async function run() {
    const gate = await gateActor(log);
    const poll = Number(process.env.POLL_MS ?? 5_000);
    let waitingAt = -1;
    // The height the canister's own reply (push_block, undo_block) last gave.
    // A query may reach a replica a round behind, and acting on its stale tip
    // would resend the block just applied, or undo a second block: until the
    // query shows this height (30 s at most), it waits.
    let known = null;
    let knownAt = 0;
    for (;;) {
        try {
            const [h, hashBytes] = await gate.tip();
            if (hashBytes.length === 0)
                throw new Error("the canister has no tip: seed it first");
            const height = Number(h);
            if (known !== null && height !== known && Date.now() - knownAt < 30_000) {
                await sleep(1_000);
                continue;
            }
            known = null;
            const hash = displayHex(hashBytes);
            const hdr = await rpc.call("getblockheader", [hash]);
            if (hdr.confirmations < 0) {
                log(`the tip ${height} ${hash} left the active chain: undo`);
                try {
                    const n = await gate.undo_block();
                    log(`  undone, the tip is at ${n}`);
                    known = Number(n);
                    knownAt = Date.now();
                }
                catch (e) {
                    if (String(e).includes("nothing to undo")) {
                        log(`the snapshot's block ${height} ${hash} left the active chain: nothing can undo it. Dump and fill again.`);
                        process.exit(3);
                    }
                    throw e;
                }
                continue;
            }
            const best = await rpc.call("getblockcount");
            if (best <= height) {
                if (waitingAt !== height)
                    log(`at the tip ${height}`);
                waitingAt = height;
                await sleep(poll);
                continue;
            }
            const nextHash = await rpc.call("getblockhash", [height + 1]);
            const raw = Buffer.from(await rpc.call("getblock", [nextHash, 0]), "hex");
            const block = parseBlock(raw, internal(nextHash));
            const txs = block.txs.map(strippedBytes);
            const bytes = txs.reduce((s, t) => s + t.length, 0);
            const t0 = Date.now();
            const r = await gate.push_block(block.header, txs);
            known = Number(r.height);
            knownAt = Date.now();
            log(`block ${r.height} ${nextHash}: ${r.txs} txs, ${r.inputs} inputs, ${r.outputs} outputs, ${r.mempool_removed} out of the mempool, ${bytes.toLocaleString()} bytes, ${((Date.now() - t0) / 1000).toFixed(1)} s`);
        }
        catch (e) {
            log(`error: ${String(e).slice(0, 500)}`);
            known = null;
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

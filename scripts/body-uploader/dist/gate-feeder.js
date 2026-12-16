/**
 * gate-feeder: keeps Gate B on bitcoind's active chain.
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
 *     last, with the hash and the last 11 blocks' times: a canister with a
 *     tip is seeded. The canister takes both only for the conversion that
 *     fills it, and `set_tip` only on the whole fill. A seed that stopped
 *     before `set_tip` can be run again. The canister answers for the
 *     mempool only after `run`'s first block: the snapshot's block may
 *     leave the active chain between the seed's last look and `set_tip`,
 *     and `run` looks again.
 *
 *   node dist/gate-feeder.js run
 *     Pushes each block after the canister's tip, its transactions
 *     stripped of witnesses; when the tip leaves the active chain (a
 *     reorg), undoes blocks until it is back on it, each undo only while
 *     the canister's tip is the one it checked. Polls every POLL_MS
 *     (5,000). If the snapshot's own block leaves the active chain,
 *     nothing can undo it: the canister stops serving (`get` and the
 *     mempool's uploads then fail, rather than answer for another branch)
 *     and this stops (exit 3), for a reinstall, a new dump and a fill. If
 *     the block comes back instead, start this again, then `serve`: so
 *     that something follows the chain once the service is on. No block
 *     turns the service on by itself, as one sent before the undo may
 *     come after it. While the canister is out of service and the feed
 *     goes on (that undo's reply was lost, say), this logs why, again at
 *     each block.
 *
 *   node dist/gate-feeder.js serve
 *     Ends a stop of the service, if bitcoind has the canister's tip on
 *     its active chain. The canister refuses if its tip is another block
 *     by then, or if it was stopped again. Only with `run` running, which
 *     gate-b.sh checks: nothing else would notice the next reorg. A
 *     canister that was only seeded isn't stopped: its service starts
 *     with `run`'s first block.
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
    // What `set_tip` took, not what `tip` says: a query may reach a replica
    // that hasn't got there.
    log(`the canister's tip: ${height} ${base}; it serves from the feeder's first block on`);
}
async function serve() {
    const gate = await gateActor(log);
    // The stop first, then bitcoind: what it says is newer than the stop.
    const [off] = await gate.out_of_service();
    if (off === undefined)
        return log("the canister is in service already");
    const [stop] = off.stop;
    if (stop === undefined)
        throw new Error(`there is no stop to end: ${off.why}`);
    if (off.tip.length === 0)
        throw new Error("the canister has no tip: seed it first");
    const hash = displayHex(off.tip);
    const hdr = await rpc.call("getblockheader", [hash]);
    if (hdr.confirmations < 0)
        throw new Error(`the canister's tip ${hash} isn't on the active chain: not turned on`);
    const [still] = await gate.set_serving([{ tip: off.tip, stop }]);
    log(still === undefined ? `the service is on, at ${hdr.height} ${hash}` : `the stop at ${hdr.height} ${hash} is over, but: ${still}`);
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
    // Why the canister didn't serve at the last look, if logged.
    let told = "";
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
                // Only if the canister's tip is still this one: a stale query, or
                // an undo whose reply was lost, leaves it at another.
                const r = await gate.undo_block(hashBytes);
                if ("undone" in r) {
                    log(`  undone: the tip is ${r.undone.height} ${displayHex(r.undone.hash)}, ${r.undone.evicted} mempool transactions evicted (their inputs went)`);
                    known = Number(r.undone.height);
                }
                else if ("moved" in r) {
                    log(`  not undone: the canister's tip is ${r.moved.height} ${displayHex(r.moved.hash)} by now`);
                    known = Number(r.moved.height);
                }
                else {
                    log(`the snapshot's block ${height} ${hash} left the active chain: nothing can undo it. Gate stopped serving: reinstall it, dump and fill again (or, if the block comes back, start this again, then gate-feeder serve).`);
                    process.exit(3);
                }
                knownAt = Date.now();
                continue;
            }
            // The feed may go on while the service is off. A failure of this
            // look doesn't stop the feed.
            const [off] = await gate.out_of_service().catch(() => []);
            const why = off?.why ?? "";
            if (why !== told && why)
                log(`${why}. The feed goes on${off?.stop.length ? "; gate-feeder serve turns the service on" : ""}.`);
            told = why;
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
            told = "";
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
else if (cmd === "serve" && args.length === 0)
    await serve();
else {
    console.error("usage: gate-feeder seed SUMMARY.json | run | serve");
    process.exit(2);
}

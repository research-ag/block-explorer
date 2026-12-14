/**
 * gate-feeder: keeps Gate B on bitcoind's active chain.
 *
 *   node dist/gate-feeder.js seed HEIGHT [MTP_DEPTH]
 *     The tip the fill's dump was taken at: `set_tip` with the hash and
 *     the last 11 blocks' times, and `set_headers` with each of the
 *     MTP_DEPTH (60,000) heights below it (hash and median time past).
 *     BIP68 needs no older one: a time lock is at most 65,535 × 512 s
 *     (~388 days, ~56K blocks), and an older coin passes it.
 *
 *   node dist/gate-feeder.js run
 *     Pushes each block after the canister's tip, its transactions
 *     stripped of witnesses; when the tip leaves the active chain (a
 *     reorg), undoes blocks until it is back on it. Polls every
 *     POLL_MS (5,000).
 *
 * Env: CANISTER_ID, IDENTITY_JSON (a feeder or controller), IC_URL
 * (https://icp0.io), BTC_RPC_HOST/PORT/USER/PASSWORD.
 */
import { btcRpcFromEnv } from "./btc-rpc.js";
import { gateActor } from "./gate-b.js";
import { displayHex, parseBlock, strippedBytes } from "./raw-upload.js";
const log = (m) => console.log(`[${new Date().toISOString()}] ${m}`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const rpc = btcRpcFromEnv();
const internal = (display) => Uint8Array.from(Buffer.from(display, "hex").reverse());
async function headersAt(heights) {
    const out = [];
    for (let i = 0; i < heights.length; i += 500) {
        const part = heights.slice(i, i + 500);
        const hashes = await Promise.all(part.map((h) => rpc.call("getblockhash", [h])));
        out.push(...(await Promise.all(hashes.map((x) => rpc.call("getblockheader", [x])))));
    }
    return out;
}
async function seed(height, depth) {
    const gate = await gateActor(log);
    const [h0] = await gate.tip();
    if (h0 !== 0n)
        throw new Error(`the canister's tip is at ${h0} already`);
    const last = await headersAt(Array.from({ length: 11 }, (_, i) => height - 10 + i));
    const tip = last[10];
    await gate.set_tip(BigInt(height), internal(tip.hash), last.map((h) => h.time));
    log(`set_tip ${height} ${tip.hash}, times ${last.map((h) => h.time).join(" ")}`);
    const from = Math.max(0, height - depth);
    for (let a = from; a < height; a += 20_000) {
        const b = Math.min(height, a + 20_000);
        const hs = await headersAt(Array.from({ length: b - a }, (_, i) => a + i));
        await gate.set_headers(hs.map((h) => [BigInt(h.height), internal(h.hash), h.mediantime]));
        log(`set_headers ${a}–${b - 1}`);
    }
    const [h1, hash] = await gate.tip();
    log(`the canister's tip: ${h1} ${displayHex(hash)}`);
}
async function run() {
    const gate = await gateActor(log);
    const poll = Number(process.env.POLL_MS ?? 5_000);
    let waitingAt = -1;
    for (;;) {
        try {
            const [h, hashBytes] = await gate.tip();
            if (hashBytes.length === 0)
                throw new Error("the canister has no tip: seed it first");
            const height = Number(h);
            const hash = displayHex(hashBytes);
            const hdr = await rpc.call("getblockheader", [hash]);
            if (hdr.confirmations < 0) {
                log(`the tip ${height} ${hash} left the active chain: undo`);
                const n = await gate.undo_block();
                log(`  undone, the tip is at ${n}`);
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
            log(`block ${r.height} ${nextHash}: ${r.txs} txs, ${r.inputs} inputs, ${r.outputs} outputs, ${r.mempool_removed} out of the mempool, ${bytes.toLocaleString()} bytes, ${((Date.now() - t0) / 1000).toFixed(1)} s`);
        }
        catch (e) {
            log(`error: ${String(e).slice(0, 500)}`);
            await sleep(30_000);
        }
    }
}
const [cmd, ...args] = process.argv.slice(2);
if (cmd === "seed" && (args.length === 1 || args.length === 2))
    await seed(Number(args[0]), Number(args[1] ?? 60_000));
else if (cmd === "run" && args.length === 0)
    await run();
else {
    console.error("usage: gate-feeder seed HEIGHT [MTP_DEPTH] | run");
    process.exit(2);
}

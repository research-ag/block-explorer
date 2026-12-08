/**
 * set-compare
 *
 * Compares the block_explorer canister's UTXO set with our node's
 * dumptxoutset at the same block (step 1d of docs/utxo-set-spec.md, "The
 * comparison"), by outpoint, amount and script:
 *
 *   1. on the node, with the raw upload held at the dump's block (the
 *      raw-uploader's STOP_AT): `utxo-snapshot.py digest DUMP OUT`;
 *   2. here: `node dist/set-compare.js OUT/digest.json`.
 *
 * The canister must be at the dump's block: its raw upload's newest block
 * is the dump's, with no block in progress and none being undone, before
 * and after the read, and no block applied or undone in between (step 1e:
 * STOP_AT holds the raw upload, not a reorg's undo, which may undo the
 * dump's block and apply it again while the set is read). The
 * set's invariants are checked page by page (check_page, check_totals);
 * then the set is read out (dump_page, in WORKERS ranges of leaves at once)
 * and digested as the converter digests the dump (set-digest.ts), and the
 * two compared bucket by bucket.
 *
 * Buckets that differ: run `digest` again with `--list` and those buckets,
 * and this again with the new digest.json (listed.bin beside it): it then
 * lists the coins that are missing, extra or different.
 *
 * Environment variables:
 *   IC_URL=https://icp0.io
 *   CANISTER_ID=                          # required
 *   WORKERS=8                             # dump_page ranges read at once
 *
 * Queries only, anonymous.
 */
import { readFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { HttpAgent, Actor, AnonymousIdentity } from "@icp-sdk/core/agent";
import { idlFactory } from "../block_explorer.did.js";
import { BUCKETS, Digest, bucketOf, coinHash } from "./set-digest.js";
const IC_URL = process.env.IC_URL ?? "https://icp0.io";
const CANISTER_ID = process.env.CANISTER_ID ?? "";
const WORKERS = Number(process.env.WORKERS ?? 8);
const PAGE_BYTES = 1500000n;
const CHECK_LEAVES = 20000n;
function log(msg) {
    console.log(`${new Date().toISOString()} ${msg}`);
}
const hex = (b) => Buffer.from(Uint8Array.from(b)).toString("hex");
const display = (b) => Buffer.from(Uint8Array.from(b)).reverse().toString("hex");
// The canister at the dump's block: the raw upload's newest block is the
// dump's, nothing in progress, nothing being undone, the set loaded and not
// halted.
function atBlock(s, hash) {
    const why = [];
    const set = s.set[0];
    if (!set)
        return ["the canister has no UTXO set"];
    if (set.loading.length > 0)
        why.push("the snapshot is still loading");
    if (set.halted.length > 0)
        why.push(`the set is halted: ${set.halted[0]}`);
    const p = set.in_progress[0];
    if (p)
        why.push(`block ${p.height} is in progress`);
    const u = set.log.undoing[0];
    if (u)
        why.push(`block ${display(u)} is being undone (a reorg)`);
    const newest = s.newest[0];
    if (!newest)
        why.push("the raw upload has no newest block");
    else if (display(newest.hash) !== hash)
        why.push(`the raw upload is at ${newest.height} (${display(newest.hash)}), not the dump's block ${hash}`);
    return why;
}
async function main() {
    const file = process.argv[2];
    if (!file || !CANISTER_ID) {
        console.error("usage: CANISTER_ID=... node dist/set-compare.js OUT/digest.json");
        return 2;
    }
    const want = JSON.parse(readFileSync(file, "utf8"));
    if (want.buckets.length !== BUCKETS)
        throw new Error(`digest.json has ${want.buckets.length} buckets, not ${BUCKETS}`);
    const listed = new Set(want.listed);
    const agent = await HttpAgent.create({ host: IC_URL, identity: new AnonymousIdentity() });
    if (!["icp0.io", "ic0.app"].some((h) => IC_URL.includes(h)))
        await agent.fetchRootKey();
    const c = Actor.createActor(idlFactory, { agent, canisterId: CANISTER_ID });
    const before = await c.status();
    const why = atBlock(before, want.hash);
    if (why.length > 0) {
        log(`not at the dump's block: ${why.join("; ")}`);
        return 2;
    }
    log(`the canister is at ${before.newest[0].height} (${want.hash}); the dump has ${want.coins} coins, the set ${before.set[0].set.utxos}`);
    const failures = [];
    // 1. The invariants, paged.
    let listedCoins = 0n;
    let flagged = 0n;
    const errs = [];
    for (const other of [false, true]) {
        // A page stops at the canister's budget, within a script's list if it
        // must: it goes on from `next` with `walk`.
        let from = 0n;
        let walk = [];
        for (;;) {
            const p = await c.check_page(other, from, CHECK_LEAVES, walk);
            errs.push(...p.errs);
            listedCoins += p.listed;
            flagged += p.flagged;
            if (p.leaves > from && p.next <= from && p.walk.length === 0)
                throw new Error(`check_page(${other}, ${from}) made no progress`);
            from = p.next;
            walk = p.walk;
            if (from >= p.leaves)
                break;
        }
    }
    errs.push(...(await c.check_totals(listedCoins, flagged)));
    log(`invariants: ${errs.length === 0 ? "hold" : `${errs.length} violations: ${errs.slice(0, 5).join("; ")}`} (${listedCoins} coins listed)`);
    if (errs.length > 0)
        failures.push("the invariants");
    // 2. The set read out, in ranges of leaves at once.
    const got = new Digest();
    const coinsOf = new Map(); // the listed buckets'
    let pages = 0;
    let coins = 0;
    const t0 = Date.now();
    for (const high of [false, true]) {
        const leaves = Number((await c.dump_page(high, 0n, 0n, 0n)).leaves);
        const span = Math.ceil(leaves / WORKERS);
        await Promise.all(Array.from({ length: WORKERS }, async (_, w) => {
            const to = BigInt(Math.min(leaves, (w + 1) * span));
            let from = BigInt(w * span);
            while (from < to) {
                const p = await c.dump_page(high, from, to, PAGE_BYTES);
                pages += 1;
                for (const e of p.entries) {
                    const txid = Uint8Array.from(e.txid);
                    const script = Uint8Array.from(e.script);
                    const h = coinHash(txid, Number(e.vout), e.amount, script);
                    got.add(h);
                    coins += 1;
                    if (listed.has(bucketOf(h))) {
                        const key = `${hex(txid)}:${e.vout}`;
                        if (coinsOf.has(key))
                            failures.push(`listed twice: ${key}`);
                        coinsOf.set(key, { amount: e.amount, script: hex(script) });
                    }
                }
                if (p.next <= from)
                    throw new Error(`dump_page(${high}, ${from}, ${to}) made no progress`);
                from = p.next;
                if (pages % 500 === 0)
                    log(`  ${pages} pages, ${coins} coins, ${((Date.now() - t0) / 1000).toFixed(0)} s`);
            }
        }));
    }
    log(`read ${coins} coins in ${pages} pages, ${((Date.now() - t0) / 1000).toFixed(0)} s`);
    // The set stood still meanwhile.
    const after = await c.status();
    const moved = atBlock(after, want.hash);
    const [s0, s1] = [before.set[0], after.set[0]];
    if (s1 && (s1.blocks_applied !== s0.blocks_applied || s1.log.blocks_undone !== s0.log.blocks_undone)) {
        moved.push(`blocks applied ${s0.blocks_applied} -> ${s1.blocks_applied}, undone ${s0.log.blocks_undone} -> ${s1.log.blocks_undone}`);
    }
    if (moved.length > 0)
        failures.push(`the canister moved during the read: ${moved.join("; ")}`);
    // 3. Bucket by bucket.
    const mine = got.buckets();
    const differ = [];
    for (let b = 0; b < BUCKETS; b++)
        if (mine[b] !== want.buckets[b])
            differ.push(b);
    if (coins !== want.coins)
        failures.push(`${coins} coins, the dump has ${want.coins}`);
    if (differ.length > 0) {
        failures.push(`${differ.length} buckets differ`);
        log(`buckets that differ (first 50): ${differ.slice(0, 50).join(",")}`);
    }
    // 4. The listed buckets, coin by coin.
    const listedBin = join(dirname(file), "listed.bin");
    if (listed.size > 0 && existsSync(listedBin)) {
        const exp = readFileSync(listedBin);
        const wantCoins = new Map();
        for (let at = 0; at < exp.length;) {
            const txid = exp.subarray(at, at + 32);
            const vout = exp.readUInt32LE(at + 32);
            const amount = exp.readBigUInt64LE(at + 36);
            const len = exp.readUInt16LE(at + 44);
            wantCoins.set(`${hex(txid)}:${vout}`, { amount, script: hex(exp.subarray(at + 46, at + 46 + len)) });
            at += 46 + len;
        }
        const out = [];
        for (const [k, w] of wantCoins) {
            const g = coinsOf.get(k);
            if (!g)
                out.push(`missing ${k} ${w.amount} ${w.script}`);
            else if (g.amount !== w.amount || g.script !== w.script)
                out.push(`differs ${k}: ${g.amount} ${g.script} vs the node's ${w.amount} ${w.script}`);
        }
        for (const [k, g] of coinsOf)
            if (!wantCoins.has(k))
                out.push(`extra ${k} ${g.amount} ${g.script}`);
        log(`the ${listed.size} listed buckets: ${wantCoins.size} coins in the dump, ${coinsOf.size} in the set, ${out.length} differences`);
        for (const line of out.slice(0, 200))
            log(`  ${line}`);
    }
    if (failures.length === 0)
        log(`EQUAL: the set at ${want.hash} is the node's, ${coins} coins`);
    else
        for (const f of failures)
            log(`FAIL ${f}`);
    return failures.length === 0 ? 0 : 1;
}
main().then((code) => process.exit(code), (err) => { console.error(err); process.exit(1); });

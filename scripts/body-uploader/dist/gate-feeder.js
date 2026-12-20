/**
 * gate-feeder: sends Gate B bitcoind's headers and the blocks Gate asks for.
 *
 * Gate decides what the chain is: it checks every header itself (proof of
 * work, the bits and their retargets, the times, the versions) and follows
 * the heaviest chain it knows, over a window of 6,144 headers. When another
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
 *     missing. A seed that stopped can be run again: before `set_tip`, all
 *     of it; after, the header window's seed alone, where it's missing. The
 *     canister serves from the first block after its seed on.
 *
 *   node dist/gate-feeder.js run
 *     Seeds the header window if the canister has none yet (after an
 *     upgrade from a Gate without headers, say): the raw headers of its
 *     tip's ancestry, from the current difficulty period's first block
 *     (or deeper: HeaderChain.seedFrom), each of which Gate matches
 *     against the blocks it holds. Then, every POLL_MS (5,000): bitcoind's
 *     active chain above where it meets Gate's heaviest chain (or Gate's
 *     tip, where bitcoind doesn't know Gate's header tip), as headers
 *     (PUSH_HEADERS a call, going on from the last one sent while Gate
 *     holds the branch beside its heaviest chain, that one sent again first
 *     so that Gate's answer says it still holds it, and no more than Gate
 *     takes ahead of its blocks: one more where bitcoind's branch ties
 *     Gate's heaviest chain there); the other branches bitcoind knows
 *     (`getchaintips`) where Gate keeps a branch, each once Gate took it
 *     whole (one it refused goes again a minute on; all go again after a
 *     controller seeds Gate's header window anew, or where Gate's undo
 *     lowers the floor it keeps branches above), one a poll and only while
 *     there is no block to send; and the block Gate asks for
 *     (`chain_state`'s `next`), fetched by its hash, its transactions
 *     stripped of witnesses. While Gate undoes blocks, this waits. If
 *     bitcoind doesn't have the block Gate asks for, this waits too. Where
 *     bitcoind's chain leaves Gate's deeper than Gate weighs a branch
 *     (HeaderChain.FORK_DEPTH below its blocks, or the window's low end),
 *     this says so as an error at every new bitcoind tip, and sends none
 *     of that chain's headers: Gate keeps its chain and serves it, and a controller must
 *     look (a reorg that deep, or bitcoind far behind: reinstall Gate, dump
 *     and fill again, if bitcoind is right).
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
// New headers in one push_headers call (Gate takes 2,000 at most, the last
// one sent again first included), and how far Gate takes them ahead of its
// blocks (Gate.mo's HEADERS_AHEAD).
const PUSH_HEADERS = Number(process.env.PUSH_HEADERS ?? 500);
const MAX_HEADERS = 2000;
// How long a branch Gate refused waits before it goes again.
const TIP_RETRY_MS = 60_000;
const HEADERS_AHEAD = 2016;
// How far below its blocks Gate keeps a branch (HeaderChain.FORK_DEPTH).
const FORK_DEPTH = 2000;
// The lowest height of the header window's seed at `tip`
// (HeaderChain.seedFrom): the current difficulty period's first block, and
// far enough down for a branch that forks SEED_FORK_DEPTH below the tip
// (its parent's 10 ancestors, and the period before's first block where
// the branch reaches the period's first).
const SEED_FORK_DEPTH = 100;
const seedFrom = (tip) => {
    const fork = Math.max(0, tip - SEED_FORK_DEPTH);
    const period = tip - (tip % 2016);
    const low = Math.min(Math.max(0, fork - 10), period);
    return period > fork && period >= 2016 ? Math.min(low, period - 2016) : low;
};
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
            // A seed cut short after `set_tip`: the header window's is the rest.
            if (!(await gate.chain_state()).header_tip.ready) {
                log(`seeded already at ${h0} ${base}, but for the header window`);
                await seedHeaders(gate, Number(h0), base);
                return;
            }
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
// Where bitcoind's active chain leaves the chain of header `hash`: the
// height of their last common header, walked down from it; or, once the
// walk is below `floor`, its height there.
async function commonWithNode(hash, floor = 0) {
    for (;;) {
        const hdr = await rpc.call("getblockheader", [hash]);
        if (hdr.confirmations >= 0 || hdr.height < floor)
            return hdr.height;
        if (!hdr.previousblockhash)
            throw new Error(`no common header with bitcoind's active chain below ${hash}`);
        hash = hdr.previousblockhash;
    }
}
// bitcoind's error for a hash it doesn't know (RPC_INVALID_ADDRESS_OR_KEY),
// in the error's JSON, after an HTTP 500 or in a reply.
const unknownToNode = (e) => /"code":\s*-5\b/.test(String(e));
// The last header sent that Gate took or held, a header of bitcoind's
// active chain. Gate holds a branch beside its heaviest chain until it
// outweighs it, which may take more than one call (a tie keeps the first
// seen): the next call goes on from this header, not from where Gate's
// heaviest chain and bitcoind's meet, which would send the branch's first
// headers again and again. Nor is what Gate held already sent again at
// every poll where Gate knows more than bitcoind (anyone may push headers),
// but for this one: the next call sends it again first, so that Gate's
// answer says whether Gate still holds it (a controller may have seeded
// the header window again since): refused, it is forgotten, and the next
// call goes from where the chains meet. Where Gate refuses a header after
// it, the last one before that is kept. It is forgotten too where
// bitcoind's chain no longer holds it.
let sent = null;
// The last refusal said: said again only when another comes.
let refusedTold = "";
// The last error said of a fork too deep for Gate: said again at bitcoind's
// next tip.
let deepTold = "";
// bitcoind's active chain above where it meets Gate's heaviest chain (or
// above the last header sent), as far as Gate takes it now. Where they
// meet: walked down from Gate's header tip, which Gate had from bitcoind
// unless someone else sent it; if bitcoind doesn't know that header, from
// Gate's tip, whose block came from bitcoind. Where they meet below the
// lowest branch point Gate weighs (FORK_DEPTH below its blocks, or its
// window's low end with the 10 times a header's median reads), nothing:
// an error says so. Gate takes headers HEADERS_AHEAD above its blocks, and
// one more where it makes a branch beside its heaviest chain the heaviest:
// where Gate's heaviest chain leaves bitcoind's, bitcoind's branch may tie
// it there, and that header takes it over. Whether there is more to send
// at once: Gate took new headers, or bitcoind's chain goes on above those
// Gate held already. Not after a refusal: the same headers would come
// again at once.
// The lowest parent a branch Gate takes may have: a branch's first header
// is kept FORK_DEPTH below Gate's blocks (or its header tip, where that is
// lower; Gate refuses one lower, HeaderChain.keptFrom), and its median
// reads 10 headers below its parent, or fewer where the window starts at
// genesis.
function branchFloor(header, tip) {
    return Math.max(header.low === 0 ? 0 : header.low + 10, Math.min(header.height, tip) - FORK_DEPTH - 1);
}
async function pushHeaders(gate, tip, tipHash, header) {
    const lowest = branchFloor(header, tip);
    let common;
    try {
        common = await commonWithNode(header.hash, lowest);
    }
    catch (e) {
        if (!unknownToNode(e))
            throw e;
        common = await commonWithNode(tipHash, lowest);
    }
    const best = await rpc.call("getblockcount");
    if (common < lowest) {
        const m = `error: bitcoind's active chain (to ${best}) leaves Gate's below ${lowest}, the lowest branch point Gate weighs: Gate can't follow it (a reorg that deep, or bitcoind far behind). Gate keeps its chain and serves it; a controller must look (reinstall Gate, dump and fill again, if bitcoind is right)`;
        if (m !== deepTold)
            log(m);
        deepTold = m;
        sent = null;
        return false;
    }
    deepTold = "";
    let from = common;
    let again = 0;
    if (sent !== null && sent.height > common) {
        if (sent.height <= best && (await rpc.call("getblockhash", [sent.height])) === sent.hash) {
            from = sent.height - 1;
            again = 1;
        }
        else
            sent = null;
    }
    const limit = Math.min(best, tip + HEADERS_AHEAD + (common < header.height ? 1 : 0));
    const to = Math.min(limit, from + Math.min(MAX_HEADERS, PUSH_HEADERS + again));
    if (to <= from)
        return false;
    const raws = [];
    const hashes = [];
    for (let h = from + 1; h <= to; h++) {
        const hash = await rpc.call("getblockhash", [h]);
        hashes.push(hash);
        raws.push(Buffer.from(await rpc.call("getblockheader", [hash, false]), "hex"));
    }
    const r = await gate.push_headers(raws);
    const [refused] = r.refused;
    const what = `headers ${from + 1}–${to}: ${r.taken} new, ${r.known} known${r.switched > 0n ? `, the heaviest chain switched ${r.switched}×` : ""}; Gate's header tip ${r.header_tip}`;
    if (refused !== undefined) {
        const i = Number(refused.index);
        const m = `${what}; refused at ${from + 1 + i}: ${refused.why}`;
        if (m !== refusedTold)
            log(m);
        refusedTold = m;
        // Gate holds the headers before the one it refused.
        sent = i > 0 ? { height: from + i, hash: hashes[i - 1] } : null;
        return false;
    }
    refusedTold = "";
    log(what);
    sent = { height: to, hash: hashes[hashes.length - 1] };
    return r.taken > 0n || to < limit;
}
// A branch beside bitcoind's active chain (`getchaintips`), so that Gate
// sees every branch bitcoind knows: its headers from where it leaves the
// active chain, once Gate took them all. A branch is sent again where Gate
// may have dropped it: after a controller seeds Gate's header window anew
// (`seeded_at`, the time of the last seed, which a reinstall doesn't
// repeat), and where the floor Gate keeps branches above goes down (Gate
// undid blocks), since Gate prunes those below the floor. A branch Gate
// refused, wholly or in part, goes again TIP_RETRY_MS on (its parent may
// have come meanwhile). Those that leave the active chain below that floor,
// are longer than a call, or that bitcoind found invalid, are skipped, and
// looked at again each time (bitcoind's active chain and Gate's window
// move); one that reaches past what Gate takes ahead of its blocks waits.
// One branch a call at most, so that a block Gate asks for waits for no
// more than one: whether one was sent.
const tipsDone = new Set();
const tipsRefused = new Map();
let tipsSeeded = null;
let tipsFloor = null;
async function pushTip(gate, header, tip) {
    const lowest = branchFloor(header, tip);
    if (header.seededAt !== tipsSeeded) {
        tipsDone.clear();
        tipsRefused.clear();
        tipsSeeded = header.seededAt;
    }
    else if (tipsFloor !== null && lowest < tipsFloor)
        tipsDone.clear();
    tipsFloor = lowest;
    const tips = await rpc.call("getchaintips");
    for (const t of tips) {
        if (t.status === "active" || t.status === "invalid" || t.branchlen === 0 || tipsDone.has(t.hash))
            continue;
        const from = t.height - t.branchlen + 1;
        if (from - 1 < lowest || t.branchlen > MAX_HEADERS || t.height > tip + HEADERS_AHEAD)
            continue;
        const before = tipsRefused.get(t.hash);
        if (before !== undefined && Date.now() - before.at < TIP_RETRY_MS)
            continue;
        const raws = [];
        let h = t.hash;
        for (let i = 0; i < t.branchlen; i++) {
            const raw = Buffer.from(await rpc.call("getblockheader", [h, false]), "hex");
            raws.unshift(raw);
            h = displayHex(raw.subarray(4, 36));
        }
        const r = await gate.push_headers(raws);
        const [refused] = r.refused;
        const what = `bitcoind's branch ${from}–${t.height} ${t.hash} (${t.status}): ${r.taken} new, ${r.known} known${r.switched > 0n ? `, the heaviest chain switched ${r.switched}×` : ""}; Gate's header tip ${r.header_tip}`;
        if (refused === undefined) {
            log(what);
            tipsDone.add(t.hash);
            tipsRefused.delete(t.hash);
        }
        else {
            const m = `${what}; refused at ${from + Number(refused.index)}: ${refused.why}`;
            if (m !== before?.told)
                log(m);
            tipsRefused.set(t.hash, { at: Date.now(), told: m });
        }
        return true;
    }
    return false;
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
            const header = { height: Number(st.header_tip.height), hash: displayHex(st.header_tip.hash), low: Number(st.header_tip.low), seededAt: st.header_tip.seeded_at };
            if (await pushHeaders(gate, height, displayHex(st.tip.hash), header)) {
                told = "";
                continue;
            }
            // A branch beside bitcoind's chain, one a poll, where there is no
            // block to send now.
            const side = async () => {
                if (!(await pushTip(gate, header, height)))
                    return false;
                told = "";
                return true;
            };
            const [undoTo] = st.undo_to;
            if (undoTo !== undefined) {
                const [failed] = st.undo_failed;
                if (failed !== undefined)
                    tell(`Gate's tip ${height} left the heaviest chain, and its undo failed: ${failed}`);
                else {
                    // Undoing, or stopped where Gate holds no undo record (the
                    // seed's block, or a reorg deeper than its records) until that
                    // branch comes back: Gate's own words say which.
                    if (await side())
                        continue;
                    const [out] = await gate.out_of_service();
                    tell(out !== undefined ? out.why : `Gate's tip ${height} left the heaviest chain: Gate undoes its blocks down to ${undoTo}`);
                }
                await sleep(poll);
                continue;
            }
            const [next] = st.next;
            if (next === undefined) {
                if (await side())
                    continue;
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
                if (await side())
                    continue;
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

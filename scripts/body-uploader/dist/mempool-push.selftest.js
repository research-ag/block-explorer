/**
 * Offline self-test of mempool-push.ts: one send to `push_mempool`, its
 * retry, and what follows a refusal, against a fake canister. Run:
 * node dist/mempool-push.selftest.js
 */
import { CONFLICT_IN_BATCH, INSPECT_INSTRUCTION_LIMIT, OVER_BATCH_LIMIT, newStats, push } from "./mempool-push.js";
import { parseTx } from "./mempool-stream.js";
let failures = 0;
let passed = 0;
function check(name, ok, detail = "") {
    if (ok)
        passed++;
    else {
        failures++;
        console.error(`FAIL ${name}${detail ? `: ${detail}` : ""}`);
    }
}
// A transaction spending a confirmed output, made unique by `n` (as in
// mempool-stream.selftest.ts): halves parse it for its parents.
const txOf = (n) => {
    const value = Buffer.alloc(8);
    value.writeUInt32LE(n);
    const raw = Buffer.concat([
        Buffer.from([1, 0, 0, 0, 1]),
        Buffer.alloc(32, n % 256),
        Buffer.alloc(4),
        Buffer.from([0, 0xff, 0xff, 0xff, 0xff, 1]),
        value,
        Buffer.from([0]),
        Buffer.alloc(4),
    ]);
    return { txid: parseTx(raw).txid, raw };
};
const txidOf = (raw) => parseTx(raw).txid;
// A transaction spending output 0 of `parent`, made unique by `n`.
const spending = (parent, n) => {
    const raw = Buffer.from(txOf(n).raw);
    Buffer.from(parent, "hex").reverse().copy(raw, 5);
    return { txid: parseTx(raw).txid, raw };
};
// The canister's txid: internal byte order.
const internal = (txid) => Buffer.from(txid, "hex").reverse();
const REFUSED = "Call was rejected: Reject code: 4 Reject text: Canister 5alk6 rejected the message: canister_inspect_message explicitly refused message";
const TRAPPED = `Reject text: Canister 5alk6 trapped: ${INSPECT_INSTRUCTION_LIMIT}`;
const NEEDS_CHILD = "min relay fee not met: the child that pays for it must come right after it";
const WITHOUT_CHILD = "min relay fee not met: the child that pays for it, right after it, didn't come in";
// A fake canister: the filter rejects what's in `bad` (inspect refuses a
// batch with any), and inspect traps on a batch over `trapOver`. With
// `refuseAll`, inspect refuses every call, though the precheck passes.
// The update rejects what's in `lateBad` (inspect and the precheck pass
// it: the canister moved on, or a signature failed). `group`: versions of
// one transaction (a txid's group), of which a batch takes the first; a
// later one fails as CONFLICT_IN_BATCH, and what spends one that fails
// fails too, its input missing. `pairs`: parents below the min relay fee,
// each with the child that pays for it: it fails unless that one is right
// after it and passes.
function canister(opts) {
    const bad = opts.bad ?? new Map();
    const group = opts.group ?? new Map();
    // The filter's verdicts on a batch, in order: what fails, and why.
    const fails = (raws) => {
        const out = new Map();
        const groups = new Set();
        raws.forEach((r, i) => {
            const p = parseTx(r);
            let why = bad.get(p.txid);
            const g = group.get(p.txid);
            if (why === undefined && g !== undefined) {
                if (groups.has(g))
                    why = `txn-mempool-conflict: ${CONFLICT_IN_BATCH}; send it in a batch of its own`;
                else
                    groups.add(g);
            }
            if (why === undefined && p.parents.some((q) => out.has(q)))
                why = "bad-txns-inputs-missingorspent";
            const child = opts.pairs?.get(p.txid);
            if (why === undefined && child !== undefined && (i + 1 >= raws.length || txidOf(raws[i + 1]) !== child))
                why = NEEDS_CHILD;
            if (why !== undefined)
                out.set(p.txid, why);
            const before = i > 0 ? txidOf(raws[i - 1]) : "";
            if (why !== undefined && opts.pairs?.get(before) === p.txid && !out.has(before))
                out.set(before, WITHOUT_CHILD);
        });
        return out;
    };
    const lateBad = opts.lateBad ?? new Map();
    const log = { pushes: [], prechecks: 0, sleeps: 0, rejected: new Map(), where: new Map() };
    const deps = {
        push: async (raws) => {
            log.pushes.push(raws.length);
            if (opts.trapOver !== undefined && raws.length > opts.trapOver)
                throw new Error(TRAPPED);
            if (opts.refuseAll || fails(raws).size > 0)
                throw new Error(REFUSED);
            if (opts.overLimit !== undefined && raws.length > opts.overLimit)
                return { err: `${OVER_BATCH_LIMIT}: send a smaller batch` };
            return {
                ok: raws.map((r) => {
                    const why = lateBad.get(txidOf(r));
                    return { txid: internal(txidOf(r)), outcome: why ? { rejected: why } : { admitted: null } };
                }),
            };
        },
        precheck: async (raws) => {
            log.prechecks++;
            if (opts.precheckErr)
                return { err: opts.precheckErr };
            const failed = fails(raws);
            return {
                ok: raws.map((r) => {
                    const why = failed.get(txidOf(r));
                    return { txid: internal(txidOf(r)), outcome: why ? { rejected: why } : { ok: 1000000n } };
                }),
            };
        },
        reject: (txid, reason, where) => {
            log.rejected.set(txid, reason);
            log.where.set(txid, where);
        },
        sleep: async () => void log.sleeps++,
        retryMs: 1_000,
    };
    return { deps, log };
}
const count = (o, k) => [...o.values()].filter((v) => v === k).length;
const sum = (xs) => xs.reduce((a, b) => a + b, 0);
const eqs = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
{
    // A clean batch: one call.
    const c = canister({});
    const batch = Array.from({ length: 100 }, (_, i) => txOf(i + 1));
    const stats = newStats();
    const out = new Map();
    await push(c.deps, batch, stats, out);
    check("clean: one call", stats.calls === 1 && c.log.prechecks === 0 && count(out, "admitted") === 100, JSON.stringify(c.log.pushes));
}
{
    // Three of 100 fail the filter (a block confirmed them): the refusal,
    // its retry, the precheck, then one call with the 97 others. Halves took
    // about four calls a transaction.
    const bad = new Map([[txOf(5).txid, "txn-already-known: in a block"], [txOf(50).txid, "txn-already-known: in a block"], [txOf(99).txid, "bad-txns-inputs-missingorspent"]]);
    const c = canister({ bad });
    const batch = Array.from({ length: 100 }, (_, i) => txOf(i + 1));
    const stats = newStats();
    const out = new Map();
    await push(c.deps, batch, stats, out);
    check("refused: three calls and a precheck", stats.calls === 3 && c.log.prechecks === 1 && c.log.sleeps === 1, `calls ${stats.calls}, prechecks ${c.log.prechecks}, pushes ${JSON.stringify(c.log.pushes)}`);
    check("refused: the 97 others admitted", count(out, "admitted") === 97 && stats.admitted === 97 && stats.sent === 97);
    check("refused: the three wait with the precheck's reasons", count(out, "rejected") === 3 && c.log.rejected.get(txOf(5).txid) === "txn-already-known: in a block" && c.log.rejected.get(txOf(99).txid) === "bad-txns-inputs-missingorspent");
    check("refused: none unexplained", stats.refused === 0 && stats.sifted === 1);
    check("refused: the three rejected in inspect", [5, 50, 99].every((n) => c.log.where.get(txOf(n).txid) === "inspect"));
}
{
    // Refused, and the precheck passes them all (the canister moved on
    // between the two): one more call and its retry, then they're left
    // unsent, to the pass.
    const c = canister({ refuseAll: true });
    const batch = Array.from({ length: 10 }, (_, i) => txOf(i + 200));
    const stats = newStats();
    const out = new Map();
    await push(c.deps, batch, stats, out);
    check("refused, then passed by the precheck: four calls", stats.calls === 4 && c.log.prechecks === 1, `calls ${stats.calls}`);
    check("refused, then passed by the precheck: left unsent", out.size === 0 && stats.refused === 10 && c.log.rejected.size === 0);
}
{
    // The precheck can't read the set: all left unsent.
    const bad = new Map([[txOf(301).txid, "x"]]);
    const c = canister({ bad, precheckErr: "the UTXO set is in transition after a reorg" });
    const batch = Array.from({ length: 4 }, (_, i) => txOf(i + 300));
    const stats = newStats();
    const out = new Map();
    await push(c.deps, batch, stats, out);
    check("precheck #err: left unsent", stats.calls === 2 && out.size === 0 && stats.refused === 4);
}
{
    // A trap on inspect's instructions: halves, no precheck, until the
    // halves fit.
    const c = canister({ trapOver: 25 });
    const batch = Array.from({ length: 100 }, (_, i) => txOf(i + 400));
    const stats = newStats();
    const out = new Map();
    await push(c.deps, batch, stats, out);
    check("trap: halves until they fit", count(out, "admitted") === 100 && c.log.prechecks === 0, `pushes ${JSON.stringify(c.log.pushes)}`);
    check("trap: each half that fits in one call", sum(c.log.pushes.filter((n) => n <= 25)) === 100);
}
{
    // A single transaction trapped twice waits as refused.
    const c = canister({ trapOver: 0 });
    const stats = newStats();
    const out = new Map();
    await push(c.deps, [txOf(500)], stats, out);
    check("trap, alone: refused", stats.calls === 2 && out.get(txOf(500).txid) === "rejected" && c.log.rejected.get(txOf(500).txid) === "refused in inspect" && c.log.where.get(txOf(500).txid) === "inspect" && stats.refused === 1);
}
{
    // The update's #err for a batch over its limit: halves at once.
    const c = canister({ overLimit: 30 });
    const batch = Array.from({ length: 60 }, (_, i) => txOf(i + 600));
    const stats = newStats();
    const out = new Map();
    await push(c.deps, batch, stats, out);
    check("over the batch limit: halves", count(out, "admitted") === 60 && stats.calls === 3 && c.log.sleeps === 0, `pushes ${JSON.stringify(c.log.pushes)}`);
}
{
    // Two of 20 pass inspect but the update rejects them: one call, no
    // precheck; the two are rejected in the update, with its reasons.
    const lateBad = new Map([[txOf(705).txid, "bad-txns-inputs-missingorspent"], [txOf(712).txid, "mandatory-script-verify-flag-failed (a signature check failed)"]]);
    const c = canister({ lateBad });
    const batch = Array.from({ length: 20 }, (_, i) => txOf(i + 701));
    const stats = newStats();
    const out = new Map();
    await push(c.deps, batch, stats, out);
    check("update rejects: one call, no precheck", stats.calls === 1 && c.log.prechecks === 0 && count(out, "admitted") === 18 && count(out, "rejected") === 2);
    check("update rejects: rejected in the update, with its reasons", c.log.where.get(txOf(705).txid) === "update" && c.log.where.get(txOf(712).txid) === "update" &&
        c.log.rejected.get(txOf(705).txid) === "bad-txns-inputs-missingorspent" && c.log.where.size === 2, JSON.stringify([...c.log.where]));
}
{
    // Two versions of one transaction in a batch, the later with a child:
    // refused, the retry, the precheck; the rest in one call, then the later
    // version and its child in one of their own. None waits as rejected.
    const a1 = txOf(801);
    const a2 = txOf(802);
    const child = spending(a2.txid, 803);
    const batch = [a1, txOf(804), a2, child, txOf(805)];
    const c = canister({ group: new Map([[a1.txid, 1], [a2.txid, 1]]) });
    const stats = newStats();
    const out = new Map();
    await push(c.deps, batch, stats, out);
    check("two versions: four calls, one precheck", stats.calls === 4 && c.log.prechecks === 1 && eqs(c.log.pushes, [5, 5, 3, 2]), `calls ${stats.calls}, pushes ${JSON.stringify(c.log.pushes)}`);
    check("two versions: all admitted, none rejected", count(out, "admitted") === 5 && c.log.rejected.size === 0, JSON.stringify([...c.log.rejected]));
}
{
    // Three versions: each round sends the first of what's left, so it ends.
    const vs = [txOf(811), txOf(812), txOf(813)];
    const c = canister({ group: new Map(vs.map((v) => [v.txid, 1])) });
    const stats = newStats();
    const out = new Map();
    await push(c.deps, vs, stats, out);
    check("three versions: in three calls of their own", count(out, "admitted") === 3 && c.log.rejected.size === 0 && c.log.prechecks === 2 && eqs(c.log.pushes, [3, 3, 1, 2, 2, 1, 1]), `pushes ${JSON.stringify(c.log.pushes)}`);
}
{
    // Two versions, and inspect refuses the rest even after the precheck
    // passed it: the later version is left unsent with them, not sent first.
    const a1 = txOf(821);
    const a2 = txOf(822);
    const c = canister({ group: new Map([[a1.txid, 1], [a2.txid, 1]]) });
    const inner = c.deps.push;
    c.deps.push = async (raws) => {
        if (raws.length === 2 && txidOf(raws[0]) === a1.txid) {
            c.log.pushes.push(raws.length);
            throw new Error(REFUSED);
        }
        return inner(raws);
    };
    const stats = newStats();
    const out = new Map();
    await push(c.deps, [a1, txOf(823), a2], stats, out);
    check("two versions, the rest refused: the later not sent", out.size === 0 && c.log.rejected.size === 0 && eqs(c.log.pushes, [3, 3, 2, 2]), `pushes ${JSON.stringify(c.log.pushes)}, out ${JSON.stringify([...out])}`);
}
// A parent below the min relay fee with the child that pays for it.
const pairOf = (n) => {
    const p = txOf(n);
    return [{ ...p, withNext: true }, spending(p.txid, n + 1)];
};
{
    // Halves at every size: no pair is cut in two.
    for (let before = 0; before < 8; before++) {
        const [p, c] = pairOf(900);
        const batch = [...Array.from({ length: before }, (_, i) => txOf(910 + i)), p, c, ...Array.from({ length: 7 - before }, (_, i) => txOf(920 + i))];
        for (const limit of [{ trapOver: 2 }, { overLimit: 2 }, { trapOver: 3 }]) {
            const k = canister({ ...limit, pairs: new Map([[p.txid, c.txid]]) });
            const out = new Map();
            await push(k.deps, batch, newStats(), out);
            check(`halves: the pair whole (${before} before it, ${JSON.stringify(limit)})`, count(out, "admitted") === 9 && k.log.rejected.size === 0, JSON.stringify([k.log.pushes, [...k.log.rejected.values()]]));
        }
    }
}
{
    // A pair that can't go even alone: both wait, and it ends.
    const [p, c] = pairOf(930);
    for (const limit of [{ trapOver: 1 }, { overLimit: 1 }]) {
        const k = canister({ ...limit, pairs: new Map([[p.txid, c.txid]]) });
        const stats = newStats();
        const out = new Map();
        await push(k.deps, [p, c], stats, out);
        check(`a pair too large: refused (${JSON.stringify(limit)})`, count(out, "rejected") === 2 && k.log.rejected.size === 2 && stats.refused === 2 && k.log.pushes.length <= 2, JSON.stringify([k.log.pushes, [...k.log.rejected.values()]]));
    }
}
{
    // A pair whose child is the later of two versions in the batch: both go
    // after the rest, in a call of their own.
    const [p, c] = pairOf(940);
    const v = txOf(950);
    const k = canister({ group: new Map([[v.txid, 1], [c.txid, 1]]), pairs: new Map([[p.txid, c.txid]]) });
    const out = new Map();
    await push(k.deps, [v, p, c, txOf(951)], newStats(), out);
    check("a pair, the child a later version: both in the next call", count(out, "admitted") === 4 && k.log.rejected.size === 0 && eqs(k.log.pushes, [4, 4, 2, 2]), JSON.stringify([k.log.pushes, [...k.log.rejected.values()]]));
}
{
    // A pair whose child fails: both wait, with their reasons.
    const [p, c] = pairOf(960);
    const k = canister({ bad: new Map([[c.txid, "bad-txns-inputs-missingorspent"]]), pairs: new Map([[p.txid, c.txid]]) });
    const out = new Map();
    await push(k.deps, [txOf(970), p, c], newStats(), out);
    check("a pair, the child fails: both rejected", count(out, "admitted") === 1 && k.log.rejected.get(p.txid) === WITHOUT_CHILD && k.log.rejected.get(c.txid) === "bad-txns-inputs-missingorspent");
}
console.log(`${passed} checks passed${failures ? `, ${failures} failed` : ""}`);
process.exit(failures ? 1 : 0);

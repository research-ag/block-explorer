/**
 * One send to block_explorer's `push_mempool` (step 2c of
 * docs/utxo-set-spec.md), as the uploader's pass and stream make it: the
 * call, its retry, and what follows a refusal. Apart from
 * mempool-uploader.ts so that the self-test can drive it against a fake
 * canister.
 *
 * - **inspect refuses** a batch in which any transaction fails the filter
 *   (it answers false). The batch is tried once more after `retryMs`: the
 *   replica that took it may lag behind the previous call. Refused again,
 *   it goes to the free `mempool_precheck`, which says which transactions
 *   fail and why. Those wait like any rejection, and the rest go in one
 *   call. What inspect refuses of that is left unsent, to the pass. One
 *   refused as the later of two versions in the batch
 *   (`CONFLICT_IN_BATCH`), and what in the batch spends it, go again after
 *   that call, in one of their own (spec, "Admission with conflicts"),
 *   once each of the rest has an answer.
 *   Splitting in halves instead took about four calls a transaction (a
 *   refusal and its retry at each level). After block 979,538 the
 *   stream's batches of 100 took 375 calls each, minutes apiece with one
 *   call out.
 * - **inspect traps** on its 200M instructions: a batch too large for it,
 *   or a transaction too large even alone. The precheck, a query, can't
 *   see that, so the batch is split in halves. A single transaction
 *   refused twice waits like a rejected one.
 * - **The update's #err for a batch over its limit:** split in halves at
 *   once.
 * - **A parent below the min relay fee and the child right after it that
 *   pays for it** (`withNext`, mempool-pairs.ts) stay together in all of
 *   this: the canister takes both or neither.
 */
import { parseTx, secondHalf } from "./mempool-stream.js";
import { units } from "./mempool-pairs.js";
// Why transactions were rejected, by reason without the input.
export class Tally {
    counts = new Map();
    add(reason) {
        const key = reason.replace(/, input \d+$/, "").replace(/\(.*\)/, "(…)");
        this.counts.set(key, (this.counts.get(key) ?? 0) + 1);
    }
    toString() {
        return [...this.counts].sort((a, b) => b[1] - a[1]).map(([k, n]) => `${n} ${k}`).join("; ");
    }
}
export const newStats = () => ({ sent: 0, calls: 0, admitted: 0, known: 0, rejected: new Tally(), refused: 0, sifted: 0 });
const message = (e) => (e instanceof Error ? e.message : String(e));
// inspect refuses a message by answering false, or by trapping on its 200M
// instructions: a batch too large for it, or a transaction too large even
// alone (spec, "A large single transaction"). Both are free.
export const INSPECT_INSTRUCTION_LIMIT = "exceeded the limit of 200000000 instructions";
export function refusedInInspect(e) {
    const m = message(e);
    return m.includes("canister_inspect_message explicitly refused") || m.includes(INSPECT_INSTRUCTION_LIMIT);
}
const trappedInInspect = (e) => message(e).includes(INSPECT_INSTRUCTION_LIMIT);
// The update's #err for a batch over Mempool.BATCH_LIMIT (Mempool.sizeError).
export const OVER_BATCH_LIMIT = "over the batch limit";
// Txids: the node's are display hex, the canister's internal byte order.
export function displayHex(b) {
    return Buffer.from(Uint8Array.from(b)).reverse().toString("hex");
}
function record(deps, v, stats, outcomes) {
    const txid = displayHex(v.txid);
    const o = v.outcome;
    if ("admitted" in o) {
        stats.admitted++;
        outcomes.set(txid, "admitted");
    }
    else if ("known" in o) {
        stats.known++;
        outcomes.set(txid, "known");
    }
    else if ("rejected" in o) {
        deps.reject(txid, o.rejected, "update");
        stats.rejected.add(o.rejected);
        outcomes.set(txid, "rejected");
    }
}
// One send: an outcome per txid in `outcomes` (one missing is unsent).
// `sifted`: the precheck has passed the batch already.
export async function push(deps, batch, stats, outcomes, sifted = false) {
    for (let attempt = 0;; attempt++) {
        try {
            stats.calls++;
            const r = await deps.push(batch.map((t) => t.raw));
            if ("err" in r) {
                // The update adds its filter's instructions to the batch's estimate
                // (Mempool.sizeError), which inspect and the precheck don't, so a
                // batch cut at BATCH_COST can be over the limit there. Nothing was
                // admitted: its halves go instead. A single transaction is never
                // over it.
                // A parent with the child that pays for it can't go at all.
                if (batch.length > 1 && r.err.includes(OVER_BATCH_LIMIT)) {
                    if (units(batch).length > 1)
                        await halves(deps, batch, stats, outcomes);
                    else
                        refuse(deps, batch, `${r.err}, with the child that pays for it`, stats, outcomes);
                    return;
                }
                throw new Error(`push_mempool: ${r.err}`);
            }
            for (const v of r.ok)
                record(deps, v, stats, outcomes);
            stats.sent += batch.length;
            return;
        }
        catch (e) {
            if (!refusedInInspect(e))
                throw e;
            if (attempt === 0) {
                await deps.sleep(deps.retryMs);
                continue;
            }
            if (trappedInInspect(e)) {
                if (units(batch).length > 1)
                    await halves(deps, batch, stats, outcomes);
                else
                    refuse(deps, batch, "refused in inspect", stats, outcomes);
                return;
            }
            // Refused by the filter, though the precheck passed it: the canister
            // moved on between the two. Left unsent, to the pass.
            if (sifted) {
                stats.refused += batch.length;
                return;
            }
            await sift(deps, batch, stats, outcomes);
            return;
        }
    }
}
// What can't be split further, held like any rejection.
function refuse(deps, unit, reason, stats, outcomes) {
    for (const t of unit) {
        stats.refused++;
        deps.reject(t.txid, reason, "inspect");
        outcomes.set(t.txid, "rejected");
    }
}
// The canister's reason for the later of two versions in one batch
// (Mempool.CONFLICT_IN_BATCH): it goes in a batch of its own.
export const CONFLICT_IN_BATCH = "it conflicts with an earlier transaction of the batch";
// A batch inspect refused twice, by the precheck's verdicts: the rejected
// wait, the known are in, and the rest go in one call. The later of two
// versions, and what in the batch spends it (rejected as its inputs
// missing), go after that call, in one of their own: the earlier version
// is then in the mempool, which keeps conflicts. That call's first can't
// be refused so again, so this ends. If any of the rest has no answer (left
// unsent), they're left unsent too: else the later version would come in
// before the earlier. The precheck sees
// the batch in order, as inspect does, so a child of a rejected
// transaction is rejected too (its inputs missing). A parent whose paying
// child is such a later version goes with it. #err (the set can't be
// read): all left unsent.
async function sift(deps, batch, stats, outcomes) {
    stats.sifted++;
    const pre = await deps.precheck(batch.map((t) => t.raw));
    if ("err" in pre) {
        stats.refused += batch.length;
        return;
    }
    const ok = [];
    const later = [];
    const deferred = new Set();
    const conflicts = (k) => {
        const o = pre.ok[k].outcome;
        return "rejected" in o && o.rejected.includes(CONFLICT_IN_BATCH);
    };
    pre.ok.forEach((v, k) => {
        const t = batch[k];
        const o = v.outcome;
        if ("ok" in o)
            ok.push(t);
        else if ("known" in o) {
            stats.known++;
            outcomes.set(t.txid, "known");
        }
        else if ("rejected" in o) {
            if (conflicts(k) || (t.withNext && conflicts(k + 1)) || (deferred.size > 0 && parseTx(t.raw).parents.some((q) => deferred.has(q)))) {
                later.push(t);
                deferred.add(t.txid);
                return;
            }
            deps.reject(t.txid, o.rejected, "inspect");
            stats.rejected.add(o.rejected);
            outcomes.set(t.txid, "rejected");
        }
    });
    if (ok.length > 0)
        await push(deps, ok, stats, outcomes, true);
    if (later.length > 0 && ok.every((t) => outcomes.has(t.txid)))
        await push(deps, later, stats, outcomes);
}
// A batch's first half, then its second: parents still go first. The
// second half's children of what the first didn't get in aren't sent
// (left unsent, to the pass).
async function halves(deps, batch, stats, outcomes) {
    const us = units(batch);
    const half = Math.ceil(us.length / 2);
    const first = us.slice(0, half).flat();
    await push(deps, first, stats, outcomes);
    const rest = secondHalf(first, us.slice(half).flat(), outcomes);
    if (rest.length > 0)
        await push(deps, rest, stats, outcomes);
}

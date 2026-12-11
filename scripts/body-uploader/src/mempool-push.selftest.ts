/**
 * Offline self-test of mempool-push.ts: one send to `push_mempool`, its
 * retry, and what follows a refusal, against a fake canister. Run:
 * node dist/mempool-push.selftest.js
 */

import { CONFLICT_IN_BATCH, INSPECT_INSTRUCTION_LIMIT, OVER_BATCH_LIMIT, newStats, push } from "./mempool-push.js";
import { parseTx } from "./mempool-stream.js";
import type { Outcomes, PushDeps, RejectedIn, Tx } from "./mempool-push.js";
import type { Verdict } from "../block_explorer.did.js";

let failures = 0;
let passed = 0;
function check(name: string, ok: boolean, detail = ""): void {
  if (ok) passed++;
  else {
    failures++;
    console.error(`FAIL ${name}${detail ? `: ${detail}` : ""}`);
  }
}

// A transaction spending a confirmed output, made unique by `n` (as in
// mempool-stream.selftest.ts): halves parse it for its parents.
const txOf = (n: number): Tx => {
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
const txidOf = (raw: Uint8Array) => parseTx(raw).txid;
// A transaction spending output 0 of `parent`, made unique by `n`.
const spending = (parent: string, n: number): Tx => {
  const raw = Buffer.from(txOf(n).raw);
  Buffer.from(parent, "hex").reverse().copy(raw, 5);
  return { txid: parseTx(raw).txid, raw };
};
// The canister's txid: internal byte order.
const internal = (txid: string) => Buffer.from(txid, "hex").reverse();

const REFUSED = "Call was rejected: Reject code: 4 Reject text: Canister 5alk6 rejected the message: canister_inspect_message explicitly refused message";
const TRAPPED = `Reject text: Canister 5alk6 trapped: ${INSPECT_INSTRUCTION_LIMIT}`;

// A fake canister: the filter rejects what's in `bad` (inspect refuses a
// batch with any), and inspect traps on a batch over `trapOver`. With
// `refuseAll`, inspect refuses every call, though the precheck passes.
// The update rejects what's in `lateBad` (inspect and the precheck pass
// it: the canister moved on, or a signature failed). `group`: versions of
// one transaction (a txid's group), of which a batch takes the first; a
// later one fails as CONFLICT_IN_BATCH, and what spends one that fails
// fails too, its input missing.
function canister(opts: { bad?: Map<string, string>; lateBad?: Map<string, string>; trapOver?: number; refuseAll?: boolean; overLimit?: number; precheckErr?: string; group?: Map<string, number> }) {
  const bad = opts.bad ?? new Map<string, string>();
  const group = opts.group ?? new Map<string, number>();
  // The filter's verdicts on a batch, in order: what fails, and why.
  const fails = (raws: Uint8Array[]): Map<string, string> => {
    const out = new Map<string, string>();
    const groups = new Set<number>();
    for (const r of raws) {
      const p = parseTx(r);
      let why = bad.get(p.txid);
      const g = group.get(p.txid);
      if (why === undefined && g !== undefined) {
        if (groups.has(g)) why = `txn-mempool-conflict: ${CONFLICT_IN_BATCH}; send it in a batch of its own`;
        else groups.add(g);
      }
      if (why === undefined && p.parents.some((q) => out.has(q))) why = "bad-txns-inputs-missingorspent";
      if (why !== undefined) out.set(p.txid, why);
    }
    return out;
  };
  const lateBad = opts.lateBad ?? new Map<string, string>();
  const log = { pushes: [] as number[], prechecks: 0, sleeps: 0, rejected: new Map<string, string>(), where: new Map<string, RejectedIn>() };
  const deps: PushDeps = {
    push: async (raws) => {
      log.pushes.push(raws.length);
      if (opts.trapOver !== undefined && raws.length > opts.trapOver) throw new Error(TRAPPED);
      if (opts.refuseAll || fails(raws).size > 0) throw new Error(REFUSED);
      if (opts.overLimit !== undefined && raws.length > opts.overLimit) return { err: `${OVER_BATCH_LIMIT}: send a smaller batch` };
      return {
        ok: raws.map((r): Verdict => {
          const why = lateBad.get(txidOf(r));
          return { txid: internal(txidOf(r)), outcome: why ? { rejected: why } : { admitted: null } };
        }),
      };
    },
    precheck: async (raws) => {
      log.prechecks++;
      if (opts.precheckErr) return { err: opts.precheckErr };
      const failed = fails(raws);
      return {
        ok: raws.map((r): Verdict => {
          const why = failed.get(txidOf(r));
          return { txid: internal(txidOf(r)), outcome: why ? { rejected: why } : { ok: 1_000_000n } };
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
const count = (o: Outcomes, k: string) => [...o.values()].filter((v) => v === k).length;
const sum = (xs: number[]) => xs.reduce((a, b) => a + b, 0);
const eqs = (a: number[], b: number[]) => a.length === b.length && a.every((x, i) => x === b[i]);

{
  // A clean batch: one call.
  const c = canister({});
  const batch = Array.from({ length: 100 }, (_, i) => txOf(i + 1));
  const stats = newStats();
  const out: Outcomes = new Map();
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
  const out: Outcomes = new Map();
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
  const out: Outcomes = new Map();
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
  const out: Outcomes = new Map();
  await push(c.deps, batch, stats, out);
  check("precheck #err: left unsent", stats.calls === 2 && out.size === 0 && stats.refused === 4);
}

{
  // A trap on inspect's instructions: halves, no precheck, until the
  // halves fit.
  const c = canister({ trapOver: 25 });
  const batch = Array.from({ length: 100 }, (_, i) => txOf(i + 400));
  const stats = newStats();
  const out: Outcomes = new Map();
  await push(c.deps, batch, stats, out);
  check("trap: halves until they fit", count(out, "admitted") === 100 && c.log.prechecks === 0, `pushes ${JSON.stringify(c.log.pushes)}`);
  check("trap: each half that fits in one call", sum(c.log.pushes.filter((n) => n <= 25)) === 100);
}

{
  // A single transaction trapped twice waits as refused.
  const c = canister({ trapOver: 0 });
  const stats = newStats();
  const out: Outcomes = new Map();
  await push(c.deps, [txOf(500)], stats, out);
  check("trap, alone: refused", stats.calls === 2 && out.get(txOf(500).txid) === "rejected" && c.log.rejected.get(txOf(500).txid) === "refused in inspect" && c.log.where.get(txOf(500).txid) === "inspect" && stats.refused === 1);
}

{
  // The update's #err for a batch over its limit: halves at once.
  const c = canister({ overLimit: 30 });
  const batch = Array.from({ length: 60 }, (_, i) => txOf(i + 600));
  const stats = newStats();
  const out: Outcomes = new Map();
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
  const out: Outcomes = new Map();
  await push(c.deps, batch, stats, out);
  check("update rejects: one call, no precheck", stats.calls === 1 && c.log.prechecks === 0 && count(out, "admitted") === 18 && count(out, "rejected") === 2);
  check("update rejects: rejected in the update, with its reasons",
    c.log.where.get(txOf(705).txid) === "update" && c.log.where.get(txOf(712).txid) === "update" &&
    c.log.rejected.get(txOf(705).txid) === "bad-txns-inputs-missingorspent" && c.log.where.size === 2,
    JSON.stringify([...c.log.where]));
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
  const out: Outcomes = new Map();
  await push(c.deps, batch, stats, out);
  check("two versions: four calls, one precheck", stats.calls === 4 && c.log.prechecks === 1 && eqs(c.log.pushes, [5, 5, 3, 2]), `calls ${stats.calls}, pushes ${JSON.stringify(c.log.pushes)}`);
  check("two versions: all admitted, none rejected", count(out, "admitted") === 5 && c.log.rejected.size === 0, JSON.stringify([...c.log.rejected]));
}

{
  // Three versions: each round sends the first of what's left, so it ends.
  const vs = [txOf(811), txOf(812), txOf(813)];
  const c = canister({ group: new Map(vs.map((v) => [v.txid, 1])) });
  const stats = newStats();
  const out: Outcomes = new Map();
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
    if (raws.length === 2 && txidOf(raws[0]) === a1.txid) { c.log.pushes.push(raws.length); throw new Error(REFUSED); }
    return inner(raws);
  };
  const stats = newStats();
  const out: Outcomes = new Map();
  await push(c.deps, [a1, txOf(823), a2], stats, out);
  check("two versions, the rest refused: the later not sent", out.size === 0 && c.log.rejected.size === 0 && eqs(c.log.pushes, [3, 3, 2, 2]), `pushes ${JSON.stringify(c.log.pushes)}, out ${JSON.stringify([...out])}`);
}

console.log(`${passed} checks passed${failures ? `, ${failures} failed` : ""}`);
process.exit(failures ? 1 : 0);

/**
 * Offline self-test of mempool-pairs.ts: which child pays for a parent below
 * the min relay fee, the order that puts it right after its parent, and
 * batches that don't come between them. Run:
 * node dist/mempool-pairs.selftest.js
 */

import { cut, feeOf, isLow, marked, mempoolOrder, paysFor, units } from "./mempool-pairs.js";
import type { MempoolEntry, Tx } from "./mempool-pairs.js";

let failures = 0;
let passed = 0;
function check(name: string, ok: boolean, detail = ""): void {
  if (ok) passed++;
  else {
    failures++;
    console.error(`FAIL ${name}${detail ? `: ${detail}` : ""}`);
  }
}
const eq = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

// A node's mempool: each transaction's parents there and its fee in sats
// (at 100 vB unless `vsize`), in the order they came.
function node(txs: [string, string[], number, number?][]): Record<string, MempoolEntry> {
  return Object.fromEntries(txs.map(([t, depends, sats, vsize = 100], time) => [t, { time, depends, vsize, wtxid: t, fees: { base: sats / 1e8 } }]));
}
const orderOf = (txs: Parameters<typeof node>[0]) => mempoolOrder(node(txs)).order;
const payerOf = (txs: Parameters<typeof node>[0]) => [...mempoolOrder(node(txs)).payer];

// --- The fee ---
check("the fee, rounded up as the canister's", !isLow({ fee: 11, vsize: 110 }) && isLow({ fee: 10, vsize: 110 }) && isLow({ fee: 11, vsize: 111 }) && isLow({ fee: 0, vsize: 1 }));
check("the two together", paysFor({ fee: 0, vsize: 110 }, { fee: 23, vsize: 111 }) && !paysFor({ fee: 0, vsize: 110 }, { fee: 22, vsize: 111 }));
check("BTC to sats", feeOf(node([["a", [], 29]]).a).fee === 29 && feeOf(node([["a", [], 1_234_567]]).a).fee === 1_234_567);
check("a node that gives no fees: none below it", !isLow(feeOf({ time: 0, depends: [], vsize: 100, wtxid: "a" })));

// --- The order ---
check("without any below the fee: parents first, the earlier seen first", eq(orderOf([["c", ["a"], 100], ["a", [], 100], ["b", [], 100]]), ["a", "b", "c"]));
check("the child right after its parent, others after", eq(orderOf([["p", [], 0], ["x", [], 100], ["y", [], 100], ["c", ["p"], 100], ["d", ["p"], 50]]), ["p", "c", "x", "y", "d"]));
check("the child's other parents go before both", eq(orderOf([["p", [], 0], ["x", [], 100], ["y", ["x"], 100], ["c", ["p", "y"], 100]]), ["x", "y", "p", "c"]));
check("the child at the highest rate pays", eq(payerOf([["p", [], 0], ["c", ["p"], 100], ["d", ["p"], 300, 200], ["e", ["p"], 120]]), [["p", "d"]]));
check("a child that can't pay for both doesn't", eq(payerOf([["p", [], 0], ["c", ["p"], 19]]), []) && eq(payerOf([["p", [], 0], ["c", ["p"], 20]]), [["p", "c"]]));
check("one child, two parents below the fee: it pays for one", eq(payerOf([["p", [], 0], ["q", [], 0], ["c", ["p", "q"], 500]]), [["p", "c"]]));
{
  // x spends p, and c both: they can't be side by side.
  const txs: Parameters<typeof node>[0] = [["p", [], 0], ["x", ["p"], 20], ["c", ["p", "x"], 500], ["z", ["c"], 100], ["w", [], 100]];
  const { order, payer } = mempoolOrder(node(txs));
  check("a third between them: apart, parents first, all there", eq(order, ["w", "p", "x", "c", "z"]) && payer.size === 0, JSON.stringify([order, [...payer]]));
}

// Random mempools: every transaction once, each after its parents, and each
// payer right after its parent, spending it and paying for both.
{
  let seed = 7;
  const rnd = (n: number) => { seed = (seed * 48271) % 2147483647; return seed % n; };
  let bad = "";
  let pairs = 0;
  let crossed = 0;
  for (let round = 0; round < 3_000 && bad === ""; round++) {
    const n = 2 + rnd(14);
    const txs: [string, string[], number, number][] = [];
    for (let i = 0; i < n; i++) {
      const depends = [...new Set(Array.from({ length: rnd(4) }, () => rnd(i + 1)).filter((p) => p < i).map((p) => `t${p}`))];
      txs.push([`t${i}`, depends, rnd(2) === 0 ? rnd(12) : rnd(400), 100 + rnd(100)]);
    }
    const entries = node(txs);
    const { order, payer } = mempoolOrder(entries);
    const at = new Map(order.map((t, i) => [t, i]));
    if (order.length !== n || at.size !== n) bad = `${order.length} of ${n}`;
    for (const t of order) for (const p of entries[t].depends) if (at.get(p)! > at.get(t)!) bad = `${t} before ${p}`;
    for (const [p, c] of payer) {
      pairs++;
      if (at.get(c) !== at.get(p)! + 1 || !entries[c].depends.includes(p) || !isLow(feeOf(entries[p])) || !paysFor(feeOf(entries[p]), feeOf(entries[c]))) bad = `${p} ${c}`;
    }
    if (new Set(payer.values()).size !== payer.size) bad = "a child pays twice";
    const able = txs.filter(([t]) => isLow(feeOf(entries[t])) && txs.some(([c, d]) => d.includes(t) && paysFor(feeOf(entries[t]), feeOf(entries[c]))));
    if (able.length > payer.size) crossed++;
    if (bad !== "") bad += ` in ${JSON.stringify(txs)}: ${order}`;
  }
  check("random mempools", bad === "" && pairs > 2_000 && crossed > 100, `${bad} (${pairs} pairs, ${crossed} with one left out)`);
}

// --- Batches ---
{
  const txs: Tx[] = ["a", "p", "c", "b", "q", "d"].map((txid) => ({ txid, raw: new Uint8Array(10) }));
  const payer = new Map([["p", "c"], ["q", "elsewhere"]]);
  const m = marked(txs, payer);
  check("marked only with its payer next", eq(m.map((t) => t.withNext === true), [false, true, false, false, false, false]));
  const ids = (bs: Tx[][]) => bs.map((b) => b.map((t) => t.txid).join(""));
  check("units", eq(ids(units(m)), ["a", "pc", "b", "q", "d"]));
  check("cut at two: the pair whole", eq(ids(cut(m, (b) => b.length <= 2)), ["a", "pc", "bq", "d"]));
  check("cut at three", eq(ids(cut(m, (b) => b.length <= 3)), ["apc", "bqd"]));
  check("one at least, a pair too", eq(ids(cut(m, (b) => b.length <= 1)), ["a", "pc", "b", "q", "d"]));
  check("cut nothing", eq(cut([], () => true), []));
}

console.log(`${passed} checks passed${failures ? `, ${failures} failed` : ""}`);
process.exit(failures ? 1 : 0);
